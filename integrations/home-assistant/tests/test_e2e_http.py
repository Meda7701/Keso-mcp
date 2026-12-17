# SPDX-License-Identifier: GPL-3.0-or-later
"""End-to-end HTTP, CLI and HAOS add-on packaging tests for Keso HA Bridge."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import io
import json
import os
import re
import socket
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

HERE = Path(__file__).resolve().parent
PKG_ROOT = HERE.parent
REPO = HERE.parents[2]
sys.path.insert(0, str(PKG_ROOT))

from keso_ha_bridge import __version__, spec  # noqa: E402
from keso_ha_bridge.__main__ import (  # noqa: E402
    build_parser,
    create_bridge_from_args,
    detect_default_config_dir,
    main,
)
from keso_ha_bridge.config_files import ConfigFileManager  # noqa: E402
from keso_ha_bridge.ha_client import HAClient, WS_GUID  # noqa: E402
from keso_ha_bridge.operations import build_operations  # noqa: E402
from keso_ha_bridge.server import Bridge, BridgeConfig, parse_networks  # noqa: E402

BRIDGE_TOKEN = "k" * 40
SUPERVISOR_TOKEN = "sup-e2e-token-123456"
HA_TOKEN = "ha-e2e-token-123456"


def _ws_pack(opcode: int, payload: bytes) -> bytes:
    b1 = 0x80 | (opcode & 0x0F)
    length = len(payload)
    if length < 126:
        header = struct.pack("!BB", b1, length)
    elif length <= 65535:
        header = struct.pack("!BBH", b1, 126, length)
    else:
        header = struct.pack("!BBQ", b1, 127, length)
    return header + payload


def _ws_read_frame(sock: socket.socket, buf: bytearray) -> tuple[int, bytes]:
    def exact(count: int) -> bytes:
        while len(buf) < count:
            chunk = sock.recv(4096)
            if not chunk:
                raise EOFError("socket closed")
            buf.extend(chunk)
        out = bytes(buf[:count])
        del buf[:count]
        return out

    b1, b2 = exact(2)
    opcode = b1 & 0x0F
    length = b2 & 0x7F
    if length == 126:
        length = struct.unpack("!H", exact(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", exact(8))[0]
    mask = exact(4) if (b2 & 0x80) else b"\x00\x00\x00\x00"
    raw = exact(length)
    payload = bytes(b ^ mask[i & 3] for i, b in enumerate(raw)) if (b2 & 0x80) else raw
    return opcode, payload


def _send_http(conn: socket.socket, status: int, body: bytes, content_type: str = "application/json") -> None:
    reason = {200: "OK", 400: "Bad Request", 404: "Not Found", 500: "Error"}.get(status, "Status")
    headers = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: {content_type}\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    conn.sendall(headers + body)


class FakeHAEnvironment:
    """In-process TCP mock for HA Core REST, RFC 6455 WebSocket and Supervisor API."""

    def __init__(self) -> None:
        self.core_down = False
        self.os_info_404 = False
        self.check_config_result: dict[str, Any] = {"result": "valid", "errors": None}
        self.check_config_raises_500 = False
        self.requests: list[tuple[str, str, Any]] = []
        self.ws_commands: list[tuple[str, dict[str, Any]]] = []
        self.automations: dict[str, dict[str, Any]] = {
            "morning_lights": {"id": "morning_lights", "alias": "Morning Lights", "trigger": []},
        }
        self.scripts: dict[str, dict[str, Any]] = {
            "night_mode": {"alias": "Night Mode", "sequence": []},
        }
        self.areas: list[dict[str, Any]] = [
            {"area_id": "salon", "name": "Salon", "floor_id": "rdc", "icon": "mdi:sofa", "aliases": ["Living"]},
            {"area_id": "cuisine", "name": "Cuisine", "floor_id": "rdc", "icon": "mdi:stove", "aliases": []},
        ]
        self.devices: list[dict[str, Any]] = [
            {"id": "dev_1", "name": "Lampe Salon", "area_id": "salon", "manufacturer": "Signify", "model": "LCT015"},
            {"id": "dev_2", "name": "Capteur Jardin", "area_id": None, "manufacturer": "Aqara", "model": "WSDCGQ11LM"},
        ]
        self.floors: list[dict[str, Any]] = [{"floor_id": "rdc", "name": "Rez-de-chaussée"}]
        self.labels: list[dict[str, Any]] = [{"label_id": "critique", "name": "Critique"}]
        self.entity_registry: dict[str, dict[str, Any]] = {
            "light.salon": {
                "entity_id": "light.salon",
                "name": "Plafonnier Salon",
                "area_id": None,
                "device_id": "dev_1",
                "platform": "hue",
                "config_entry_id": "entry_hue",
                "disabled_by": None,
                "hidden_by": None,
                "labels": ["critique"],
            },
            "sensor.jardin_temp": {
                "entity_id": "sensor.jardin_temp",
                "name": "Température Jardin",
                "area_id": None,
                "device_id": "dev_2",
                "platform": "zigbee2mqtt",
                "config_entry_id": "entry_z2m",
                "disabled_by": None,
                "hidden_by": None,
                "labels": [],
            },
            "switch.prise_couloir": {
                "entity_id": "switch.prise_couloir",
                "name": "Prise Couloir",
                "area_id": "salon",
                "device_id": None,
                "platform": "mqtt",
                "config_entry_id": "entry_mqtt",
                "disabled_by": "user",
                "hidden_by": None,
                "labels": [],
            },
            "sensor.fantome": {
                "entity_id": "sensor.fantome",
                "name": "Ancien Capteur",
                "area_id": "cuisine",
                "device_id": None,
                "platform": "template",
                "config_entry_id": None,
                "disabled_by": None,
                "hidden_by": None,
                "labels": [],
            },
        }
        self.states: list[dict[str, Any]] = [
            {
                "entity_id": "light.salon",
                "state": "unavailable",
                "attributes": {"friendly_name": "Plafonnier Salon"},
            },
            {
                "entity_id": "sensor.jardin_temp",
                "state": "unknown",
                "attributes": {"friendly_name": "Température Jardin"},
            },
            {
                "entity_id": "sensor.restaure",
                "state": "unavailable",
                "attributes": {"friendly_name": "Restauré", "restored": True},
            },
            {
                "entity_id": "binary_sensor.porte",
                "state": "off",
                "attributes": {"friendly_name": "Porte Entrée"},
            },
        ]
        self.dashboards: list[dict[str, Any]] = [{"id": "energie", "url_path": "energie", "title": "Énergie"}]
        self.dashboard_configs: dict[str | None, dict[str, Any]] = {
            None: {"title": "Accueil", "views": [{"title": "Vue 1"}]},
            "energie": {"title": "Énergie", "views": [{"title": "Conso"}]},
        }
        self.error_log_404 = True  # HAOS 2026.12: /api/error_log answers 404
        self.core_logs_ranges: list[str] = []
        self.error_log_text = "\n".join([
            "2026-01-01 10:00:00 INFO (MainThread) [homeassistant.core] Boot ok",
            "2026-01-01 10:00:01 WARNING (MainThread) [homeassistant.components.mqtt] Retry mqtt broker",
            "2026-01-01 10:00:02 ERROR (MainThread) [homeassistant.components.hue] Hue bridge timeout",
            "2026-01-01 10:00:03 ERROR (MainThread) [homeassistant.components.mqtt] MQTT connection refused",
        ]) + "\n"

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = int(self.sock.getsockname()[1])
        self.url = f"http://127.0.0.1:{self.port}"
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                self.sock.settimeout(0.2)
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            t.start()

    def _handle_conn(self, conn: socket.socket) -> None:
        buf = bytearray()
        try:
            conn.settimeout(5.0)
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf.extend(chunk)
            sep = buf.index(b"\r\n\r\n")
            head = bytes(buf[:sep]).decode("latin-1")
            del buf[:sep + 4]
            lines = head.split("\r\n")
            method, target, _ = lines[0].split(" ", 2)
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            if headers.get("upgrade", "").lower() == "websocket":
                self._handle_ws(conn, buf, headers)
                return

            clen = int(headers.get("content-length", "0") or "0")
            while len(buf) < clen:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            raw_body = bytes(buf[:clen])
            body = json.loads(raw_body.decode("utf-8")) if raw_body else None
            self.requests.append((method, target, body))
            self.last_headers = headers
            self._handle_http(conn, method, target, body)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _handle_ws(self, conn: socket.socket, buf: bytearray, headers: dict[str, str]) -> None:
        key = headers["sec-websocket-key"]
        accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
        conn.sendall((
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        ).encode("ascii"))
        conn.sendall(_ws_pack(0x1, json.dumps({"type": "auth_required"}).encode()))
        _, auth_raw = _ws_read_frame(conn, buf)
        auth_msg = json.loads(auth_raw)
        if auth_msg.get("access_token") not in (SUPERVISOR_TOKEN, HA_TOKEN):
            conn.sendall(_ws_pack(0x1, json.dumps({"type": "auth_invalid", "message": "bad token"}).encode()))
            return
        conn.sendall(_ws_pack(0x1, json.dumps({"type": "auth_ok"}).encode()))

        _, cmd_raw = _ws_read_frame(conn, buf)
        cmd = json.loads(cmd_raw)
        cmd_id = cmd["id"]
        cmd_type = cmd["type"]
        self.ws_commands.append((cmd_type, cmd))

        success, result, error = self._dispatch_ws(cmd_type, cmd)
        reply: dict[str, Any] = {"id": cmd_id, "type": "result", "success": success}
        if success:
            reply["result"] = result
        else:
            reply["error"] = error
        conn.sendall(_ws_pack(0x1, json.dumps(reply).encode()))
        try:
            _ws_read_frame(conn, buf)
        except EOFError:
            pass

    def _dispatch_ws(self, cmd_type: str, cmd: dict[str, Any]) -> tuple[bool, Any, dict[str, str] | None]:
        if cmd_type == "repairs/list_issues":
            return True, {"issues": [{"issue_id": "mqtt_deprecated", "domain": "mqtt", "severity": "warning"}]}, None
        if cmd_type == "config_entries/get":
            return True, [
                {"entry_id": "entry_hue", "domain": "hue", "title": "Hue", "state": "loaded", "reason": None},
                {"entry_id": "entry_mqtt", "domain": "mqtt", "title": "MQTT", "state": "setup_retry", "reason": "timeout"},
            ], None
        if cmd_type == "config/entity_registry/list":
            return True, list(self.entity_registry.values()), None
        if cmd_type == "config/device_registry/list":
            return True, self.devices, None
        if cmd_type == "config/area_registry/list":
            return True, self.areas, None
        if cmd_type == "config/floor_registry/list":
            return True, self.floors, None
        if cmd_type == "config/label_registry/list":
            return True, self.labels, None
        if cmd_type == "config/entity_registry/get":
            eid = cmd.get("entity_id")
            if eid not in self.entity_registry:
                return False, None, {"code": "not_found", "message": "Entity not found"}
            return True, self.entity_registry[eid], None
        if cmd_type == "config/entity_registry/update":
            eid = cmd["entity_id"]
            if eid not in self.entity_registry:
                return False, None, {"code": "not_found", "message": "Entity not found"}
            entry = dict(self.entity_registry[eid])
            for k in ("name", "area_id", "disabled_by", "hidden_by", "labels"):
                if k in cmd:
                    entry[k] = cmd[k]
            self.entity_registry[eid] = entry
            return True, {"entity_entry": entry}, None
        if cmd_type == "config/entity_registry/remove":
            eid = cmd["entity_id"]
            if eid not in self.entity_registry:
                return False, None, {"code": "not_found", "message": "Entity not found"}
            del self.entity_registry[eid]
            return True, None, None
        if cmd_type == "config/area_registry/create":
            new_area = {
                "area_id": cmd["name"].lower().replace(" ", "_"),
                "name": cmd["name"],
                "floor_id": cmd.get("floor_id"),
                "icon": cmd.get("icon"),
                "aliases": cmd.get("aliases", []),
            }
            self.areas.append(new_area)
            return True, new_area, None
        if cmd_type == "config/area_registry/update":
            aid = cmd["area_id"]
            for area in self.areas:
                if area["area_id"] == aid:
                    for k in ("name", "floor_id", "icon", "aliases"):
                        if k in cmd:
                            area[k] = cmd[k]
                    return True, area, None
            return False, None, {"code": "not_found", "message": "Area not found"}
        if cmd_type == "config/area_registry/delete":
            aid = cmd["area_id"]
            for idx, area in enumerate(self.areas):
                if area["area_id"] == aid:
                    self.areas.pop(idx)
                    return True, None, None
            return False, None, {"code": "not_found", "message": "Area not found"}
        if cmd_type == "trace/list":
            dom = cmd.get("domain")
            item = cmd.get("item_id")
            items = [
                {"domain": "automation", "item_id": "morning_lights", "run_id": "run_1", "state": "stopped"},
                {"domain": "script", "item_id": "night_mode", "run_id": "run_2", "state": "stopped"},
            ]
            filtered = [t for t in items if t["domain"] == dom and (not item or t["item_id"] == item)]
            return True, filtered, None
        if cmd_type == "trace/get":
            return True, {
                "run_id": cmd["run_id"],
                "item_id": cmd["item_id"],
                "domain": cmd["domain"],
                "trace": {"trigger/0": [{"path": "trigger/0"}]},
            }, None
        if cmd_type == "lovelace/dashboards/list":
            return True, self.dashboards, None
        if cmd_type == "lovelace/config":
            key = cmd.get("url_path")
            if key not in self.dashboard_configs:
                return False, None, {"code": "not_found", "message": "Dashboard not found"}
            return True, self.dashboard_configs[key], None
        if cmd_type == "lovelace/config/save":
            key = cmd.get("url_path")
            self.dashboard_configs[key] = cmd["config"]
            return True, None, None
        return False, None, {"code": "unknown_command", "message": cmd_type}

    def _handle_http(self, conn: socket.socket, method: str, target: str, body: Any) -> None:
        # Normalize /core/api/... and /api/... to /api/...
        core_path = None
        if target.startswith("/core/api"):
            core_path = target[len("/core"):]
        elif target.startswith("/api"):
            core_path = target

        if core_path is not None:
            if self.core_down:
                _send_http(conn, 500, json.dumps({"message": "Core down"}).encode())
                return
            if core_path == "/api/config" and method == "GET":
                _send_http(conn, 200, json.dumps({
                    "version": "2026.1.0",
                    "state": "RUNNING",
                    "location_name": "Maison",
                    "time_zone": "Europe/Paris",
                }).encode())
                return
            if core_path == "/api/states" and method == "GET":
                _send_http(conn, 200, json.dumps(self.states).encode())
                return
            if core_path.startswith("/api/states/") and method == "GET":
                eid = core_path[len("/api/states/"):]
                for st in self.states:
                    if st["entity_id"] == eid:
                        _send_http(conn, 200, json.dumps(st).encode())
                        return
                _send_http(conn, 404, json.dumps({"message": "Entity not found"}).encode())
                return
            if core_path == "/api/error_log" and method == "GET" and not self.error_log_404:
                _send_http(conn, 200, self.error_log_text.encode("utf-8"), content_type="text/plain; charset=utf-8")
                return
            if core_path == "/api/config/core/check_config" and method == "POST":
                if self.check_config_raises_500:
                    _send_http(conn, 500, json.dumps({"message": "Check failed"}).encode())
                else:
                    _send_http(conn, 200, json.dumps(self.check_config_result).encode())
                return
            if core_path.startswith("/api/config/config_entries/entry/") and core_path.endswith("/reload"):
                _send_http(conn, 200, json.dumps({"require_restart": False}).encode())
                return
            if core_path.startswith("/api/services/") and method == "POST":
                _send_http(conn, 200, json.dumps([]).encode())
                return
            if core_path == "/api/template" and method == "POST":
                tpl = (body or {}).get("template", "")
                _send_http(conn, 200, f"rendered:{tpl}".encode("utf-8"), content_type="text/plain; charset=utf-8")
                return
            if core_path.startswith("/api/config/automation/config/"):
                aid = core_path[len("/api/config/automation/config/"):]
                if method == "GET":
                    if aid not in self.automations:
                        _send_http(conn, 404, json.dumps({"message": "Not found"}).encode())
                    else:
                        _send_http(conn, 200, json.dumps(self.automations[aid]).encode())
                elif method == "POST":
                    self.automations[aid] = body
                    _send_http(conn, 200, json.dumps({"result": "ok"}).encode())
                elif method == "DELETE":
                    self.automations.pop(aid, None)
                    _send_http(conn, 200, json.dumps({"result": "ok"}).encode())
                return
            if core_path.startswith("/api/config/script/config/"):
                sid = core_path[len("/api/config/script/config/"):]
                if method == "GET":
                    if sid not in self.scripts:
                        _send_http(conn, 404, json.dumps({"message": "Not found"}).encode())
                    else:
                        _send_http(conn, 200, json.dumps(self.scripts[sid]).encode())
                elif method == "POST":
                    self.scripts[sid] = body
                    _send_http(conn, 200, json.dumps({"result": "ok"}).encode())
                elif method == "DELETE":
                    self.scripts.pop(sid, None)
                    _send_http(conn, 200, json.dumps({"result": "ok"}).encode())
                return

        # Supervisor routes
        if target == "/supervisor/info":
            _send_http(conn, 200, json.dumps({
                "result": "ok",
                "data": {"version": "2026.01.0", "version_latest": "2026.02.0", "update_available": True,
                         "healthy": True, "supported": True, "arch": "amd64"},
            }).encode())
        elif target == "/core/info":
            _send_http(conn, 200, json.dumps({
                "result": "ok",
                "data": {"version": "2026.1.0", "version_latest": "2026.1.0", "update_available": False},
            }).encode())
        elif target == "/os/info":
            if self.os_info_404:
                _send_http(conn, 404, json.dumps({"message": "Not available"}).encode())
            else:
                _send_http(conn, 200, json.dumps({
                    "result": "ok",
                    "data": {"version": "14.1", "version_latest": "14.2", "update_available": True},
                }).encode())
        elif target == "/host/info":
            _send_http(conn, 200, json.dumps({"result": "ok", "data": {"hostname": "homeassistant"}}).encode())
        elif target == "/resolution/info":
            _send_http(conn, 200, json.dumps({"result": "ok", "data": {"issues": [], "suggestions": []}}).encode())
        elif target == "/backups":
            _send_http(conn, 200, json.dumps({
                "result": "ok",
                "data": {"backups": [{"slug": "abc123", "name": "Pre-update", "type": "full"}]},
            }).encode())
        elif target in ("/backups/new/full", "/backups/new/partial"):
            _send_http(conn, 200, json.dumps({"result": "ok", "data": {"slug": "new_bak_1"}}).encode())
        elif target == "/addons":
            _send_http(conn, 200, json.dumps({
                "result": "ok",
                "data": {"addons": [
                    {"slug": "core_mosquitto", "name": "Mosquitto", "version": "6.4.0",
                     "version_latest": "6.4.1", "update_available": True, "state": "started"},
                    {"slug": "local_keso_ha_bridge", "name": "Keso Bridge", "version": "0.1.2",
                     "version_latest": "0.1.2", "update_available": False, "state": "started"},
                ]},
            }).encode())
        elif target == "/core/logs":
            # The real Supervisor compares Accept verbatim (text/plain or text/x-log).
            if self.last_headers.get("accept", "") != "text/plain":
                _send_http(conn, 400, json.dumps({
                    "result": "error",
                    "message": "Invalid content type requested. Only text/plain and text/x-log supported for now.",
                }).encode())
                return
            self.core_logs_ranges.append(self.last_headers.get("range", ""))
            _send_http(conn, 200, self.error_log_text.encode("utf-8"), content_type="text/plain; charset=utf-8")
        elif target == "/addons/core_mosquitto/logs":
            _send_http(conn, 200, b"line1\nline2\nline3\n", content_type="text/plain; charset=utf-8")
        elif re.fullmatch(r"/addons/[^/]+/(start|stop|restart|reload)", target):
            _send_http(conn, 200, json.dumps({"result": "ok", "data": {}}).encode())
        else:
            _send_http(conn, 404, json.dumps({"message": f"Unhandled {method} {target}"}).encode())

    def close(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


class E2EHttpTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config_dir = Path(self.tmp.name) / "config"
        self.config_dir.mkdir()
        (self.config_dir / "configuration.yaml").write_text("homeassistant:\n  name: Maison\n", encoding="utf-8")
        (self.config_dir / "secrets.yaml").write_text("mqtt_pass: topsecret\napi_key: hidden\n", encoding="utf-8")

        self.ha = FakeHAEnvironment()
        self.addCleanup(self.ha.close)

    def _start_bridge(
        self,
        *,
        allow_config_write: bool = True,
        allow_supervisor_actions: bool = True,
        standalone: bool = False,
    ) -> Bridge:
        if standalone:
            client = HAClient(ha_url=self.ha.url, ha_token=HA_TOKEN, supervisor_token="")
        else:
            client = HAClient(supervisor_url=self.ha.url, supervisor_token=SUPERVISOR_TOKEN)
        files = ConfigFileManager(self.config_dir, allow_config_write=allow_config_write)
        ops = build_operations(
            client,
            files,
            allow_config_write=allow_config_write,
            allow_supervisor_actions=allow_supervisor_actions,
            version=__version__,
        )
        cfg = BridgeConfig("127.0.0.1", 0, BRIDGE_TOKEN, parse_networks("127.0.0.1, ::1"), version=__version__)
        bridge = Bridge(cfg, ops)
        bridge.start_in_thread()
        self.addCleanup(bridge.stop)
        return bridge

    def _req(
        self,
        bridge: Bridge,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        method: str | None = None,
        status: int = 200,
    ) -> dict[str, Any]:
        conn = http.client.HTTPConnection(*bridge.address, timeout=10)
        url = path if path == "/openapi.json" else "/api/v1" + path
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Authorization": f"Bearer {BRIDGE_TOKEN}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        try:
            conn.request(method or ("GET" if body is None else "POST"), url, data, headers)
            resp = conn.getresponse()
            payload = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(resp.status, status, (path, payload))
            return payload
        finally:
            conn.close()

    def test_openapi_file_cli_options_and_privacy_constraints(self) -> None:
        # 1. Committed openapi.json matches generated spec and GET /openapi.json.
        openapi_path = PKG_ROOT / "openapi.json"
        committed = json.loads(openapi_path.read_text(encoding="utf-8"))
        self.assertEqual(committed, spec.openapi_document(__version__))

        bridge = self._start_bridge()
        self.assertEqual(self._req(bridge, "/openapi.json"), committed)

        # 2. --dump-openapi CLI works without tokens.
        dumped = Path(self.tmp.name) / "out" / "openapi.json"
        self.assertEqual(main(["--dump-openapi", str(dumped)]), 0)
        self.assertEqual(json.loads(dumped.read_text(encoding="utf-8")), committed)

        # 3. HAOS options.json loading + CLI flag overrides.
        opts_file = Path(self.tmp.name) / "options.json"
        opts_file.write_text(json.dumps({
            "token": BRIDGE_TOKEN,
            "allowed_networks": "127.0.0.1, 10.0.0.0/8",
            "allow_config_write": True,
            "allow_supervisor_actions": True,
        }), encoding="utf-8")

        parser = build_parser()
        args = parser.parse_args([
            "--options-file", str(opts_file),
            "--config-dir", str(self.config_dir),
            "--supervisor-url", self.ha.url,
            "--no-config-write",
        ])
        cli_bridge = create_bridge_from_args(args, environ={"SUPERVISOR_TOKEN": SUPERVISOR_TOKEN})
        cli_bridge.start_in_thread()
        self.addCleanup(cli_bridge.stop)

        status_data = self._req(cli_bridge, "/status")
        self.assertEqual(status_data["mode"], "haos_addon")
        self.assertFalse(status_data["allow_config_write"])  # --no-config-write overrides options.json
        self.assertTrue(status_data["allow_supervisor_actions"])

        # Secrets must never be accepted via CLI flags.
        with contextlib.redirect_stderr(io.StringIO()):
            for bad_flag in ("--token", "--ha-token", "--supervisor-token"):
                self.assertEqual(main([bad_flag, "secret"]), 2)

        # detect_default_config_dir order: /homeassistant first, then /config.
        fake_ha = Path(self.tmp.name) / "ha_dir"
        fake_cfg = Path(self.tmp.name) / "cfg_dir"
        fake_cfg.mkdir()
        self.assertEqual(detect_default_config_dir((str(fake_ha), str(fake_cfg))), str(fake_cfg))
        fake_ha.mkdir()
        self.assertEqual(detect_default_config_dir((str(fake_ha), str(fake_cfg))), str(fake_ha))

        # 4. No private LAN IPs or local domain names in committed integration files.
        files_to_scan = [
            *PKG_ROOT.rglob("*.py"),
            PKG_ROOT / "config.yaml",
            PKG_ROOT / "Dockerfile",
            PKG_ROOT.parents[1] / "repository.yaml",
            PKG_ROOT / "pyproject.toml",
            PKG_ROOT / "openapi.json",
            REPO / "tests" / "discovery" / "home-assistant-spec.test.ts",
        ]
        for path in files_to_scan:
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(re.search("192" + r"\." + "168" + r"\.", text), str(path))
            self.assertNotIn("labs-" + "home.fr", text, str(path))

    def test_e2e_health_diagnostics_entities_and_traces(self) -> None:
        bridge = self._start_bridge()

        status = self._req(bridge, "/status")
        self.assertEqual(status["version"], __version__)
        self.assertTrue(status["core"]["connected"])
        self.assertTrue(status["supervisor"]["connected"])

        caps = self._req(bridge, "/capabilities")
        self.assertIn("core_config", caps["reload_targets"])
        self.assertTrue(caps["write_validation_contract"]["atomic_rollback"])

        health = self._req(bridge, "/health")
        self.assertFalse(health["healthy"])  # entry_mqtt is in setup_retry
        self.assertEqual(health["entities"], {"total": 4, "unavailable": 2, "unknown": 1})
        self.assertEqual(health["integrations"]["in_error"], 1)
        self.assertEqual(health["supervisor"]["os"]["version"], "14.1")

        # Resilient status when HA Core fails.
        self.ha.core_down = True
        status_down = self._req(bridge, "/status")
        self.assertFalse(status_down["core"]["connected"])
        self.ha.core_down = False

        # Error log filtering + bounds.
        logs = self._req(bridge, "/logs/errors?level=error&search=MQTT&tail_lines=10")
        self.assertEqual(logs["returned_lines"], 1)
        self.assertIn("MQTT connection refused", logs["content"])
        self._req(bridge, "/logs/errors?tail_lines=501", status=400)

        # HAOS: Supervisor /core/logs (text) is used since /api/error_log answers 404.
        self.ha.core_logs_ranges.clear()
        haos_logs = self._req(bridge, "/logs/errors?tail_lines=20&level=error&search=hue")
        self.assertEqual(haos_logs["returned_lines"], 1)
        self.assertIn("Hue bridge timeout", haos_logs["content"])
        self.assertEqual(self.ha.core_logs_ranges, ["entries=:-500:"])

        # Repairs, integrations, reload_integration.
        self.assertEqual(self._req(bridge, "/repairs")["count"], 1)
        err_ints = self._req(bridge, "/integrations?only_errors=true")
        self.assertEqual([e["entry_id"] for e in err_ints["entries"]], ["entry_mqtt"])
        reloaded = self._req(bridge, "/integrations/reload", {"entry_id": "entry_mqtt"})
        self.assertTrue(reloaded["ok"])
        self._req(bridge, "/integrations/reload", {"entry_id": "bad/id"}, status=400)

        # Entity audit modes, inherited area_id, filters & global counts.
        unavail = self._req(bridge, "/entities/audit")
        self.assertEqual(unavail["counts"], {"total": 6, "unavailable": 2, "unknown": 1, "disabled": 1, "orphaned": 2})
        self.assertEqual([e["entity_id"] for e in unavail["entities"]], ["light.salon", "sensor.restaure"])
        self.assertEqual(unavail["entities"][0]["area_id"], "salon")
        self.assertTrue(unavail["entities"][0]["area_inherited"])

        self.assertEqual(
            [e["entity_id"] for e in self._req(bridge, "/entities/audit?filter_mode=disabled")["entities"]],
            ["switch.prise_couloir"],
        )
        self.assertEqual(
            [e["entity_id"] for e in self._req(bridge, "/entities/audit?filter_mode=orphaned")["entities"]],
            ["sensor.fantome", "sensor.restaure"],
        )
        self.assertEqual(
            [e["entity_id"] for e in self._req(bridge, "/entities/audit?filter_mode=all&area_id=salon")["entities"]],
            ["light.salon", "switch.prise_couloir"],
        )
        limited = self._req(bridge, "/entities/audit?filter_mode=all&limit=2")
        self.assertEqual(limited["returned"], 2)
        self.assertTrue(limited["truncated"])

        # Entity details (state + device, disabled registry-only, 404).
        detail = self._req(bridge, "/entities/detail/light.salon")
        self.assertEqual(detail["device"]["id"], "dev_1")
        self.assertEqual(detail["area_id"], "salon")
        disabled_detail = self._req(bridge, "/entities/detail/switch.prise_couloir")
        self.assertIsNone(disabled_detail["state"])
        self._req(bridge, "/entities/detail/light.does_not_exist", status=404)

        # Traces.
        self.assertEqual(self._req(bridge, "/traces")["count"], 2)
        self.assertEqual(self._req(bridge, "/traces?domain=automation&item_id=morning_lights")["count"], 1)
        tr = self._req(bridge, "/traces/detail?domain=automation&item_id=morning_lights&run_id=run_1")
        self.assertEqual(tr["trace"]["run_id"], "run_1")

    def test_e2e_config_files_rollback_reload_and_restart(self) -> None:
        bridge_ro = self._start_bridge(allow_config_write=False, allow_supervisor_actions=False)
        self._req(bridge_ro, "/config/file", {"path": "configuration.yaml", "content": "x: 1\n"}, status=403)
        self._req(bridge_ro, "/core/restart", {}, status=403)

        bridge = self._start_bridge(allow_config_write=True)
        self.assertEqual(self._req(bridge, "/config/secret_keys")["keys"], ["api_key", "mqtt_pass"])
        self.assertEqual(len(self._req(bridge, "/config/files")["files"]), 1)
        self.assertIn("Maison", self._req(bridge, "/config/file?path=configuration.yaml")["content"])

        # 1. Valid YAML write updates file and creates a backup.
        ok_write = self._req(bridge, "/config/file", {
            "path": "configuration.yaml",
            "content": "homeassistant:\n  name: Maison v2\n",
        })
        self.assertTrue(ok_write["ok"])
        self.assertTrue(ok_write["valid"])
        self.assertFalse(ok_write["rolled_back"])
        self.assertEqual((self.config_dir / "configuration.yaml").read_text(encoding="utf-8"),
                         "homeassistant:\n  name: Maison v2\n")
        backups = self._req(bridge, "/config/backups")["backups"]
        self.assertEqual(len(backups), 1)

        # 2. Invalid config on existing file triggers atomic rollback to "Maison v2".
        self.ha.check_config_result = {"result": "invalid", "errors": "Invalid YAML key [bad_key]"}
        bad_write = self._req(bridge, "/config/file", {
            "path": "configuration.yaml",
            "content": "bad_key: true\n",
        })
        self.assertFalse(bad_write["ok"])
        self.assertFalse(bad_write["valid"])
        self.assertTrue(bad_write["rolled_back"])
        self.assertIn("bad_key", bad_write["errors"])
        self.assertEqual((self.config_dir / "configuration.yaml").read_text(encoding="utf-8"),
                         "homeassistant:\n  name: Maison v2\n")

        # 3. Invalid config on brand-new file removes the new file completely.
        bad_new = self._req(bridge, "/config/file", {
            "path": "packages/broken.yaml",
            "content": "broken: [\n",
        })
        self.assertFalse(bad_new["ok"])
        self.assertTrue(bad_new["rolled_back"])
        self.assertFalse((self.config_dir / "packages" / "broken.yaml").exists())

        # 4. Network/500 during check_config also rolls back before raising 502.
        self.ha.check_config_raises_500 = True
        self._req(bridge, "/config/file", {
            "path": "configuration.yaml",
            "content": "should_not_persist: 1\n",
        }, status=502)
        self.assertEqual((self.config_dir / "configuration.yaml").read_text(encoding="utf-8"),
                         "homeassistant:\n  name: Maison v2\n")
        self.ha.check_config_raises_500 = False

        # 5. restore_config_backup rolls back if check_config fails, then succeeds when valid.
        self.ha.check_config_result = {"result": "invalid", "errors": "Old backup invalid"}
        bad_restore = self._req(bridge, "/config/restore", {"backup_name": backups[0]["backup_name"]})
        self.assertFalse(bad_restore["ok"])
        self.assertTrue(bad_restore["rolled_back"])
        self.assertEqual((self.config_dir / "configuration.yaml").read_text(encoding="utf-8"),
                         "homeassistant:\n  name: Maison v2\n")

        self.ha.check_config_result = {"result": "valid", "errors": None}
        good_restore = self._req(bridge, "/config/restore", {"backup_name": backups[0]["backup_name"]})
        self.assertTrue(good_restore["ok"])
        self.assertEqual((self.config_dir / "configuration.yaml").read_text(encoding="utf-8"),
                         "homeassistant:\n  name: Maison\n")

        # 6. check_config, reload_domain & restart_core guard.
        self.assertTrue(self._req(bridge, "/config/check", {})["valid"])
        self.assertEqual(
            self._req(bridge, "/config/reload", {"target": "core_config"})["service"],
            "/services/homeassistant/reload_core_config",
        )
        self.assertEqual(
            self._req(bridge, "/config/reload", {"target": "automation"})["service"],
            "/services/automation/reload",
        )
        self._req(bridge, "/config/reload", {"target": "invalid_domain"}, status=400)

        self.ha.check_config_result = {"result": "invalid", "errors": "Broken config"}
        self.ha.requests.clear()
        self._req(bridge, "/core/restart", {}, status=422)
        self.assertFalse(any(t.endswith("/services/homeassistant/restart") for _, t, _ in self.ha.requests))

        self.ha.check_config_result = {"result": "valid", "errors": None}
        restarted = self._req(bridge, "/core/restart", {"check_first": True})
        self.assertTrue(restarted["restarting"])
        self.assertTrue(any(t.endswith("/services/homeassistant/restart") for _, t, _ in self.ha.requests))

    def test_e2e_automations_scripts_registries_lovelace_and_templates(self) -> None:
        bridge = self._start_bridge(allow_config_write=True)

        # Automations & Scripts
        self.assertEqual(self._req(bridge, "/automations/morning_lights")["config"]["alias"], "Morning Lights")
        self.ha.requests.clear()
        self._req(bridge, "/automations/evening", {"config": {"alias": "Evening"}, "reload": True})
        self.assertTrue(any(t.endswith("/services/automation/reload") for _, t, _ in self.ha.requests))
        self.assertEqual(self._req(bridge, "/automations/evening")["config"]["alias"], "Evening")
        self._req(bridge, "/automations/evening", method="DELETE")
        self._req(bridge, "/automations/evening", status=404)

        self.assertEqual(self._req(bridge, "/scripts/night_mode")["config"]["alias"], "Night Mode")
        self.ha.requests.clear()
        self._req(bridge, "/scripts/day_mode", {"config": {"alias": "Day Mode"}, "reload": True})
        self.assertTrue(any(t.endswith("/services/script/reload") for _, t, _ in self.ha.requests))
        self._req(bridge, "/scripts/day_mode", method="DELETE")

        # Registries & Area management
        self.assertEqual(self._req(bridge, "/registries?kind=areas&search=living")["count"], 1)
        self.assertEqual(self._req(bridge, "/registries?kind=devices&area_id=salon")["count"], 1)
        self.assertEqual(self._req(bridge, "/registries?kind=floors")["count"], 1)
        self.assertEqual(self._req(bridge, "/registries?kind=labels")["count"], 1)
        self._req(bridge, "/registries?kind=unknown", status=400)

        created_area = self._req(bridge, "/registries/areas", {
            "action": "create", "name": "Bureau", "floor_id": "rdc", "aliases": ["Office"],
        })
        self.assertEqual(created_area["area"]["area_id"], "bureau")
        self._req(bridge, "/registries/areas", {"action": "update", "area_id": "bureau", "name": "Bureau Pro"})
        self._req(bridge, "/registries/areas", {"action": "delete", "area_id": "bureau"})
        self._req(bridge, "/registries/areas", {"action": "create"}, status=400)

        # Entity registry update (empty string clears disabled_by) & remove
        updated_ent = self._req(bridge, "/registries/entity", {
            "action": "update",
            "entity_id": "switch.prise_couloir",
            "disabled_by": "",
            "name": "Prise Entrée",
        })
        self.assertIsNone(updated_ent["result"]["entity_entry"]["disabled_by"])
        self._req(bridge, "/registries/entity", {"action": "remove", "entity_id": "sensor.fantome"})
        self.assertNotIn("sensor.fantome", self.ha.entity_registry)

        # Lovelace & Templates
        self.assertEqual(self._req(bridge, "/dashboards")["count"], 1)
        self.assertEqual(self._req(bridge, "/dashboards/config")["config"]["title"], "Accueil")
        self.assertEqual(self._req(bridge, "/dashboards/config?url_path=energie")["config"]["title"], "Énergie")
        self._req(bridge, "/dashboards/config", {"url_path": "energie", "config": {"title": "Énergie v2", "views": []}})
        self.assertEqual(self._req(bridge, "/dashboards/config?url_path=energie")["config"]["title"], "Énergie v2")
        self.assertEqual(self._req(bridge, "/templates/render", {"template": "{{ 1 + 1 }}"})["rendered"], "rendered:{{ 1 + 1 }}")

    def test_e2e_supervisor_and_self_stop_protection(self) -> None:
        bridge = self._start_bridge(allow_supervisor_actions=True)

        self.assertEqual(self._req(bridge, "/supervisor/backups")["count"], 1)
        full_bak = self._req(bridge, "/supervisor/backups", {"name": "Weekly", "mode": "full"})
        self.assertTrue(full_bak["ok"])
        partial_bak = self._req(bridge, "/supervisor/backups", {
            "name": "Config only",
            "mode": "partial",
            "homeassistant": True,
            "addons": ["core_mosquitto"],
        })
        self.assertEqual(partial_bak["mode"], "partial")

        updates = self._req(bridge, "/supervisor/updates")
        self.assertEqual(
            {(u["type"], u["slug"]) for u in updates["updates"]},
            {("supervisor", "supervisor"), ("os", "os"), ("addon", "core_mosquitto")},
        )
        self.ha.os_info_404 = True
        self.assertEqual(self._req(bridge, "/supervisor/updates")["count"], 2)
        self.ha.os_info_404 = False

        self.assertEqual(self._req(bridge, "/supervisor/addons")["count"], 2)
        logs = self._req(bridge, "/supervisor/addons/core_mosquitto/logs?tail_lines=2")
        self.assertEqual(logs["content"], "line2\nline3")
        self.assertTrue(logs["truncated"])

        # Addon action restart succeeds.
        restarted = self._req(bridge, "/supervisor/addons/core_mosquitto/action", {"action": "restart"})
        self.assertTrue(restarted["ok"])

        # Self-stop is strictly forbidden for all self slug variants without touching Supervisor.
        self.ha.requests.clear()
        for self_slug in ("self", "keso_ha_bridge", "local_keso_ha_bridge", "custom_keso_ha_bridge"):
            err = self._req(bridge, f"/supervisor/addons/{self_slug}/action", {"action": "stop"}, status=403)
            self.assertEqual(err["error"], "self_stop_forbidden")
        self.assertEqual(self.ha.requests, [])

        # Supervisor write guard & standalone 501.
        bridge_no_sup = self._start_bridge(allow_supervisor_actions=False)
        self._req(bridge_no_sup, "/supervisor/backups", {"mode": "full"}, status=403)
        self._req(bridge_no_sup, "/supervisor/addons/core_mosquitto/action", {"action": "restart"}, status=403)

        standalone = self._start_bridge(standalone=True)
        self._req(standalone, "/supervisor/backups", status=501)
        self._req(standalone, "/supervisor/backups", {"mode": "full"}, status=501)
        self._req(standalone, "/supervisor/addons/local_keso_ha_bridge/action", {"action": "stop"}, status=501)


if __name__ == "__main__":
    unittest.main()
