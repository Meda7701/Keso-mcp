# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests for Home Assistant REST, Supervisor and RFC 6455 WS client."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
import sys
import threading
import time
import unittest
from pathlib import Path
from typing import Callable
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from keso_ha_bridge.ha_client import HAClient, MAX_RESPONSE_BYTES, WS_GUID  # noqa: E402
from keso_ha_bridge.server import BridgeError  # noqa: E402


def _ws_pack(opcode: int, payload: bytes, *, fin: bool = True) -> bytes:
    b1 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    length = len(payload)
    if length < 126:
        header = struct.pack("!BB", b1, length)
    elif length <= 65535:
        header = struct.pack("!BBH", b1, 126, length)
    else:
        header = struct.pack("!BBQ", b1, 127, length)
    return header + payload


def _ws_read_masked_frame(sock: socket.socket, buf: bytearray) -> tuple[int, bytes]:
    def exact(n: int) -> bytes:
        while len(buf) < n:
            chunk = sock.recv(4096)
            if not chunk:
                raise EOFError("client closed")
            buf.extend(chunk)
        out = bytes(buf[:n])
        del buf[:n]
        return out

    b1, b2 = exact(2)
    opcode = b1 & 0x0F
    if not (b2 & 0x80):
        raise AssertionError("Client WebSocket frame must be masked (RFC 6455)")
    length = b2 & 0x7F
    if length == 126:
        length = struct.unpack("!H", exact(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", exact(8))[0]
    mask = exact(4)
    masked = exact(length)
    payload = bytes(b ^ mask[i & 3] for i, b in enumerate(masked))
    return opcode, payload


class LocalHAServer:
    """Real TCP server simulating HTTP REST + Supervisor + RFC 6455 WS."""

    def __init__(self, handler: Callable[[str, str, dict[str, str], bytes, socket.socket, bytearray], None]) -> None:
        self.handler = handler
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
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
            clen = int(headers.get("content-length", "0") or "0")
            while len(buf) < clen:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            body = bytes(buf[:clen])
            del buf[:clen]
            self.handler(method, target, headers, body, conn, buf)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


def _send_http(conn: socket.socket, status: int, body: bytes, content_type: str = "application/json") -> None:
    reason = {200: "OK", 400: "Bad Request", 401: "Unauthorized", 404: "Not Found", 500: "Error"}.get(status, "Status")
    headers = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: {content_type}\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    conn.sendall(headers + body)


class HAClientModeTests(unittest.TestCase):
    def test_modes_and_env_resolution(self) -> None:
        with mock.patch.dict(os.environ, {"SUPERVISOR_TOKEN": "sup-env-token"}, clear=False):
            addon = HAClient(supervisor_url="http://127.0.0.1:8000")
            self.assertEqual(addon.mode, "haos_addon")
            self.assertTrue(addon.supervisor_available)
            self.assertEqual(addon.core_rest_url, "http://127.0.0.1:8000/core/api")
            self.assertEqual(addon.core_ws_url, "ws://127.0.0.1:8000/core/websocket")

            standalone = HAClient(ha_url="http://10.0.0.5:8123", ha_token="long-lived-token")
            self.assertEqual(standalone.mode, "standalone")
            self.assertFalse(standalone.supervisor_available)
            self.assertEqual(standalone.core_rest_url, "http://10.0.0.5:8123/api")
            self.assertEqual(standalone.core_ws_url, "ws://10.0.0.5:8123/api/websocket")

        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                HAClient(ha_url="http://127.0.0.1:8123")


class HAClientHttpTests(unittest.TestCase):
    def test_haos_addon_rest_and_supervisor_envelope(self) -> None:
        recorded: list[tuple[str, str, str]] = []

        def handle(method, target, headers, body, conn, _buf):
            recorded.append((method, target, headers.get("authorization", "")))
            if target == "/core/api/config":
                _send_http(conn, 200, json.dumps({"version": "2026.1.0"}).encode())
            elif target == "/core/api/error_log":
                _send_http(conn, 200, b"2026-01-01 ERROR line1\n", content_type="text/plain; charset=utf-8")
            elif target == "/core/api/template":
                _send_http(conn, 200, b"42", content_type="text/plain")
            elif target == "/core/logs":
                # The real Supervisor compares Accept verbatim (text/plain or text/x-log).
                if headers.get("accept", "") != "text/plain":
                    _send_http(conn, 400, json.dumps({
                        "result": "error",
                        "message": "Invalid content type requested. Only text/plain and text/x-log supported for now.",
                    }).encode())
                else:
                    _send_http(conn, 200, b"core log line\n", content_type="text/plain; charset=utf-8")
            elif target == "/supervisor/info":
                _send_http(conn, 200, json.dumps({"result": "ok", "data": {"version": "2026.01.0"}}).encode())
            elif target == "/addons/core_mosquitto/logs":
                _send_http(conn, 200, b"mosquitto started\n", content_type="text/plain")
            elif target == "/addons/bad/restart":
                _send_http(conn, 200, json.dumps({"result": "error", "message": "addon failed"}).encode())
            elif target == "/core/api/states/missing":
                _send_http(conn, 404, json.dumps({"message": "Entity not found."}).encode())
            elif target == "/core/api/unauthorized":
                _send_http(conn, 401, b"401: Unauthorized", content_type="text/plain")
            else:
                _send_http(conn, 400, json.dumps({"message": "bad req"}).encode())

        srv = LocalHAServer(handle)
        self.addCleanup(srv.close)
        client = HAClient(supervisor_url=srv.url, supervisor_token="sup-secret")

        self.assertEqual(client.core_get("/config"), {"version": "2026.1.0"})
        self.assertEqual(client.core_get("/error_log"), "2026-01-01 ERROR line1\n")
        self.assertEqual(client.core_post("/template", {"template": "{{ 42 }}"}, expect_text=True), "42")
        self.assertEqual(client.supervisor_get("/supervisor/info"), {"version": "2026.01.0"})
        self.assertEqual(client.supervisor_get("/addons/core_mosquitto/logs"), "mosquitto started\n")
        self.assertEqual(client.supervisor_get("/core/logs"), "core log line\n")

        with self.assertRaises(BridgeError) as err_sup:
            client.supervisor_post("/addons/bad/restart", {})
        self.assertEqual((err_sup.exception.status, err_sup.exception.code), (502, "supervisor_error"))

        with self.assertRaises(BridgeError) as err_404:
            client.core_get("/states/missing")
        self.assertEqual((err_404.exception.status, err_404.exception.code), (404, "ha_not_found"))

        with self.assertRaises(BridgeError) as err_401:
            client.core_get("/unauthorized")
        self.assertEqual((err_401.exception.status, err_401.exception.code), (502, "ha_auth_failed"))

        self.assertTrue(all(auth == "Bearer sup-secret" for _, _, auth in recorded))

    def test_standalone_mode_and_timeout(self) -> None:
        def handle(method, target, headers, body, conn, _buf):
            if target == "/api/states":
                _send_http(conn, 200, json.dumps([{"entity_id": "light.salon"}]).encode())
            elif target == "/api/slow":
                time.sleep(0.4)
                _send_http(conn, 200, b"{}")

        srv = LocalHAServer(handle)
        self.addCleanup(srv.close)
        client = HAClient(ha_url=srv.url, ha_token="ha-secret", timeout=0.15)
        self.assertEqual(client.core_get("/states"), [{"entity_id": "light.salon"}])
        with self.assertRaises(BridgeError) as err_sup:
            client.supervisor_get("/supervisor/info")
        self.assertEqual((err_sup.exception.status, err_sup.exception.code), (501, "supervisor_unavailable"))
        with self.assertRaises(BridgeError) as err_to:
            client.core_get("/slow")
        self.assertEqual((err_to.exception.status, err_to.exception.code), (504, "ha_timeout"))


class HAClientWebSocketTests(unittest.TestCase):
    def test_ws_fragmentation_interleaved_ping_and_coalesced_greeting(self) -> None:
        observed: dict[str, object] = {}
        done = threading.Event()

        def handle(_method, target, headers, _body, conn, buf):
            try:
                observed["ws_path"] = target
                key = headers["sec-websocket-key"]
                accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
                handshake = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
                # Coalesce 101 headers and auth_required frame in one write.
                greeting = _ws_pack(0x1, json.dumps({"type": "auth_required", "ha_version": "2026.1.0"}).encode())
                conn.sendall(handshake + greeting)

                op, auth_raw = _ws_read_masked_frame(conn, buf)
                self.assertEqual(op, 0x1)
                observed["auth"] = json.loads(auth_raw)
                conn.sendall(_ws_pack(0x1, json.dumps({"type": "auth_ok"}).encode()))

                op, cmd_raw = _ws_read_masked_frame(conn, buf)
                self.assertEqual(op, 0x1)
                observed["cmd"] = json.loads(cmd_raw)

                full_reply = json.dumps({
                    "id": 1,
                    "type": "result",
                    "success": True,
                    "result": [{"entity_id": "light.salon", "area_id": "living"}],
                }).encode("utf-8")
                part1, part2, part3 = full_reply[:20], full_reply[20:50], full_reply[50:]
                # Fragmented text message with interleaved Ping frame in the middle.
                conn.sendall(_ws_pack(0x1, part1, fin=False))
                conn.sendall(_ws_pack(0x0, part2, fin=False))
                conn.sendall(_ws_pack(0x9, b"hb-123", fin=True))
                pong_op, pong_payload = _ws_read_masked_frame(conn, buf)
                observed["pong"] = (pong_op, pong_payload)
                conn.sendall(_ws_pack(0x0, part3, fin=True))

                close_op, _ = _ws_read_masked_frame(conn, buf)
                observed["close_op"] = close_op
            finally:
                done.set()

        srv = LocalHAServer(handle)
        self.addCleanup(srv.close)
        client = HAClient(ha_url=srv.url, ha_token="ws-token-123")
        res = client.ws_command("config/entity_registry/list", {"include_hidden": True})

        self.assertEqual(observed["ws_path"], "/api/websocket")
        self.assertEqual(observed["auth"], {"type": "auth", "access_token": "ws-token-123"})
        self.assertEqual(observed["cmd"], {"id": 1, "type": "config/entity_registry/list", "include_hidden": True})
        self.assertEqual(observed["pong"], (0xA, b"hb-123"))
        self.assertTrue(done.wait(2.0))
        self.assertEqual(observed["close_op"], 0x8)
        self.assertEqual(res, [{"entity_id": "light.salon", "area_id": "living"}])

    def test_ws_addon_path_bad_accept_auth_invalid_errors_and_size_limit(self) -> None:
        scenario = {"mode": "ok_addon"}

        def handle(_method, target, headers, _body, conn, buf):
            mode = scenario["mode"]
            if mode == "bad_accept":
                conn.sendall(
                    b"HTTP/1.1 101 Switching Protocols\r\n"
                    b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                    b"Sec-WebSocket-Accept: invalid==\r\n\r\n"
                )
                return
            key = headers["sec-websocket-key"]
            accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
            conn.sendall((
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode("ascii"))
            conn.sendall(_ws_pack(0x1, json.dumps({"type": "auth_required"}).encode()))
            _ws_read_masked_frame(conn, buf)
            if mode == "auth_invalid":
                conn.sendall(_ws_pack(0x1, json.dumps({"type": "auth_invalid", "message": "Invalid access token"}).encode()))
                return
            conn.sendall(_ws_pack(0x1, json.dumps({"type": "auth_ok"}).encode()))
            _ws_read_masked_frame(conn, buf)
            if mode == "not_found":
                conn.sendall(_ws_pack(0x1, json.dumps({
                    "id": 1, "type": "result", "success": False,
                    "error": {"code": "not_found", "message": "Entity missing"},
                }).encode()))
            elif mode == "too_large":
                # Header claiming > MAX_RESPONSE_BYTES without sending body.
                conn.sendall(struct.pack("!BBQ", 0x81, 127, MAX_RESPONSE_BYTES + 1))
            elif mode == "slow":
                time.sleep(0.4)
            else:
                conn.sendall(_ws_pack(0x1, json.dumps({
                    "id": 1, "type": "result", "success": True, "result": {"path": target},
                }).encode()))

        srv = LocalHAServer(handle)
        self.addCleanup(srv.close)

        addon = HAClient(supervisor_url=srv.url, supervisor_token="sup-tok", timeout=1.0)
        self.assertEqual(addon.ws_command("repairs/list_issues"), {"path": "/core/websocket"})

        scenario["mode"] = "bad_accept"
        with self.assertRaises(BridgeError) as e_acc:
            addon.ws_command("repairs/list_issues")
        self.assertEqual((e_acc.exception.status, e_acc.exception.code), (502, "ha_ws_handshake_failed"))

        scenario["mode"] = "auth_invalid"
        with self.assertRaises(BridgeError) as e_auth:
            addon.ws_command("repairs/list_issues")
        self.assertEqual((e_auth.exception.status, e_auth.exception.code), (502, "ha_auth_failed"))

        scenario["mode"] = "not_found"
        with self.assertRaises(BridgeError) as e_nf:
            addon.ws_command("config/entity_registry/get")
        self.assertEqual((e_nf.exception.status, e_nf.exception.code), (404, "ha_not_found"))

        scenario["mode"] = "too_large"
        with self.assertRaises(BridgeError) as e_big:
            addon.ws_command("repairs/list_issues")
        self.assertEqual((e_big.exception.status, e_big.exception.code), (502, "ha_ws_message_too_large"))

        scenario["mode"] = "slow"
        with self.assertRaises(BridgeError) as e_to:
            addon.ws_command("repairs/list_issues", timeout=0.1)
        self.assertEqual((e_to.exception.status, e_to.exception.code), (504, "ha_timeout"))


if __name__ == "__main__":
    unittest.main()
