# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests for the HTTP server and OpenAPI 3.0.3 spec of Keso HA Bridge."""

from __future__ import annotations

import http.client
import io
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
REPO = HERE.parents[2]

from keso_ha_bridge import spec  # noqa: E402
from keso_ha_bridge.server import (  # noqa: E402
    MAX_REQUEST_BYTES,
    Bridge,
    BridgeConfig,
    BridgeError,
    _validate_body_value,
    client_allowed,
    parse_networks,
    validate_config,
)

TOKEN = "h" * 40
AUTH = "Bearer " + TOKEN
LOCAL = "127.0.0.1"


def make_bridge(operations: dict | None = None, *, allow: str = "127.0.0.1, ::1") -> Bridge:
    config = BridgeConfig("127.0.0.1", 0, TOKEN, parse_networks(allow), version="0.1.0")
    ops = {
        "get_status": lambda: {"ok": True},
        "list_integrations": lambda **kw: kw,
        "get_trace": lambda **kw: kw,
        "get_entity_details": lambda entity_id: {"entity_id": entity_id},
        "write_config_file": lambda body: body,
        "check_config": lambda body: {"checked": body},
        "manage_area": lambda body: body,
        "save_automation_config": lambda automation_id, body: {"automation_id": automation_id, "body": body},
        "delete_automation_config": lambda automation_id: {"deleted": automation_id},
        "list_registries": lambda **kw: kw,
    }
    ops.update(operations or {})
    return Bridge(config, ops)


def call(
    bridge: Bridge,
    method: str,
    path: str,
    body: bytes | None = None,
    *,
    client: str = LOCAL,
    auth: str = AUTH,
    content_type: str = "application/json",
    length: int | None = None,
):
    data = body or b""
    return bridge.handle(
        method,
        path,
        client,
        auth,
        str(len(data) if length is None else length),
        content_type,
        io.BytesIO(data),
    )


class ConfigTests(unittest.TestCase):
    def test_validate_config_constraints(self) -> None:
        nets = parse_networks("127.0.0.1, 10.0.0.0/24")
        with self.assertRaises(ValueError):
            validate_config(BridgeConfig("127.0.0.1", 0, "short-token", nets))
        with self.assertRaises(ValueError):
            validate_config(BridgeConfig("127.0.0.1", -1, TOKEN, nets))
        with self.assertRaises(ValueError):
            validate_config(BridgeConfig("127.0.0.1", 65536, TOKEN, nets))
        with self.assertRaises(ValueError):
            validate_config(BridgeConfig("127.0.0.1", 0, TOKEN, ()))
        with self.assertRaises(ValueError):
            validate_config(BridgeConfig("127.0.0.1", 0, TOKEN, nets, tls_cert="cert.pem", tls_key=""))

    def test_client_allowed_ipv4_ipv6_and_mapped(self) -> None:
        nets = parse_networks("127.0.0.1, 10.0.0.0/24, ::1, fe80::/64")
        self.assertTrue(client_allowed("127.0.0.1", nets))
        self.assertTrue(client_allowed("10.0.0.42", nets))
        self.assertTrue(client_allowed("::1", nets))
        self.assertTrue(client_allowed("::ffff:127.0.0.1", nets))
        self.assertTrue(client_allowed("::ffff:10.0.0.99", nets))
        self.assertTrue(client_allowed("fe80::1%eth0", nets))
        self.assertFalse(client_allowed("198.51.100.4", nets))
        self.assertFalse(client_allowed("not-an-ip", nets))


class HandleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.bridge = make_bridge()

    def assertBridgeError(self, status: int, code: str, fn, *args, **kwargs) -> None:  # noqa: N802
        with self.assertRaises(BridgeError) as caught:
            fn(*args, **kwargs)
        self.assertEqual((caught.exception.status, caught.exception.code), (status, code))

    def test_auth_and_ip_filtering(self) -> None:
        self.assertEqual(call(self.bridge, "GET", "/api/v1/status"), {"ok": True})
        self.assertBridgeError(401, "unauthorized", call, self.bridge, "GET", "/api/v1/status", auth="")
        self.assertBridgeError(
            401, "unauthorized", call, self.bridge, "GET", "/api/v1/status", auth="Basic " + TOKEN
        )
        self.assertBridgeError(
            401, "unauthorized", call, self.bridge, "GET", "/api/v1/status", auth="Bearer " + "x" * 40
        )
        self.assertBridgeError(
            403, "client_not_allowed", call, self.bridge, "GET", "/api/v1/status", client="198.51.100.12"
        )

    def test_path_safety_and_routing(self) -> None:
        for bad in (
            "/api/v1/../status",
            "/api/v1/entities/detail/%2e%2e",
            "/api/v1/entities/detail/a%5Cb",
            "/api/v1\\status",
            "/api/v1/entities/detail/light%00a",
            "/api/v1//status",
        ):
            self.assertBridgeError(400, "invalid_path", call, self.bridge, "GET", bad)
        self.assertBridgeError(
            400, "invalid_parameter", call, self.bridge, "GET", "/api/v1/entities/detail/light.a%2Fb"
        )
        self.assertBridgeError(404, "not_found", call, self.bridge, "GET", "/api/v1/unknown")
        self.assertBridgeError(405, "method_not_allowed", call, self.bridge, "PUT", "/api/v1/status")
        self.assertBridgeError(405, "method_not_allowed", call, self.bridge, "POST", "/openapi.json")
        self.assertBridgeError(501, "not_implemented", call, self.bridge, "GET", "/api/v1/health")

    def test_query_validation(self) -> None:
        res = call(self.bridge, "GET", "/api/v1/integrations?domain=mqtt&only_errors=true")
        self.assertEqual(res, {"domain": "mqtt", "only_errors": True})
        res_reg = call(self.bridge, "GET", "/api/v1/registries?kind=areas&limit=25")
        self.assertEqual(res_reg, {"kind": "areas", "limit": 25})

        self.assertBridgeError(
            400, "missing_parameter", call, self.bridge, "GET", "/api/v1/traces/detail?domain=automation"
        )
        self.assertBridgeError(
            400, "missing_parameter", call, self.bridge, "GET", "/api/v1/registries?kind="
        )
        self.assertBridgeError(
            400, "unknown_parameter", call, self.bridge, "GET", "/api/v1/integrations?unexpected=1"
        )
        self.assertBridgeError(
            400, "invalid_parameter", call, self.bridge, "GET", "/api/v1/integrations?only_errors=yes"
        )
        self.assertBridgeError(
            400, "invalid_parameter", call, self.bridge, "GET", "/api/v1/registries?kind=areas&limit=1.5"
        )

    def test_body_validation_and_limits(self) -> None:
        # Empty body allowed for optional-only POST routes.
        self.assertEqual(call(self.bridge, "POST", "/api/v1/config/check", b""), {"checked": {}})

        # Valid POST body
        valid = json.dumps({"path": "automations.yaml", "content": "[]", "validate_after_write": False}).encode()
        self.assertEqual(
            call(self.bridge, "POST", "/api/v1/config/file", valid),
            {"path": "automations.yaml", "content": "[]", "validate_after_write": False},
        )

        # Reject additionalProperties
        self.assertBridgeError(
            400,
            "unknown_field",
            call,
            self.bridge,
            "POST",
            "/api/v1/config/file",
            json.dumps({"path": "a.yaml", "content": "x", "extra": 1}).encode(),
        )
        # Reject missing required field
        self.assertBridgeError(
            400,
            "missing_field",
            call,
            self.bridge,
            "POST",
            "/api/v1/config/file",
            json.dumps({"path": "a.yaml"}).encode(),
        )
        # Reject wrong field types, array item types, NaN and GET/DELETE bodies
        self.assertBridgeError(
            400,
            "invalid_field",
            call,
            self.bridge,
            "POST",
            "/api/v1/config/file",
            json.dumps({"path": "a.yaml", "content": "x", "validate_after_write": "true"}).encode(),
        )
        self.assertBridgeError(
            400,
            "invalid_field",
            call,
            self.bridge,
            "POST",
            "/api/v1/registries/areas",
            json.dumps({"action": "create", "aliases": ["living", 42]}).encode(),
        )
        self.assertBridgeError(
            400,
            "invalid_json",
            call,
            self.bridge,
            "POST",
            "/api/v1/automations/auto_1",
            b'{"config":{"x":NaN}}',
        )
        self.assertBridgeError(
            400,
            "unexpected_body",
            call,
            self.bridge,
            "DELETE",
            "/api/v1/automations/auto_1",
            b"{}",
        )
        self.assertBridgeError(
            415,
            "unsupported_media_type",
            call,
            self.bridge,
            "POST",
            "/api/v1/config/file",
            b'{"path":"a.yaml","content":"x"}',
            content_type="text/plain",
        )
        big = b"{" + b" " * (MAX_REQUEST_BYTES + 10) + b"}"
        self.assertBridgeError(413, "body_too_large", call, self.bridge, "POST", "/api/v1/config/file", big)

    def test_reject_bool_for_integer_and_number(self) -> None:
        for kind in ("integer", "number"):
            for val in (True, False):
                with self.assertRaises(BridgeError) as caught:
                    _validate_body_value("count", {"type": kind}, val)
                self.assertEqual((caught.exception.status, caught.exception.code), (400, "invalid_field"))
        with self.assertRaises(BridgeError):
            _validate_body_value("ratio", {"type": "number"}, float("nan"))
        _validate_body_value("count", {"type": "integer"}, 10)
        _validate_body_value("ratio", {"type": "number"}, 1.5)


class HttpServerTests(unittest.TestCase):
    def test_real_socket_security_headers_and_errors(self) -> None:
        bridge = make_bridge()
        bridge.start_in_thread()
        self.addCleanup(bridge.stop)
        host, port = bridge.address

        req = urllib.request.Request(f"http://{host}:{port}/api/v1/status", headers={"Authorization": AUTH})
        with urllib.request.urlopen(req, timeout=10) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.headers["Cache-Control"], "no-store")
            self.assertEqual(resp.headers["X-Content-Type-Options"], "nosniff")
            self.assertEqual(json.loads(resp.read()), {"ok": True})

        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(f"http://{host}:{port}/api/v1/status", timeout=10)
        self.assertEqual(caught.exception.code, 401)
        self.assertEqual(caught.exception.headers["WWW-Authenticate"], 'Bearer realm="keso-ha-bridge"')
        caught.exception.close()

        conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            conn.request(
                "POST",
                "/api/v1/config/check",
                body=b"0\r\n\r\n",
                headers={"Authorization": AUTH, "Transfer-Encoding": "chunked"},
            )
            resp = conn.getresponse()
            body = json.loads(resp.read())
            self.assertEqual(resp.status, 411)
            self.assertEqual(body["error"], "length_required")
            self.assertEqual(resp.getheader("Connection"), "close")
        finally:
            conn.close()

    def test_tls_bind_requires_tls12_minimum(self) -> None:
        config = BridgeConfig(
            "127.0.0.1",
            0,
            TOKEN,
            parse_networks("127.0.0.1"),
            version="0.1.0",
            tls_cert="cert.pem",
            tls_key="key.pem",
        )
        bridge = Bridge(config, {})
        fake_httpd = mock.Mock()
        fake_httpd.socket = socket.socket()
        fake_ctx = mock.Mock()
        try:
            with mock.patch("keso_ha_bridge.server.ThreadingHTTPServer", return_value=fake_httpd), \
                    mock.patch("keso_ha_bridge.server.ssl.SSLContext", return_value=fake_ctx) as ctx_cls:
                bridge._bind()
            ctx_cls.assert_called_once_with(ssl.PROTOCOL_TLS_SERVER)
            self.assertEqual(fake_ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
            fake_ctx.load_cert_chain.assert_called_once_with("cert.pem", "key.pem")
            fake_ctx.wrap_socket.assert_called_once()
        finally:
            fake_httpd.socket.close()


class SpecTests(unittest.TestCase):
    def test_route_table_and_openapi_constraints(self) -> None:
        self.assertEqual(len(spec.ROUTES), 39)
        ids = [route.operation_id for route in spec.ROUTES]
        self.assertEqual(len(set(ids)), 39)
        keys = [(route.method, route.path) for route in spec.ROUTES]
        self.assertEqual(len(set(keys)), 39)
        for op_id in ids:
            self.assertRegex(op_id, r"^[a-z][a-z0-9_]*$")
            self.assertLessEqual(len(op_id), 48)
            self.assertNotEqual(op_id, "call")

        for route in spec.ROUTES:
            param_names = [p.name for p in route.params]
            self.assertEqual(len(param_names), len(set(param_names)))
            self.assertNotIn("body", param_names)
            placeholders = re.findall(r"\{([^}]+)\}", route.path)
            path_params = [p.name for p in route.params if p.location == "path" and p.required]
            self.assertEqual(placeholders, path_params)
            if route.method in ("GET", "DELETE"):
                self.assertIsNone(route.body, route.operation_id)
            if route.method == "POST":
                self.assertIsNotNone(route.body, route.operation_id)

        doc = spec.openapi_document("0.1.0")
        self.assertEqual(doc["openapi"], "3.0.3")
        text = json.dumps(doc)
        for forbidden in ('"nullable"', '"readOnly"', '"oneOf"', '"anyOf"', '"allOf"', '"binary"', '"byte"'):
            self.assertNotIn(forbidden, text)

    def test_match_route_parameterized_endpoints(self) -> None:
        route, args, known = spec.match_route("GET", "/api/v1/entities/detail/light.salon_1")
        self.assertTrue(known)
        self.assertIsNotNone(route)
        self.assertEqual(route.operation_id, "get_entity_details")
        self.assertEqual(args, {"entity_id": "light.salon_1"})

        route2, args2, _ = spec.match_route("GET", "/api/v1/supervisor/addons/core_mosquitto/logs")
        self.assertEqual(route2.operation_id, "get_addon_logs")
        self.assertEqual(args2, {"slug": "core_mosquitto"})

        route3, args3, _ = spec.match_route("POST", "/api/v1/supervisor/addons/core_mosquitto/action")
        self.assertEqual(route3.operation_id, "addon_action")
        self.assertEqual(args3, {"slug": "core_mosquitto"})

    def test_keso_parse_document_and_mcp_tools(self) -> None:
        tsx = shutil.which("tsx", path=str(REPO / "node_modules" / ".bin"))
        if tsx is None or not (REPO / "src" / "discovery" / "parse.ts").is_file():
            self.skipTest("tsx ou src/discovery/parse.ts indisponible")
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "openapi.json"
            doc.write_text(json.dumps(spec.openapi_document("0.1.0")), encoding="utf-8")
            script = Path(tmp) / "check.ts"
            script.write_text(
                "import { readFileSync } from 'node:fs';\n"
                "import { parseDocument } from " + json.dumps((REPO / "src/discovery/parse.ts").as_uri()) + ";\n"
                "import { connectorOperationTools } from " + json.dumps((REPO / "src/mcp/operations.ts").as_uri()) + ";\n"
                "const doc = JSON.parse(readFileSync(process.argv[2], 'utf8'));\n"
                "const allowed = (p: string) => p === '/openapi.json' || p.startsWith('/api/v1/');\n"
                "const res = parseDocument(doc, 'homeassistant', allowed);\n"
                "const tools = connectorOperationTools({\n"
                "  id: 'homeassistant', scheme: 'http', host: '127.0.0.1', port: 8767,\n"
                "  pathPatterns: ['/api/v1/'], timeoutMs: 30000, maxBodyBytes: 1048576,\n"
                "  secret: null, operations: res.operations,\n"
                "});\n"
                "console.log(JSON.stringify({ n: res.operations.length, w: res.warnings, t: tools.length }));\n",
                encoding="utf-8",
            )
            done = subprocess.run(
                [tsx, str(script), str(doc)],
                capture_output=True,
                text=True,
                cwd=REPO,
                timeout=120,
                shell=False,
                check=False,
            )
        self.assertEqual(done.returncode, 0, done.stderr)
        result = json.loads(done.stdout.strip().splitlines()[-1])
        self.assertEqual(result, {"n": 39, "w": [], "t": 39})


if __name__ == "__main__":
    unittest.main()
