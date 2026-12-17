# SPDX-License-Identifier: GPL-3.0-or-later
"""HTTP server of Keso Home Assistant Bridge (standard library only).

Checks client IP/CIDR allowlist, Bearer token (constant-time), request path
safety, Transfer-Encoding rejection, body size limits, query parameters and
JSON body schemas against :mod:`spec`, then invokes the operation handler.
``Bridge.handle`` requires no socket and can be tested directly.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import math
import re
import socket
import ssl
import threading
from collections.abc import Callable
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from . import spec

MAX_REQUEST_BYTES = 1024 * 1024
MAX_QUERY_PARAM_LENGTH = 65536
MIN_TOKEN_LENGTH = 32
DEFAULT_NETWORKS = "127.0.0.1, ::1"

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._~-]{1,256}$")
_INT_QUERY_RE = re.compile(r"^[+-]?[0-9]+$")


class BridgeError(Exception):
    """Error returned to the client as JSON with an HTTP status."""

    def __init__(self, status: int, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.status = status
        self.code = code
        self.message = message or code


@dataclass
class BridgeConfig:
    host: str
    port: int
    token: str
    allowed_networks: tuple[Network, ...]
    version: str = "0.0.0"
    tls_cert: str = ""
    tls_key: str = ""


def parse_networks(text: str) -> tuple[Network, ...]:
    """Parse "127.0.0.1, 10.0.0.0/24" into networks. Raises ValueError."""
    networks = []
    for item in text.replace(";", ",").split(","):
        item = item.strip()
        if item:
            networks.append(ipaddress.ip_network(item, strict=False))
    return tuple(networks)


def validate_config(config: BridgeConfig) -> None:
    """Refuse configurations that would expose the bridge without protection."""
    if len(config.token) < MIN_TOKEN_LENGTH:
        raise ValueError("Le jeton doit contenir au moins 32 caractères.")
    if not 0 <= config.port <= 65535:  # 0: any free port (tests)
        raise ValueError("Port invalide.")
    if not config.allowed_networks:
        raise ValueError("Indiquez au moins une adresse autorisée.")
    if bool(config.tls_cert) != bool(config.tls_key):
        raise ValueError("Le certificat TLS et sa clé vont ensemble.")


def client_allowed(address: str, networks: tuple[Network, ...]) -> bool:
    """Check whether ``address`` belongs to at least one allowed CIDR network."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip.version == net.version and ip in net for net in networks)


def _unsafe_path(path: str) -> bool:
    if not path.startswith("/"):
        return True
    for candidate in (path, unquote(path)):
        if "\\" in candidate or "\x00" in candidate:
            return True
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in candidate):
            return True
        parts = candidate.split("/")
        if any(segment in ("..", ".") for segment in parts):
            return True
        # Reject empty middle segments (//) while preserving an optional trailing slash.
        if any(segment == "" for segment in parts[1:-1]):
            return True
    return False


def validate_identifier(name: str, value: str) -> str:
    """Validate a decoded URL path placeholder as a safe simple identifier."""
    if not isinstance(value, str) or value in (".", "..") or not _IDENTIFIER_RE.fullmatch(value):
        raise BridgeError(400, "invalid_parameter", f"Identifiant {name} invalide.")
    return value


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Constante JSON non supportée : {token}")


def _coerce_query(name: str, kind: str, value: str) -> Any:
    if "\x00" in value or len(value) > MAX_QUERY_PARAM_LENGTH:
        raise BridgeError(400, "invalid_parameter", f"Paramètre {name} invalide.")
    try:
        if kind == "integer":
            if not _INT_QUERY_RE.fullmatch(value):
                raise ValueError(value)
            return int(value)
        if kind == "number":
            parsed = float(value)
            if not math.isfinite(parsed):
                raise ValueError(value)
            return parsed
        if kind == "boolean":
            lowered = value.lower()
            if lowered in ("true", "1"):
                return True
            if lowered in ("false", "0"):
                return False
            raise ValueError(value)
    except ValueError as error:
        raise BridgeError(400, "invalid_parameter", f"Paramètre {name} invalide.") from error
    return value


def _validate_body_value(name: str, schema: dict[str, Any], value: Any) -> None:
    expected = schema.get("type")
    if expected == "string":
        if not isinstance(value, str) or "\x00" in value:
            raise BridgeError(400, "invalid_field", f"Le champ {name} doit être une chaîne valide.")
    elif expected == "boolean":
        if not isinstance(value, bool):
            raise BridgeError(400, "invalid_field", f"Le champ {name} doit être un booléen.")
    elif expected == "integer":
        if not isinstance(value, int) or isinstance(value, bool):
            raise BridgeError(400, "invalid_field", f"Le champ {name} doit être un entier.")
    elif expected == "number":
        if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value):
            raise BridgeError(400, "invalid_field", f"Le champ {name} doit être un nombre fini.")
    elif expected == "array":
        if not isinstance(value, list):
            raise BridgeError(400, "invalid_field", f"Le champ {name} doit être une liste.")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(value):
                _validate_body_value(f"{name}[{idx}]", item_schema, item)
    elif expected == "object":
        if not isinstance(value, dict):
            raise BridgeError(400, "invalid_field", f"Le champ {name} doit être un objet JSON.")
    else:
        raise BridgeError(400, "invalid_field", f"Type de schéma inconnu pour {name}.")


Operations = dict[str, Callable[..., Any]]


def _make_handler(bridge: "Bridge") -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        timeout = 30
        server_version = "KesoHABridge"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            if bridge.log is not None:
                bridge.log(format % args)

        def _send(self, status: int, payload: Any) -> None:
            data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if status == 401:
                self.send_header("WWW-Authenticate", 'Bearer realm="keso-ha-bridge"')
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def _handle(self, method: str) -> None:
            try:
                if "Transfer-Encoding" in self.headers:
                    raise BridgeError(411, "length_required", "Transfer-Encoding non supporté ; Content-Length requis.")
                result = bridge.handle(
                    method,
                    self.path,
                    self.client_address[0],
                    self.headers.get("Authorization", ""),
                    self.headers.get("Content-Length"),
                    self.headers.get("Content-Type", ""),
                    self.rfile,
                )
                self._send(200, result)
            except BridgeError as error:
                # The request body may be unread or invalid: never reuse the connection.
                self.close_connection = True
                self._send(error.status, {"error": error.code, "message": error.message})
            except Exception as error:  # noqa: BLE001 - never leak tracebacks to clients
                self.close_connection = True
                if bridge.log is not None:
                    bridge.log("erreur interne : {!r}".format(error))
                self._send(500, {"error": "internal_error", "message": "Erreur interne du module."})

        def do_GET(self) -> None:  # noqa: N802
            self._handle("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._handle("POST")

        def do_PATCH(self) -> None:  # noqa: N802
            self._handle("PATCH")

        def do_DELETE(self) -> None:  # noqa: N802
            self._handle("DELETE")

        def do_PUT(self) -> None:  # noqa: N802
            self._handle("PUT")

    return Handler


class Bridge:
    def __init__(self, config: BridgeConfig, operations: Operations,
                 log: Callable[[str], None] | None = None) -> None:
        validate_config(config)
        self.config = config
        self.operations = operations
        self.log = log
        self.httpd: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None

    # -- request handling (no socket code, testable) ---------------------

    def handle(self, method: str, raw_path: str, client: str, authorization: str,
               content_length: str | None, content_type: str, stream: Any) -> Any:
        if not client_allowed(client, self.config.allowed_networks):
            raise BridgeError(403, "client_not_allowed", "Adresse cliente non autorisée.")
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(token.strip().encode(), self.config.token.encode()):
            raise BridgeError(401, "unauthorized", "Jeton Bearer manquant ou invalide.")

        split = urlsplit(raw_path)
        path = split.path
        if _unsafe_path(path):
            raise BridgeError(400, "invalid_path", "Chemin invalide.")
        if path == spec.OPENAPI_PATH:
            if method != "GET":
                raise BridgeError(405, "method_not_allowed", "Seul GET est accepté sur /openapi.json.")
            return spec.openapi_document(self.config.version)

        route, path_args, known = spec.match_route(method, path)
        if route is None:
            raise BridgeError(405 if known else 404, "method_not_allowed" if known else "not_found")

        args: dict[str, Any] = {
            key: validate_identifier(key, unquote(value))
            for key, value in path_args.items()
        }

        query = parse_qs(split.query, keep_blank_values=True)
        query_params = {param.name: param for param in route.params if param.location == "query"}
        unknown_query = sorted(set(query) - set(query_params))
        if unknown_query:
            raise BridgeError(400, "unknown_parameter", "Paramètres inconnus : " + ", ".join(unknown_query))
        for name, param in query_params.items():
            values = query.get(name)
            if not values or (param.required and values[-1] == ""):
                if param.required:
                    raise BridgeError(400, "missing_parameter", f"Paramètre obligatoire manquant : {name}")
                continue
            args[name] = _coerce_query(name, param.type, values[-1])

        body = self._read_body(route, content_length, content_type, stream)
        if body is not None:
            args["body"] = body

        operation = self.operations.get(route.operation_id)
        if operation is None:
            raise BridgeError(501, "not_implemented", "Opération pas encore disponible.")
        return operation(**args)

    def _read_body(self, route: spec.Route, content_length: str | None, content_type: str, stream: Any) -> dict | None:
        try:
            length = int(content_length or "0")
        except ValueError as error:
            raise BridgeError(400, "invalid_content_length") from error
        if length < 0:
            raise BridgeError(400, "invalid_content_length")
        if length > MAX_REQUEST_BYTES:
            if length <= 8 * MAX_REQUEST_BYTES:
                # Drain a moderately oversized body so the client reads 413 cleanly.
                remaining = length
                while remaining > 0:
                    chunk = stream.read(min(remaining, 65536))
                    if not chunk:
                        break
                    remaining -= len(chunk)
            raise BridgeError(413, "body_too_large", "Corps limité à 1 Mo.")
        raw = stream.read(length) if length else b""
        if route.body is None:
            if raw:
                raise BridgeError(400, "unexpected_body", "Cette route n'accepte pas de corps JSON.")
            return None
        if not raw:
            if route.body_required:
                raise BridgeError(400, "missing_field", "Champs obligatoires : " + ", ".join(route.body_required))
            return {}
        if content_type.split(";", 1)[0].strip().lower() != "application/json":
            raise BridgeError(415, "unsupported_media_type", "Corps attendu en application/json.")
        try:
            body = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
            raise BridgeError(400, "invalid_json", "Corps JSON invalide.") from error
        if not isinstance(body, dict):
            raise BridgeError(400, "invalid_body", "Le corps doit être un objet JSON.")
        unknown = sorted(set(body) - set(route.body))
        if unknown:
            raise BridgeError(400, "unknown_field", "Champs inconnus : " + ", ".join(unknown))
        missing = [name for name in route.body_required if name not in body]
        if missing:
            raise BridgeError(400, "missing_field", "Champs obligatoires : " + ", ".join(missing))
        for field_name, value in body.items():
            _validate_body_value(field_name, route.body[field_name], value)
        return body

    # -- lifecycle --------------------------------------------------------

    def _bind(self) -> ThreadingHTTPServer:
        class Server(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = False

        if ":" in self.config.host:
            Server.address_family = socket.AF_INET6
        httpd = Server((self.config.host, self.config.port), _make_handler(self))
        if self.config.tls_cert:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(self.config.tls_cert, self.config.tls_key)
            httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        return httpd

    def start_in_thread(self) -> None:
        self.httpd = self._bind()
        self.thread = threading.Thread(target=self.httpd.serve_forever, name="keso-ha-bridge", daemon=True)
        self.thread.start()

    def serve_forever(self) -> None:
        self.httpd = self._bind()
        try:
            self.httpd.serve_forever()
        finally:
            self.httpd.server_close()

    @property
    def address(self) -> tuple[str, int]:
        if self.httpd is None:
            return self.config.host, self.config.port
        host, port = self.httpd.server_address[:2]
        return str(host), int(port)

    def stop(self) -> None:
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None
        if self.thread is not None:
            self.thread.join(timeout=5)
            self.thread = None


__all__ = (
    "Bridge",
    "BridgeConfig",
    "BridgeError",
    "DEFAULT_NETWORKS",
    "MAX_REQUEST_BYTES",
    "MIN_TOKEN_LENGTH",
    "Network",
    "ThreadingHTTPServer",
    "client_allowed",
    "parse_networks",
    "validate_config",
    "validate_identifier",
)
