# SPDX-License-Identifier: GPL-3.0-or-later
"""HTTP server of Keso Bridge.

No ``bpy`` import here. The server checks the client address, the Bearer token
and the request size, then hands the operation to a dispatcher:

* with Blender's interface, ``MainThreadDispatcher`` queues the work and a
  ``bpy.app.timers`` callback runs it on the main thread, as the Blender API
  requires (``bpy`` is not thread-safe);
* in background mode (``blender -b``), the server runs in the main thread and
  calls the operation directly.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import queue
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from . import spec

MAX_REQUEST_BYTES = 1024 * 1024
FAST_TIMEOUT_S = 30.0
LONG_TIMEOUT_S = 600.0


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
    allowed_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    python_enabled: bool = False
    version: str = "0.0.0"
    tls_cert: str = ""
    tls_key: str = ""


def parse_networks(text: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Parse "127.0.0.1, 192.168.1.0/24" into networks. Raises ValueError."""
    networks = []
    for item in text.replace(";", ",").split(","):
        item = item.strip()
        if item:
            networks.append(ipaddress.ip_network(item, strict=False))
    return tuple(networks)


def is_loopback_host(host: str) -> bool:
    if host in ("localhost", ""):
        return host == "localhost"
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_config(config: BridgeConfig) -> None:
    """Refuse configurations that would expose Blender without protection."""
    if len(config.token) < 32:
        raise ValueError("Le jeton doit contenir au moins 32 caractères.")
    if not 0 <= config.port <= 65535:  # 0: any free port (tests)
        raise ValueError("Port invalide.")
    if not config.allowed_networks:
        raise ValueError("Indiquez au moins une adresse autorisée.")
    if bool(config.tls_cert) != bool(config.tls_key):
        raise ValueError("Le certificat TLS et sa clé vont ensemble.")


def client_allowed(address: str, networks: tuple) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip.version == net.version and ip in net for net in networks)


# --------------------------------------------------------------------------
# Dispatchers
# --------------------------------------------------------------------------

class _Job:
    __slots__ = ("fn", "done", "result", "error", "cancelled", "started")

    def __init__(self, fn: Callable[[], Any]) -> None:
        self.fn = fn
        self.done = threading.Event()
        self.result: Any = None
        self.error: BaseException | None = None
        self.cancelled = False
        self.started = False


class MainThreadDispatcher:
    """Run callables on Blender's main thread through a timer-drained queue."""

    def __init__(self) -> None:
        self._queue: queue.Queue[_Job] = queue.Queue()

    def __call__(self, fn: Callable[[], Any], timeout: float) -> Any:
        job = _Job(fn)
        self._queue.put(job)
        if not job.done.wait(timeout):
            job.cancelled = True
            if not job.started:
                raise BridgeError(504, "timeout", "Blender n'a pas traité la demande à temps (occupé ?).")
            job.done.wait()  # already running: its result still has to be returned
        if job.error is not None:
            raise job.error
        return job.result

    def drain(self, budget_s: float = 0.05) -> None:
        """Called from a bpy.app.timers callback on the main thread."""
        deadline = time.monotonic() + budget_s
        while True:
            try:
                job = self._queue.get_nowait()
            except queue.Empty:
                return
            if not job.cancelled:
                job.started = True
                try:
                    job.result = job.fn()
                except BaseException as error:  # noqa: BLE001 - relayed to the HTTP thread
                    job.error = error
            job.done.set()
            if time.monotonic() > deadline:
                return


def direct_dispatcher(fn: Callable[[], Any], timeout: float) -> Any:  # noqa: ARG001
    return fn()


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------

Operations = dict[str, Callable[..., Any]]


def _make_handler(bridge: "Bridge") -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "KesoBridge"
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
                self.send_header("WWW-Authenticate", 'Bearer realm="keso-bridge"')
            self.end_headers()
            self.wfile.write(data)

        def _error(self, error: BridgeError) -> None:
            self._send(error.status, {"error": error.code, "message": error.message})

        def _handle(self, method: str) -> None:
            try:
                self._send(200, bridge.handle(method, self.path, self.client_address[0],
                                              self.headers.get("Authorization", ""),
                                              self.headers.get("Content-Length"),
                                              self.headers.get("Content-Type", ""), self.rfile))
            except BridgeError as error:
                # The body may be unread: never reuse the connection after an error.
                self.close_connection = True
                self._error(error)
            except Exception as error:  # noqa: BLE001 - never leak a traceback to the client
                self.close_connection = True
                if bridge.log is not None:
                    bridge.log("erreur interne : {!r}".format(error))
                self._error(BridgeError(500, "internal_error", "Erreur interne du module."))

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
                 dispatch: Callable[[Callable[[], Any], float], Any],
                 log: Callable[[str], None] | None = None) -> None:
        validate_config(config)
        self.config = config
        self.operations = operations
        self.dispatch = dispatch
        self.log = log
        self.httpd: HTTPServer | None = None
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
        if "\\" in path or "/../" in path + "/" or "/./" in path + "/":
            raise BridgeError(400, "invalid_path")
        if path == spec.OPENAPI_PATH and method == "GET":
            return spec.openapi_document(self.config.python_enabled, self.config.version)

        route, path_args, known = spec.match_route(method, path)
        if route is None:
            raise BridgeError(405 if known else 404, "method_not_allowed" if known else "not_found")
        if route.python_only and not self.config.python_enabled:
            raise BridgeError(403, "python_disabled",
                              "L'exécution de Python est désactivée dans les préférences du module.")

        args: dict[str, Any] = {key: unquote(value) for key, value in path_args.items()}
        for param in route.params:
            if param.location != "query":
                continue
            values = parse_qs(split.query, keep_blank_values=True).get(param.name)
            if values:
                args[param.name] = _coerce(param.name, param.type, values[-1])
        body = self._read_body(route, content_length, content_type, stream)
        if body is not None:
            args["body"] = body

        operation = self.operations.get(route.operation_id)
        if operation is None:
            raise BridgeError(501, "not_implemented")
        timeout = LONG_TIMEOUT_S if route.long_running else FAST_TIMEOUT_S
        return self.dispatch(lambda: operation(**args), timeout)

    def _read_body(self, route: spec.Route, content_length: str | None, content_type: str, stream: Any) -> dict | None:
        try:
            length = int(content_length or "0")
        except ValueError as error:
            raise BridgeError(400, "invalid_content_length") from error
        if length < 0:
            raise BridgeError(400, "invalid_content_length")
        if length > MAX_REQUEST_BYTES:
            if length <= 8 * MAX_REQUEST_BYTES:
                # Swallow a moderately large body so the client reads the 413
                # instead of a reset connection.
                remaining = length
                while remaining > 0:
                    chunk = stream.read(min(remaining, 65536))
                    if not chunk:
                        break
                    remaining -= len(chunk)
            raise BridgeError(413, "body_too_large", "Corps limité à 1 Mo.")
        raw = stream.read(length) if length else b""
        if route.body is None:
            return None
        if not raw:
            if route.body_required:
                raise BridgeError(400, "body_required", "Champs obligatoires : " + ", ".join(route.body_required))
            return {}
        if "json" not in content_type.lower():
            raise BridgeError(415, "unsupported_media_type", "Corps attendu en application/json.")
        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise BridgeError(400, "invalid_json") from error
        if not isinstance(body, dict):
            raise BridgeError(400, "invalid_body", "Le corps doit être un objet JSON.")
        unknown = sorted(set(body) - set(route.body))
        if unknown:
            raise BridgeError(400, "unknown_field", "Champs inconnus : " + ", ".join(unknown))
        missing = [name for name in route.body_required if name not in body]
        if missing:
            raise BridgeError(400, "missing_field", "Champs obligatoires : " + ", ".join(missing))
        return body

    # -- lifecycle --------------------------------------------------------

    def _bind(self, threaded: bool) -> HTTPServer:
        host = self.config.host
        server_class = ThreadingHTTPServer if threaded else HTTPServer

        class Server(server_class):  # type: ignore[valid-type, misc]
            daemon_threads = True
            allow_reuse_address = False

        if ":" in host:
            import socket

            Server.address_family = socket.AF_INET6
        httpd = Server((host, self.config.port), _make_handler(self))
        if self.config.tls_cert:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(self.config.tls_cert, self.config.tls_key)
            httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        return httpd

    def start_in_thread(self) -> None:
        """Interactive Blender: HTTP in a daemon thread, work on the main thread."""
        self.httpd = self._bind(threaded=True)
        self.thread = threading.Thread(target=self.httpd.serve_forever, name="keso-bridge", daemon=True)
        self.thread.start()

    def serve_blocking(self) -> None:
        """Background mode: one request at a time, in the calling (main) thread."""
        self.httpd = self._bind(threaded=False)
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


def _coerce(name: str, kind: str, value: str) -> Any:
    try:
        if kind == "integer":
            return int(value)
        if kind == "number":
            return float(value)
        if kind == "boolean":
            if value.lower() in ("true", "1"):
                return True
            if value.lower() in ("false", "0"):
                return False
            raise ValueError(value)
    except ValueError as error:
        raise BridgeError(400, "invalid_parameter", "Paramètre {} invalide.".format(name)) from error
    return value


__all__ = (
    "Bridge", "BridgeConfig", "BridgeError", "MainThreadDispatcher", "direct_dispatcher",
    "is_loopback_host", "parse_networks", "validate_config",
)
