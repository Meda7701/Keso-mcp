# SPDX-License-Identifier: GPL-3.0-or-later
"""Home Assistant REST, WebSocket (RFC 6455) and Supervisor client.

Standard library only. Supports both:

* **HAOS Add-on mode** (``SUPERVISOR_TOKEN`` / ``supervisor_token``):
  Supervisor API at ``http://supervisor`` (default), Core REST at
  ``<supervisor_url>/core/api`` and Core WebSocket at
  ``ws(s)://<supervisor_host>/core/websocket``.
* **Standalone mode** (``ha_url`` + ``ha_token``):
  Core REST at ``<ha_url>/api``, Core WebSocket at ``<ha_url>/api/websocket``,
  with ``supervisor_available = False`` (Supervisor calls raise HTTP 501).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import math
import os
import socket
import ssl
import struct
import time
from typing import Any
from urllib.parse import urlencode, urlsplit

from .server import BridgeError

DEFAULT_SUPERVISOR_URL = "http://supervisor"
DEFAULT_HA_URL = "http://127.0.0.1:8123"
DEFAULT_TIMEOUT_S = 30.0
MAX_RESPONSE_BYTES = 16 * 1024 * 1024  # 16 MiB
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

_OP_CONTINUATION = 0x0
_OP_TEXT = 0x1
_OP_BINARY = 0x2
_OP_CLOSE = 0x8
_OP_PING = 0x9
_OP_PONG = 0xA


def _normalize_base_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL Home Assistant manquante.")
    cleaned = url.strip()
    if any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in cleaned):
        raise ValueError("URL Home Assistant invalide.")
    parts = urlsplit(cleaned)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("L'URL doit utiliser http:// ou https:// avec un hôte valide.")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("L'URL de base ne doit contenir ni identifiants ni paramètres.")
    # Trigger port validation if present.
    _ = parts.port
    if "\\" in parts.path or any(seg in (".", "..") for seg in parts.path.split("/")):
        raise ValueError("Chemin d'URL de base invalide.")
    base_path = parts.path.rstrip("/")
    return f"{parts.scheme}://{parts.netloc}{base_path}"


def _to_ws_url(http_url: str) -> str:
    if http_url.startswith("https://"):
        return "wss://" + http_url[len("https://"):]
    if http_url.startswith("http://"):
        return "ws://" + http_url[len("http://"):]
    raise ValueError("URL HTTP attendue pour la conversion WebSocket.")


def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise BridgeError(504, "ha_timeout", "Délai dépassé lors de la communication avec Home Assistant.")
    return left


def _validate_endpoint(endpoint: str) -> str:
    if not isinstance(endpoint, str) or not endpoint.startswith("/"):
        raise BridgeError(400, "invalid_path", "Le chemin d'API Home Assistant doit commencer par '/'.")
    if any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in endpoint) or "\\" in endpoint:
        raise BridgeError(400, "invalid_path", "Chemin d'API Home Assistant invalide.")
    raw_path = endpoint.split("?", 1)[0]
    if any(seg in (".", "..") for seg in raw_path.split("/")):
        raise BridgeError(400, "invalid_path", "Traversée de chemin interdite dans l'appel Home Assistant.")
    return endpoint


def _build_target(base_url: str, endpoint: str, query: dict[str, Any] | None = None) -> tuple[str, str, int, str]:
    clean_endpoint = _validate_endpoint(endpoint)
    base = urlsplit(base_url)
    base_path = base.path.rstrip("/")
    ep_path, _, ep_query = clean_endpoint.partition("?")
    full_path = f"{base_path}{ep_path}" or "/"
    query_parts = [ep_query] if ep_query else []
    if query:
        filtered = {k: str(v) for k, v in query.items() if v is not None}
        if filtered:
            query_parts.append(urlencode(filtered))
    request_path = full_path + ("?" + "&".join(query_parts) if query_parts else "")
    port = base.port or (443 if base.scheme == "https" else 80)
    assert base.hostname is not None
    return base.scheme, base.hostname, port, request_path


def _ssl_context(*, verify_tls: bool) -> ssl.SSLContext:
    if verify_tls:
        context = ssl.create_default_context()
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _connect_http(scheme: str, host: str, port: int, deadline: float,
                  *, verify_tls: bool) -> http.client.HTTPConnection:
    timeout = _remaining(deadline)
    if scheme == "https":
        context = _ssl_context(verify_tls=verify_tls)

        class DeadlineHTTPS(http.client.HTTPSConnection):
            def connect(self) -> None:
                sock = socket.create_connection((host, port), _remaining(deadline))
                sock.settimeout(_remaining(deadline))
                self.sock = context.wrap_socket(sock, server_hostname=host)

        return DeadlineHTTPS(host, port, timeout=timeout, context=context)

    class DeadlineHTTP(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = socket.create_connection((host, port), _remaining(deadline))

    return DeadlineHTTP(host, port, timeout=timeout)


def _extract_error_message(raw_bytes: bytes, content_type: str, status: int) -> str:
    if content_type == "application/json" or raw_bytes.lstrip().startswith(b"{"):
        try:
            decoded = json.loads(raw_bytes.decode("utf-8"))
            if isinstance(decoded, dict):
                msg = decoded.get("message") or decoded.get("error")
                if isinstance(msg, str) and msg.strip():
                    return msg.strip()[:300]
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if text:
        return text[:300]
    return f"Réponse HTTP {status} de Home Assistant."


def _mask_payload(payload: bytes) -> tuple[bytes, bytes]:
    mask = os.urandom(4)
    length = len(payload)
    masked = bytearray(payload)
    for idx in range(length):
        masked[idx] ^= mask[idx & 3]
    return mask, bytes(masked)


class _WSConnection:
    """Minimal RFC 6455 buffered WebSocket client over a raw TCP/TLS socket."""

    def __init__(self, sock: socket.socket, deadline: float) -> None:
        self.sock = sock
        self.deadline = deadline
        self._buf = bytearray()
        self._closed = False

    def read_until(self, marker: bytes, max_bytes: int = 65536) -> bytes:
        while True:
            pos = self._buf.find(marker)
            if pos != -1:
                end = pos + len(marker)
                data = bytes(self._buf[:end])
                del self._buf[:end]
                return data
            if len(self._buf) >= max_bytes:
                raise BridgeError(502, "ha_ws_handshake_failed", "En-tête WebSocket trop volumineux.")
            self.sock.settimeout(_remaining(self.deadline))
            chunk = self.sock.recv(4096)
            if not chunk:
                raise BridgeError(502, "ha_ws_handshake_failed", "Connexion fermée pendant le handshake WebSocket.")
            self._buf.extend(chunk)

    def read_exact(self, count: int) -> bytes:
        while len(self._buf) < count:
            self.sock.settimeout(_remaining(self.deadline))
            chunk = self.sock.recv(max(4096, count - len(self._buf)))
            if not chunk:
                raise BridgeError(502, "ha_ws_closed", "Connexion WebSocket interrompue par Home Assistant.")
            self._buf.extend(chunk)
        data = bytes(self._buf[:count])
        del self._buf[:count]
        return data

    def send_frame(self, opcode: int, payload: bytes = b"") -> None:
        length = len(payload)
        first = 0x80 | (opcode & 0x0F)
        if length < 126:
            header = struct.pack("!BB", first, 0x80 | length)
        elif length <= 65535:
            header = struct.pack("!BBH", first, 0x80 | 126, length)
        else:
            header = struct.pack("!BBQ", first, 0x80 | 127, length)
        mask, masked = _mask_payload(payload)
        self.sock.settimeout(_remaining(self.deadline))
        self.sock.sendall(header + mask + masked)

    def send_json(self, obj: dict[str, Any]) -> None:
        data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_frame(_OP_TEXT, data)

    def recv_json(self) -> dict[str, Any]:
        assembling: bytearray | None = None
        total_size = 0
        while True:
            b1, b2 = self.read_exact(2)
            fin = bool(b1 & 0x80)
            rsv = (b1 >> 4) & 0x07
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if rsv != 0:
                raise BridgeError(502, "ha_ws_protocol_error", "Bit RSV WebSocket non supporté.")
            if masked:
                raise BridgeError(502, "ha_ws_protocol_error", "Trame serveur WebSocket masquée interdite par RFC 6455.")
            if length == 126:
                length = struct.unpack("!H", self.read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self.read_exact(8))[0]

            if opcode >= 0x8:
                if not fin or length > 125:
                    raise BridgeError(502, "ha_ws_protocol_error", "Trame de contrôle WebSocket invalide.")
                ctrl = self.read_exact(length) if length else b""
                if opcode == _OP_CLOSE:
                    self._send_close_silently()
                    raise BridgeError(502, "ha_ws_closed", "Home Assistant a fermé la session WebSocket.")
                if opcode == _OP_PING:
                    self.send_frame(_OP_PONG, ctrl)
                    continue
                if opcode == _OP_PONG:
                    continue
                raise BridgeError(502, "ha_ws_protocol_error", f"Opcode de contrôle inconnu : {opcode}")

            if opcode == _OP_CONTINUATION:
                if assembling is None:
                    raise BridgeError(502, "ha_ws_protocol_error", "Trame de continuation inattendue.")
            elif opcode in (_OP_TEXT, _OP_BINARY):
                if assembling is not None:
                    raise BridgeError(502, "ha_ws_protocol_error", "Nouvelle trame de données avant fin de fragmentation.")
                assembling = bytearray()
            else:
                raise BridgeError(502, "ha_ws_protocol_error", f"Opcode WebSocket inconnu : {opcode}")

            if total_size + length > MAX_RESPONSE_BYTES:
                raise BridgeError(502, "ha_ws_message_too_large", "Message WebSocket dépassant la limite de 16 Mio.")
            if length:
                assembling.extend(self.read_exact(length))
                total_size += length

            if fin:
                try:
                    decoded = json.loads(bytes(assembling).decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as error:
                    raise BridgeError(502, "ha_invalid_json", "Réponse WebSocket JSON invalide.") from error
                if not isinstance(decoded, dict):
                    raise BridgeError(502, "ha_invalid_json", "Objet JSON attendu sur le WebSocket.")
                return decoded

    def _send_close_silently(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.send_frame(_OP_CLOSE, struct.pack("!H", 1000))
        except (OSError, BridgeError):
            pass

    def close(self) -> None:
        self._send_close_silently()
        try:
            self.sock.close()
        except OSError:
            pass


class HAClient:
    """Client for Home Assistant Core REST/WebSocket and Supervisor REST APIs."""

    def __init__(
        self,
        *,
        ha_url: str = "",
        ha_token: str = "",
        supervisor_url: str = "",
        supervisor_token: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_S,
        verify_tls: bool = True,
    ) -> None:
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Le délai timeout doit être un nombre positif.")
        self.timeout = float(timeout)
        self.verify_tls = bool(verify_tls)

        clean_ha_token = ha_token.strip()
        if supervisor_token is None:
            clean_sup_token = "" if clean_ha_token else os.environ.get("SUPERVISOR_TOKEN", "").strip()
        else:
            clean_sup_token = supervisor_token.strip()

        if clean_sup_token:
            self.mode = "haos_addon"
            self.supervisor_available = True
            self.supervisor_url = _normalize_base_url(supervisor_url or DEFAULT_SUPERVISOR_URL)
            self.supervisor_token = clean_sup_token
            if ha_url.strip():
                base_core = _normalize_base_url(ha_url)
                self.core_rest_url = base_core + "/api"
                self.core_ws_url = _to_ws_url(base_core + "/api/websocket")
            else:
                self.core_rest_url = self.supervisor_url + "/core/api"
                self.core_ws_url = _to_ws_url(self.supervisor_url + "/core/websocket")
            self.core_token = clean_ha_token or clean_sup_token
        else:
            if not clean_ha_token:
                raise ValueError("Un jeton Home Assistant (ha_token ou supervisor_token) est requis.")
            self.mode = "standalone"
            self.supervisor_available = False
            self.supervisor_url = ""
            self.supervisor_token = ""
            base_core = _normalize_base_url(ha_url or DEFAULT_HA_URL)
            self.core_rest_url = base_core + "/api"
            self.core_ws_url = _to_ws_url(base_core + "/api/websocket")
            self.core_token = clean_ha_token

    # -- REST helpers -----------------------------------------------------

    def _http_request(
        self,
        base_url: str,
        token: str,
        method: str,
        endpoint: str,
        *,
        body: Any = None,
        query: dict[str, Any] | None = None,
        expect_text: bool = False,
        timeout: float | None = None,
        is_supervisor: bool = False,
    ) -> Any:
        eff_timeout = self.timeout if timeout is None else float(timeout)
        deadline = time.monotonic() + eff_timeout
        scheme, host, port, req_path = _build_target(base_url, endpoint, query)

        encoded_body: bytes | None = None
        headers = {
            "Authorization": f"Bearer {token}",
            "User-Agent": "keso-ha-bridge",
            "Accept": "text/plain, application/json" if expect_text else "application/json",
        }
        if body is not None:
            encoded_body = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(encoded_body))

        conn: http.client.HTTPConnection | None = None
        try:
            conn = _connect_http(scheme, host, port, deadline, verify_tls=self.verify_tls)
            conn.connect()
            if conn.sock is not None:
                conn.sock.settimeout(_remaining(deadline))
            conn.request(method, req_path, body=encoded_body, headers=headers)
            if conn.sock is not None:
                conn.sock.settimeout(_remaining(deadline))
            response = conn.getresponse()

            declared = response.getheader("Content-Length")
            if declared is not None:
                try:
                    if int(declared) > MAX_RESPONSE_BYTES:
                        raise BridgeError(502, "ha_response_too_large", "Réponse Home Assistant dépassant 16 Mio.")
                except ValueError:
                    pass

            chunks: list[bytes] = []
            total = 0
            while True:
                if conn.sock is not None:
                    conn.sock.settimeout(_remaining(deadline))
                chunk = response.read(65536)
                _remaining(deadline)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_RESPONSE_BYTES:
                    raise BridgeError(502, "ha_response_too_large", "Réponse Home Assistant dépassant 16 Mio.")
                chunks.append(chunk)
            raw_bytes = b"".join(chunks)
        except BridgeError:
            raise
        except (TimeoutError, socket.timeout) as error:
            raise BridgeError(504, "ha_timeout", "Délai dépassé lors de l'appel à Home Assistant.") from error
        except ssl.SSLError as error:
            raise BridgeError(502, "ha_tls_error", f"Erreur TLS Home Assistant : {error}") from error
        except (OSError, http.client.HTTPException) as error:
            raise BridgeError(502, "ha_connection_error", f"Connexion Home Assistant impossible : {error}") from error
        finally:
            if conn is not None:
                conn.close()

        ctype = (response.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
        if response.status in (401, 403):
            detail = _extract_error_message(raw_bytes, ctype, response.status)
            raise BridgeError(502, "ha_auth_failed", detail)
        if response.status == 404:
            detail = _extract_error_message(raw_bytes, ctype, response.status)
            raise BridgeError(404, "ha_not_found", detail)
        if response.status == 400:
            detail = _extract_error_message(raw_bytes, ctype, response.status)
            raise BridgeError(400, "ha_bad_request", detail)
        if response.status < 200 or response.status >= 300:
            detail = _extract_error_message(raw_bytes, ctype, response.status)
            code = "supervisor_error" if is_supervisor else "ha_http_error"
            raise BridgeError(502, code, detail)

        if expect_text or ctype.startswith("text/"):
            return raw_bytes.decode("utf-8", errors="replace")
        if not raw_bytes:
            return {}
        try:
            return json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise BridgeError(502, "ha_invalid_json", "Réponse JSON invalide de Home Assistant.") from error

    def core_request(
        self,
        method: str,
        endpoint: str,
        *,
        body: Any = None,
        query: dict[str, Any] | None = None,
        expect_text: bool = False,
        timeout: float | None = None,
    ) -> Any:
        auto_text = expect_text or endpoint.split("?", 1)[0].endswith(("/error_log", "/logs"))
        return self._http_request(
            self.core_rest_url,
            self.core_token,
            method,
            endpoint,
            body=body,
            query=query,
            expect_text=auto_text,
            timeout=timeout,
            is_supervisor=False,
        )

    def core_get(
        self,
        endpoint: str,
        *,
        query: dict[str, Any] | None = None,
        expect_text: bool = False,
        timeout: float | None = None,
    ) -> Any:
        return self.core_request("GET", endpoint, query=query, expect_text=expect_text, timeout=timeout)

    def core_post(
        self,
        endpoint: str,
        body: Any = None,
        *,
        query: dict[str, Any] | None = None,
        expect_text: bool = False,
        timeout: float | None = None,
    ) -> Any:
        return self.core_request("POST", endpoint, body=body, query=query, expect_text=expect_text, timeout=timeout)

    def core_delete(self, endpoint: str, *, query: dict[str, Any] | None = None, timeout: float | None = None) -> Any:
        return self.core_request("DELETE", endpoint, query=query, timeout=timeout)

    def supervisor_request(
        self,
        method: str,
        endpoint: str,
        *,
        body: Any = None,
        query: dict[str, Any] | None = None,
        expect_text: bool = False,
        timeout: float | None = None,
    ) -> Any:
        if not self.supervisor_available:
            raise BridgeError(
                501,
                "supervisor_unavailable",
                "API Supervisor indisponible en mode autonome (requiert un Add-on HAOS avec SUPERVISOR_TOKEN).",
            )
        auto_text = expect_text or endpoint.split("?", 1)[0].endswith(("/logs", "/error_log"))
        payload = self._http_request(
            self.supervisor_url,
            self.supervisor_token,
            method,
            endpoint,
            body=body,
            query=query,
            expect_text=auto_text,
            timeout=timeout,
            is_supervisor=True,
        )
        if isinstance(payload, str):
            return payload
        if isinstance(payload, dict) and "result" in payload:
            if payload.get("result") != "ok":
                message = payload.get("message") or "Erreur Supervisor."
                raise BridgeError(502, "supervisor_error", str(message))
            data = payload.get("data")
            return {} if data is None else data
        return payload

    def supervisor_get(
        self,
        endpoint: str,
        *,
        query: dict[str, Any] | None = None,
        expect_text: bool = False,
        timeout: float | None = None,
    ) -> Any:
        return self.supervisor_request("GET", endpoint, query=query, expect_text=expect_text, timeout=timeout)

    def supervisor_post(
        self,
        endpoint: str,
        body: Any = None,
        *,
        query: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> Any:
        return self.supervisor_request("POST", endpoint, body=body, query=query, timeout=timeout)

    # -- WebSocket RFC 6455 client ----------------------------------------

    def _ws_connect(self, deadline: float) -> _WSConnection:
        parts = urlsplit(self.core_ws_url)
        scheme = parts.scheme
        host = parts.hostname
        if scheme not in ("ws", "wss") or not host:
            raise BridgeError(502, "ha_ws_handshake_failed", "URL WebSocket Home Assistant invalide.")
        port = parts.port or (443 if scheme == "wss" else 80)
        ws_path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        default_port = 443 if scheme == "wss" else 80
        host_fmt = f"[{host}]" if ":" in host else host
        host_header = host_fmt if port == default_port else f"{host_fmt}:{port}"

        raw_sock: socket.socket | None = None
        conn: _WSConnection | None = None
        try:
            raw_sock = socket.create_connection((host, port), _remaining(deadline))
            raw_sock.settimeout(_remaining(deadline))
            if scheme == "wss":
                context = _ssl_context(verify_tls=self.verify_tls)
                raw_sock = context.wrap_socket(raw_sock, server_hostname=host)

            conn = _WSConnection(raw_sock, deadline)
            ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
            handshake = (
                f"GET {ws_path} HTTP/1.1\r\n"
                f"Host: {host_header}\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                "User-Agent: keso-ha-bridge\r\n"
                "\r\n"
            ).encode("ascii")
            raw_sock.settimeout(_remaining(deadline))
            raw_sock.sendall(handshake)

            raw_headers = conn.read_until(b"\r\n\r\n").decode("latin-1", errors="replace")
            lines = raw_headers.split("\r\n")
            status_parts = lines[0].split(" ", 2)
            if len(status_parts) < 2 or status_parts[1] != "101":
                raise BridgeError(502, "ha_ws_handshake_failed", f"Handshake WebSocket refusé ({lines[0]}).")
            resp_headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    resp_headers[k.strip().lower()] = v.strip()

            expected_accept = base64.b64encode(
                hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()  # noqa: S324 - RFC 6455 Sec-WebSocket-Accept
            ).decode("ascii")
            actual_accept = resp_headers.get("sec-websocket-accept", "")
            upgrade_tokens = {tok.strip().lower() for tok in resp_headers.get("upgrade", "").split(",")}
            conn_tokens = {tok.strip().lower() for tok in resp_headers.get("connection", "").split(",")}
            if (
                "websocket" not in upgrade_tokens
                or "upgrade" not in conn_tokens
                or not hmac.compare_digest(actual_accept.encode("ascii"), expected_accept.encode("ascii"))
            ):
                raise BridgeError(502, "ha_ws_handshake_failed", "Validation Sec-WebSocket-Accept échouée.")
            return conn
        except BridgeError:
            if conn is not None:
                conn.close()
            elif raw_sock is not None:
                raw_sock.close()
            raise
        except (TimeoutError, socket.timeout) as error:
            if raw_sock is not None:
                raw_sock.close()
            raise BridgeError(504, "ha_timeout", "Délai dépassé lors du handshake WebSocket.") from error
        except ssl.SSLError as error:
            if raw_sock is not None:
                raw_sock.close()
            raise BridgeError(502, "ha_tls_error", f"Erreur TLS WebSocket : {error}") from error
        except OSError as error:
            if raw_sock is not None:
                raw_sock.close()
            raise BridgeError(502, "ha_connection_error", f"Connexion WebSocket impossible : {error}") from error

    def ws_command(
        self,
        command_type: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
        **extra: Any,
    ) -> Any:
        """Execute a single authenticated Home Assistant WebSocket command."""
        if not isinstance(command_type, str) or not command_type.strip():
            raise ValueError("command_type WebSocket invalide.")
        cmd: dict[str, Any] = {}
        for source in (payload or {}, extra):
            for key, value in source.items():
                if key in ("id", "type"):
                    raise ValueError(f"Champ réservé interdit dans la commande WebSocket : {key}")
                cmd[key] = value
        cmd["id"] = 1
        cmd["type"] = command_type

        eff_timeout = self.timeout if timeout is None else float(timeout)
        deadline = time.monotonic() + eff_timeout
        conn = self._ws_connect(deadline)
        try:
            greeting = conn.recv_json()
            if greeting.get("type") != "auth_required":
                raise BridgeError(502, "ha_ws_protocol_error", "Message auth_required attendu depuis Home Assistant.")
            conn.send_json({"type": "auth", "access_token": self.core_token})
            auth_reply = conn.recv_json()
            auth_type = auth_reply.get("type")
            if auth_type == "auth_invalid":
                raise BridgeError(502, "ha_auth_failed", str(auth_reply.get("message") or "Jeton WebSocket refusé."))
            if auth_type != "auth_ok":
                raise BridgeError(502, "ha_ws_protocol_error", "Réponse auth_ok attendue depuis Home Assistant.")

            conn.send_json(cmd)
            while True:
                msg = conn.recv_json()
                if msg.get("id") != 1:
                    continue
                if msg.get("success") is True:
                    return msg.get("result")
                err = msg.get("error") if isinstance(msg.get("error"), dict) else {}
                err_code = str(err.get("code") or "")
                err_msg = str(err.get("message") or err_code or "Erreur de commande WebSocket Home Assistant.")
                if err_code == "not_found":
                    raise BridgeError(404, "ha_not_found", err_msg)
                if err_code in ("invalid_format", "invalid_info"):
                    raise BridgeError(400, "ha_bad_request", err_msg)
                raise BridgeError(502, "ha_ws_command_failed", err_msg)
        except BridgeError:
            raise
        except (TimeoutError, socket.timeout) as error:
            raise BridgeError(504, "ha_timeout", "Délai dépassé lors de la commande WebSocket.") from error
        except ssl.SSLError as error:
            raise BridgeError(502, "ha_tls_error", f"Erreur TLS WebSocket : {error}") from error
        except OSError as error:
            raise BridgeError(502, "ha_connection_error", f"Erreur WebSocket Home Assistant : {error}") from error
        finally:
            conn.close()


HomeAssistantClient = HAClient

__all__ = (
    "DEFAULT_HA_URL",
    "DEFAULT_SUPERVISOR_URL",
    "DEFAULT_TIMEOUT_S",
    "HAClient",
    "HomeAssistantClient",
    "MAX_RESPONSE_BYTES",
    "WS_GUID",
)
