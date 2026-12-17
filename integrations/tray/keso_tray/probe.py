# SPDX-License-Identifier: GPL-3.0-or-later
"""HTTP probes of Keso and its bridges, and interpretation of their answers.

Response formats (read from the bridges' code, not guessed):

* Keso ``GET /healthz`` → ``{"status": "ok"}`` (no token).
* Keso Video Bridge ``GET /api/v1/status`` → ``{"version", "workdir",
  "binaries": {"ffmpeg", "ffprobe", "melt", "nvenc"}, "ai": {...}}``.
* Keso HA Bridge ``GET /api/v1/status`` → ``{"version", "mode", ...,
  "core": {"connected": bool, ...}, "supervisor": {"available": bool,
  "connected": bool, ...}}``.
* Blender Keso Bridge ``GET /api/v1/status`` → ``{"bridge_version",
  "blender_version", "file", "scene", ...}``.
"""

from __future__ import annotations

import enum
import json
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable

from .config import Target

MAX_BODY = 256 * 1024


class Status(enum.Enum):
    UNKNOWN = "unknown"     # grey: not probed yet
    OK = "ok"               # green
    DEGRADED = "degraded"   # orange
    DOWN = "down"           # red: unreachable or in error
    CLOSED = "closed"       # neutral: optional app not running (Blender)

    @property
    def label(self) -> str:
        return {"unknown": "pas encore sondé", "ok": "OK", "degraded": "dégradé",
                "down": "en panne", "closed": "fermé"}[self.value]


@dataclass(frozen=True)
class ProbeResult:
    status: Status
    detail: str = ""


def probe_path(kind: str) -> str:
    return "/healthz" if kind == "keso" else "/api/v1/status"


def interpret(kind: str, body: Any) -> ProbeResult:
    """Status of a target from a 200 JSON body."""
    if not isinstance(body, dict):
        return ProbeResult(Status.DEGRADED, "réponse inattendue")
    if kind == "keso":
        if body.get("status") == "ok":
            return ProbeResult(Status.OK)
        return ProbeResult(Status.DEGRADED, f"healthz : {str(body.get('status'))[:40]}")
    if kind == "home-assistant":
        problems = []
        core = body.get("core")
        if not isinstance(core, dict) or core.get("connected") is not True:
            code = core.get("error") if isinstance(core, dict) else None
            problems.append("Core non connecté" + (f" ({str(code)[:40]})" if code else ""))
        sup = body.get("supervisor")
        if isinstance(sup, dict) and sup.get("available") and sup.get("connected") is not True:
            problems.append("Supervisor non connecté")
        if problems:
            return ProbeResult(Status.DEGRADED, ", ".join(problems))
        version = body.get("version")
        return ProbeResult(Status.OK, f"v{version}" if isinstance(version, str) else "")
    if kind == "kdenlive":
        binaries = body.get("binaries")
        if isinstance(binaries, dict):
            missing = [b for b in ("ffmpeg", "ffprobe", "melt") if binaries.get(b) is False]
            if missing:
                return ProbeResult(Status.DEGRADED, "manquant : " + ", ".join(missing))
        version = body.get("version")
        return ProbeResult(Status.OK, f"v{version}" if isinstance(version, str) else "")
    if kind == "blender":
        version = body.get("blender_version")
        return ProbeResult(Status.OK, f"Blender {version}" if isinstance(version, str) else "")
    return ProbeResult(Status.DEGRADED, "type inconnu")


Opener = Callable[[urllib.request.Request, float], Any]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: urllib would resend the Authorization header to
    the new location. Returning None makes urllib raise the 3xx as an HTTPError."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


def _default_opener(request: urllib.request.Request, timeout: float) -> Any:
    # No proxy: bridges live on the local network. No redirect: token leak.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    return opener.open(request, timeout=timeout)


def probe(target: Target, token: str | None, timeout: float,
          opener: Opener | None = None) -> ProbeResult:
    """Probe one target. Never raises; details never contain the token."""
    try:
        return _probe(target, token, timeout, opener or _default_opener)
    except Exception as error:  # noqa: BLE001 — a probe must never kill the icon
        return _unreachable(target, f"erreur interne ({type(error).__name__})")


def _unreachable(target: Target, detail: str) -> ProbeResult:
    if target.kind == "blender":
        return ProbeResult(Status.CLOSED, "Blender fermé ou module arrêté")
    return ProbeResult(Status.DOWN, detail)


def _probe(target: Target, token: str | None, timeout: float, opener: Opener) -> ProbeResult:
    headers = {"Accept": "application/json", "User-Agent": "keso-tray"}
    if token and target.kind != "keso":
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(target.url + probe_path(target.kind), headers=headers)
    try:
        with opener(request, timeout) as response:
            raw = response.read(MAX_BODY + 1)
    except urllib.error.HTTPError as error:
        code = error.code
        error.close()
        if code in (401, 403):
            detail = "jeton refusé" if code == 401 else "accès refusé (adresse non autorisée ?)"
            # An auth problem on Blender is a misconfiguration, not a closed app: orange.
            status = Status.DEGRADED if target.kind == "blender" else Status.DOWN
            return ProbeResult(status, f"HTTP {code} : {detail}")
        if 300 <= code < 400:
            # The destination is never shown: it may carry anything.
            return ProbeResult(Status.DEGRADED if target.kind == "blender" else Status.DOWN,
                               f"HTTP {code} : redirection refusée")
        if target.kind == "blender" and code == 404:
            return ProbeResult(Status.CLOSED, "Blender fermé ou module arrêté")
        return ProbeResult(Status.DEGRADED if target.kind == "blender" else Status.DOWN,
                           f"HTTP {code}")
    except (socket.timeout, TimeoutError):
        return _unreachable(target, "délai dépassé")
    except urllib.error.URLError as error:
        reason = error.reason
        name = type(reason).__name__ if isinstance(reason, BaseException) else "URLError"
        return _unreachable(target, f"injoignable ({name})")
    except OSError as error:
        return _unreachable(target, f"injoignable ({type(error).__name__})")
    if len(raw) > MAX_BODY:
        return ProbeResult(Status.DEGRADED, "réponse trop volumineuse")
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return ProbeResult(Status.DEGRADED, "réponse non JSON")
    return interpret(target.kind, body)
