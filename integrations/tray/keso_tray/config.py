# SPDX-License-Identifier: GPL-3.0-or-later
"""Configuration of Keso Tray: JSON file in %APPDATA%\\keso-tray, tokens never logged."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

KINDS = ("keso", "kdenlive", "home-assistant", "blender")
DEFAULT_INTERVAL = 30.0
DEFAULT_TIMEOUT = 5.0
MIN_INTERVAL = 5.0
EXAMPLE_PATH = Path(__file__).with_name("config.example.json")


class ConfigError(ValueError):
    """Invalid configuration file."""


@dataclass(frozen=True)
class Target:
    name: str
    kind: str
    url: str
    token: str | None = field(default=None, repr=False)
    token_env: str | None = None
    required: bool = True
    enabled: bool = True

    def resolve_token(self, environ: Mapping[str, str] | None = None) -> str | None:
        """Token from the file, else from the named environment variable."""
        if self.token:
            return self.token
        if self.token_env:
            value = (os.environ if environ is None else environ).get(self.token_env, "")
            return value.strip() or None
        return None


@dataclass(frozen=True)
class Config:
    targets: tuple[Target, ...]
    interval: float = DEFAULT_INTERVAL
    timeout: float = DEFAULT_TIMEOUT
    dashboard_url: str | None = None

    @property
    def active_targets(self) -> tuple[Target, ...]:
        return tuple(t for t in self.targets if t.enabled)

    def secrets(self, environ: Mapping[str, str] | None = None) -> list[str]:
        return [tok for t in self.targets if (tok := t.resolve_token(environ))]


def app_dir(environ: Mapping[str, str] | None = None) -> Path:
    env = os.environ if environ is None else environ
    base = env.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    return Path(base) / "keso-tray"


def config_path(environ: Mapping[str, str] | None = None) -> Path:
    return app_dir(environ) / "config.json"


def ensure_config(path: Path, example: Path = EXAMPLE_PATH) -> bool:
    """Create the configuration from the example on first launch. True if created."""
    if path.exists():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(example, path)
    if os.name != "nt":
        os.chmod(path, 0o600)
    return True


def _number(raw: Any, name: str, default: float, minimum: float) -> float:
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or raw < minimum:
        raise ConfigError(f"{name} doit être un nombre >= {minimum}")
    return float(raw)


def _target(raw: Any, index: int) -> Target:
    if not isinstance(raw, dict):
        raise ConfigError(f"cible n°{index + 1} : objet attendu")
    name = raw.get("name")
    kind = raw.get("type")
    url = raw.get("url")
    if not isinstance(name, str) or not name.strip():
        raise ConfigError(f"cible n°{index + 1} : name manquant")
    if kind not in KINDS:
        raise ConfigError(f"cible {name!r} : type doit valoir {', '.join(KINDS)}")
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        raise ConfigError(f"cible {name!r} : url http(s) attendue")
    token = raw.get("token")
    token_env = raw.get("token_env")
    for key, value in (("token", token), ("token_env", token_env)):
        if value is not None and not isinstance(value, str):
            raise ConfigError(f"cible {name!r} : {key} doit être une chaîne")
    required = raw.get("required", kind != "blender")
    enabled = raw.get("enabled", True)
    if not isinstance(required, bool) or not isinstance(enabled, bool):
        raise ConfigError(f"cible {name!r} : required et enabled sont des booléens")
    return Target(name=name.strip(), kind=kind, url=url.rstrip("/"), token=token or None,
                  token_env=token_env or None, required=required, enabled=enabled)


def parse_config(data: Any) -> Config:
    if not isinstance(data, dict):
        raise ConfigError("objet JSON attendu à la racine")
    raw_targets = data.get("targets", [])
    if not isinstance(raw_targets, list):
        raise ConfigError("targets doit être une liste")
    targets = tuple(_target(item, i) for i, item in enumerate(raw_targets))
    names = [t.name for t in targets]
    if len(set(names)) != len(names):
        raise ConfigError("deux cibles portent le même nom")
    dashboard = data.get("dashboard_url")
    if dashboard is not None and (not isinstance(dashboard, str)
                                  or not dashboard.startswith(("http://", "https://"))):
        raise ConfigError("dashboard_url doit être une URL http(s)")
    return Config(targets=targets,
                  interval=_number(data.get("interval"), "interval", DEFAULT_INTERVAL, MIN_INTERVAL),
                  timeout=_number(data.get("timeout"), "timeout", DEFAULT_TIMEOUT, 0.5),
                  dashboard_url=dashboard or None)


def load_config(path: Path) -> Config:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ConfigError(f"JSON invalide ligne {error.lineno}") from None
    return parse_config(data)


# Windows principals that mean "other people on this machine".
_BROAD_PRINCIPALS = ("everyone", "tout le monde", "builtin\\users", "builtin\\utilisateurs",
                     "authenticated users", "utilisateurs authentifiés")


def permission_warning(path: Path,
                       run: Callable[[list[str]], str] | None = None) -> str | None:
    """A warning if the configuration file can be read by other users, else None."""
    if os.name != "nt" and run is None:
        mode = path.stat().st_mode
        if mode & (stat.S_IRGRP | stat.S_IROTH):
            return f"{path} est lisible par d'autres utilisateurs (chmod 600 conseillé)"
        return None
    if run is None:
        def run(cmd: list[str]) -> str:
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            return subprocess.run(cmd, capture_output=True, text=True, timeout=10,
                                  creationflags=flags, check=False).stdout
    try:
        output = run(["icacls", str(path)]).lower()
    except (OSError, subprocess.SubprocessError):
        return None
    if any(p in output for p in _BROAD_PRINCIPALS):
        return (f"{path} est lisible par d'autres comptes (Everyone/Users) : "
                "restreignez ses droits à votre seul compte")
    return None


def redact(text: str, secrets: list[str]) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "***")
    return text
