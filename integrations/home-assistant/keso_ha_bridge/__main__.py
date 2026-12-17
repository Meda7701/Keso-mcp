# SPDX-License-Identifier: GPL-3.0-or-later
"""Command line entry point: ``keso-ha-bridge`` / ``python -m keso_ha_bridge``.

Secrets are read exclusively from environment variables (``KESO_HA_BRIDGE_TOKEN``,
``SUPERVISOR_TOKEN``, ``KESO_HA_TOKEN``) or from a HAOS add-on ``options.json``
file (``token``), never from command line arguments.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from . import __version__, spec
from .config_files import ConfigFileManager
from .ha_client import HAClient
from .operations import build_operations
from .server import DEFAULT_NETWORKS, Bridge, BridgeConfig, parse_networks

DEFAULT_CONFIG_DIRS = ("/homeassistant", "/config")


def detect_default_config_dir(candidates: tuple[str, ...] = DEFAULT_CONFIG_DIRS) -> str:
    """Return the first existing Home Assistant config directory, or empty string."""
    for candidate in candidates:
        if Path(candidate).is_dir():
            return candidate
    return ""


def load_options_file(path: Path) -> dict[str, Any]:
    """Load and validate a HAOS add-on JSON options file (e.g. /data/options.json)."""
    raw_text = path.read_text(encoding="utf-8")
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as error:
        raise ValueError(f"Fichier d'options JSON invalide ({path}) : {error}") from error
    if not isinstance(data, dict):
        raise ValueError(f"Le fichier d'options {path} doit contenir un objet JSON.")

    token = data.get("token")
    if token is not None and not isinstance(token, str):
        raise ValueError("L'option 'token' doit être une chaîne.")

    allowed = data.get("allowed_networks")
    if allowed is not None:
        if isinstance(allowed, list):
            if not all(isinstance(item, str) for item in allowed):
                raise ValueError("L'option 'allowed_networks' doit contenir des chaînes.")
        elif not isinstance(allowed, str):
            raise ValueError("L'option 'allowed_networks' doit être une chaîne ou une liste de chaînes.")

    for flag in ("allow_config_write", "allow_supervisor_actions"):
        if flag in data and data[flag] is not None and not isinstance(data[flag], bool):
            raise ValueError(f"L'option '{flag}' doit être un booléen.")

    config_dir = data.get("config_dir")
    if config_dir is not None and not isinstance(config_dir, str):
        raise ValueError("L'option 'config_dir' doit être une chaîne.")

    return data


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="keso-ha-bridge", description="Keso Home Assistant Maintenance Bridge")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8767)
    parser.add_argument("--allow", default=None, help="Adresses ou réseaux autorisés (CIDR).")
    parser.add_argument("--options-file", type=Path, default=None,
                        help="Fichier JSON d'options Add-on HAOS (ex. /data/options.json).")
    parser.add_argument("--config-dir", default=None,
                        help="Chemin du répertoire /config Home Assistant (auto-détecté si omis).")
    parser.add_argument("--ha-url", default="", help="URL de Home Assistant Core (mode autonome).")
    parser.add_argument("--supervisor-url", default="", help="URL de Home Assistant Supervisor.")

    cfg_group = parser.add_mutually_exclusive_group()
    cfg_group.add_argument("--allow-config-write", dest="allow_config_write", action="store_true", default=None,
                           help="Autoriser l'écriture dans /config et la modification de configuration.")
    cfg_group.add_argument("--no-config-write", "--no-allow-config-write", dest="allow_config_write",
                           action="store_false", default=None,
                           help="Interdire toute écriture dans /config et modification de configuration.")

    sup_group = parser.add_mutually_exclusive_group()
    sup_group.add_argument("--allow-supervisor-actions", dest="allow_supervisor_actions",
                           action="store_true", default=None,
                           help="Autoriser les actions mutantes Supervisor (sauvegardes, add-ons).")
    sup_group.add_argument("--no-supervisor-actions", "--no-allow-supervisor-actions",
                           dest="allow_supervisor_actions", action="store_false", default=None,
                           help="Interdire les actions mutantes Supervisor.")

    parser.add_argument("--tls-cert", default="")
    parser.add_argument("--tls-key", default="")
    parser.add_argument("--dump-openapi", type=Path, default=None)
    return parser


def _resolve_allowed_networks(
    cli_allow: str | None,
    options: Mapping[str, Any],
    environ: Mapping[str, str],
) -> str:
    if cli_allow is not None:
        return cli_allow
    if "allowed_networks" in options and options["allowed_networks"] is not None:
        opt_allowed = options["allowed_networks"]
        if isinstance(opt_allowed, list):
            return ",".join(opt_allowed)
        return opt_allowed
    env_allowed = environ.get("KESO_HA_ALLOWED_NETWORKS")
    if env_allowed is not None:
        return env_allowed
    return DEFAULT_NETWORKS


def create_bridge_from_args(
    args: argparse.Namespace,
    environ: Mapping[str, str] | None = None,
) -> Bridge:
    env = os.environ if environ is None else environ
    options = load_options_file(args.options_file) if args.options_file is not None else {}

    bridge_token = env.get("KESO_HA_BRIDGE_TOKEN", "").strip() or (options.get("token") or "").strip()
    allowed_text = _resolve_allowed_networks(args.allow, options, env)

    if args.allow_config_write is not None:
        allow_config_write = bool(args.allow_config_write)
    elif options.get("allow_config_write") is not None:
        allow_config_write = bool(options["allow_config_write"])
    else:
        allow_config_write = False

    if args.allow_supervisor_actions is not None:
        allow_supervisor_actions = bool(args.allow_supervisor_actions)
    elif options.get("allow_supervisor_actions") is not None:
        allow_supervisor_actions = bool(options["allow_supervisor_actions"])
    else:
        allow_supervisor_actions = False

    if args.config_dir is not None:
        config_dir = args.config_dir
    else:
        config_dir = (
            env.get("KESO_HA_CONFIG_DIR", "").strip()
            or (options.get("config_dir") or "").strip()
            or detect_default_config_dir()
        )

    ha_url = args.ha_url.strip() or env.get("KESO_HA_URL", "").strip()
    supervisor_url = args.supervisor_url.strip() or env.get("KESO_SUPERVISOR_URL", "").strip()
    ha_token = env.get("KESO_HA_TOKEN", "").strip()
    supervisor_token = env.get("SUPERVISOR_TOKEN", "").strip()

    config = BridgeConfig(
        host=args.host,
        port=args.port,
        token=bridge_token,
        allowed_networks=parse_networks(allowed_text),
        version=__version__,
        tls_cert=args.tls_cert,
        tls_key=args.tls_key,
    )
    ha_client = HAClient(
        ha_url=ha_url,
        ha_token=ha_token,
        supervisor_url=supervisor_url,
        supervisor_token=supervisor_token,
    )
    config_files = ConfigFileManager(config_dir, allow_config_write=allow_config_write)
    operations = build_operations(
        ha_client,
        config_files,
        allow_config_write=allow_config_write,
        allow_supervisor_actions=allow_supervisor_actions,
        version=__version__,
    )
    return Bridge(config, operations, log=lambda line: print(line, file=sys.stderr))


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exit_err:
        return int(exit_err.code) if isinstance(exit_err.code, int) else 2

    try:
        if args.dump_openapi is not None:
            document = json.dumps(spec.openapi_document(__version__), ensure_ascii=False, indent=2)
            args.dump_openapi.parent.mkdir(parents=True, exist_ok=True)
            args.dump_openapi.write_text(document + "\n", encoding="utf-8", newline="\n")
            return 0
        bridge = create_bridge_from_args(args)
    except (ValueError, OSError) as error:
        print(f"Configuration refusée : {error}", file=sys.stderr)
        return 2

    print(f"Keso HA Bridge {__version__} sur {args.host}:{args.port}", file=sys.stderr)
    try:
        bridge.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


__all__ = (
    "DEFAULT_CONFIG_DIRS",
    "build_parser",
    "create_bridge_from_args",
    "detect_default_config_dir",
    "load_options_file",
    "main",
)

if __name__ == "__main__":
    sys.exit(main())
