# SPDX-License-Identifier: GPL-3.0-or-later
"""Entry point: ``keso-tray`` [run | install-startup | uninstall-startup | check]."""

from __future__ import annotations

import argparse
import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

from . import __version__, startup
from .config import ConfigError, app_dir, config_path, ensure_config, load_config, permission_warning


def setup_logging(directory: Path, verbose: bool = False) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(directory / "keso-tray.log", maxBytes=512 * 1024,
                                  backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    root = logging.getLogger("keso_tray")
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    root.addHandler(handler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="keso-tray", description="Icône de surveillance des bridges Keso")
    parser.add_argument("command", nargs="?", default="run",
                        choices=("run", "check", "install-startup", "uninstall-startup"))
    parser.add_argument("--config", type=Path, default=None, help="fichier de configuration")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)

    if args.command == "install-startup":
        print(f"Raccourci créé : {startup.install()}")
        return 0
    if args.command == "uninstall-startup":
        print("Raccourci supprimé." if startup.uninstall() else "Aucun raccourci à supprimer.")
        return 0

    path = args.config or config_path()
    setup_logging(app_dir() if args.config is None else path.parent, args.verbose)
    log = logging.getLogger("keso_tray")
    if ensure_config(path):
        log.info("configuration créée depuis l'exemple : %s", path)
    warning = permission_warning(path)
    if warning:
        log.warning("%s", warning)
        print(f"Attention : {warning}", file=sys.stderr)
    try:
        config = load_config(path)
    except (ConfigError, OSError) as error:
        log.error("configuration invalide (%s) : %s", path, error)
        print(f"Configuration invalide ({path}) : {error}", file=sys.stderr)
        return 2

    if args.command == "check":
        from .state import Monitor, summary
        monitor = Monitor(config, lambda states, notes: None)
        monitor.poll_once()
        monitor.poll_once()  # second pass so the debounce shows failures
        for state in monitor.states:
            print(state.menu_line())
        print(summary(monitor.states))
        return 0

    from .app import TrayApp
    log.info("démarrage keso-tray %s (%d cibles actives)", __version__, len(config.active_targets))
    TrayApp(config, path).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
