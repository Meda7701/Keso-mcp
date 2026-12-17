# SPDX-License-Identifier: GPL-3.0-or-later
"""pystray interface (not covered by automated tests: it needs a desktop)."""

from __future__ import annotations

import logging
import os
import webbrowser
from pathlib import Path

import pystray

from .config import Config
from .icons import make_icon
from .state import Monitor, TargetState, aggregate, summary

log = logging.getLogger("keso_tray")


class TrayApp:
    def __init__(self, config: Config, config_file: Path) -> None:
        self.config = config
        self.config_file = config_file
        self.monitor = Monitor(config, self._on_update)
        self.icon = pystray.Icon("keso-tray", make_icon(aggregate(self.monitor.snapshot())),
                                 summary(self.monitor.snapshot()), menu=self._menu())

    def _menu(self) -> pystray.Menu:
        def line(index: int) -> pystray.MenuItem:
            return pystray.MenuItem(lambda _item: self.monitor.menu_line(index), None,
                                    enabled=False)

        items = [line(i) for i in range(len(self.monitor.states))] or \
            [pystray.MenuItem("Aucune cible active", None, enabled=False)]
        items += [
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Actualiser maintenant", lambda: self.monitor.refresh(), default=True),
            pystray.MenuItem("Ouvrir le dashboard Keso", self._open_dashboard,
                             visible=bool(self.config.dashboard_url)),
            pystray.MenuItem("Ouvrir le fichier de configuration", self._open_config),
            pystray.MenuItem("Quitter", self._quit),
        ]
        return pystray.Menu(*items)

    def _on_update(self, states: list[TargetState], notes: list[str]) -> None:
        self.icon.icon = make_icon(aggregate(states))
        self.icon.title = summary(states)
        self.icon.update_menu()
        if notes and self.icon.HAS_NOTIFICATION:
            try:
                self.icon.notify("\n".join(notes)[:250], "Keso")
            except Exception:  # noqa: BLE001
                log.exception("notification impossible")

    def _open_dashboard(self) -> None:
        if self.config.dashboard_url:
            webbrowser.open(self.config.dashboard_url)

    def _open_config(self) -> None:
        try:
            os.startfile(self.config_file)  # type: ignore[attr-defined]  # Windows only
        except (AttributeError, OSError):
            webbrowser.open(self.config_file.as_uri())

    def _quit(self) -> None:
        self.monitor.stop()
        self.icon.stop()

    def run(self) -> None:
        def setup(icon: pystray.Icon) -> None:
            icon.visible = True
            self.monitor.start()

        self.icon.run(setup=setup)
