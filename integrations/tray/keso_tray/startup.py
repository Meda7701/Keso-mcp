# SPDX-License-Identifier: GPL-3.0-or-later
"""Start with Windows: a shortcut in the user's Startup folder (no admin rights)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Mapping

SHORTCUT_NAME = "Keso Tray.lnk"


def startup_dir(environ: Mapping[str, str] | None = None) -> Path:
    env = os.environ if environ is None else environ
    base = env.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    return Path(base) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"


def gui_python(executable: str = sys.executable) -> str:
    """pythonw.exe next to the interpreter, so no console window opens."""
    candidate = Path(executable).with_name("pythonw.exe")
    return str(candidate) if candidate.exists() else executable


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def install(environ: Mapping[str, str] | None = None) -> Path:
    if os.name != "nt":
        raise OSError("le démarrage automatique n'existe que sous Windows")
    link = startup_dir(environ) / SHORTCUT_NAME
    link.parent.mkdir(parents=True, exist_ok=True)
    script = "; ".join([
        "$s = (New-Object -ComObject WScript.Shell).CreateShortcut(" + _ps_quote(str(link)) + ")",
        "$s.TargetPath = " + _ps_quote(gui_python()),
        "$s.Arguments = '-m keso_tray'",
        "$s.WorkingDirectory = " + _ps_quote(str(Path.home())),
        "$s.Description = 'Keso Tray'",
        "$s.Save()",
    ])
    subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                   check=True, capture_output=True, timeout=30,
                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return link


def uninstall(environ: Mapping[str, str] | None = None) -> bool:
    link = startup_dir(environ) / SHORTCUT_NAME
    if link.exists():
        link.unlink()
        return True
    return False
