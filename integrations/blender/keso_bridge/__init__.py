# SPDX-License-Identifier: GPL-3.0-or-later
"""Keso Bridge: drive Blender over an authenticated HTTP API described in OpenAPI.

Keso (or any OpenAPI client) discovers ``/openapi.json`` and turns each
operation into an MCP tool. Interactive Blender runs the HTTP server in a
thread and the work on the main thread; ``blender -b --command keso_bridge``
serves without interface, for a render machine or a server.
"""

from __future__ import annotations

import argparse
import os
import secrets
import sys

import bpy
from bpy.props import BoolProperty, IntProperty, StringProperty

from . import operations, server

VERSION = "1.0.0"
DEFAULT_PORT = 8765
DEFAULT_ALLOWED = "127.0.0.1, ::1"

_bridge: server.Bridge | None = None
_dispatcher: server.MainThreadDispatcher | None = None
_last_error = ""


def _prefs() -> "KesoBridgePreferences":
    return bpy.context.preferences.addons[__package__].preferences


def _log(message: str) -> None:
    print("[keso-bridge] " + message)


def _config_from(host: str, port: int, token: str, allowed: str, python_enabled: bool,
                 tls_cert: str = "", tls_key: str = "") -> server.BridgeConfig:
    return server.BridgeConfig(
        host=host.strip(), port=port, token=token.strip(),
        allowed_networks=server.parse_networks(allowed),
        python_enabled=python_enabled, version=VERSION,
        tls_cert=bpy.path.abspath(tls_cert) if tls_cert else "",
        tls_key=bpy.path.abspath(tls_key) if tls_key else "",
    )


def _apply_settings(workdir: str, python_enabled: bool, undo: bool) -> None:
    operations.settings.workdir = bpy.path.abspath(workdir) if workdir else ""
    operations.settings.python_enabled = python_enabled
    operations.settings.undo = undo
    operations.settings.version = VERSION


def _drain() -> float | None:
    if _dispatcher is None:
        return None
    _dispatcher.drain()
    return 0.02


def is_running() -> bool:
    return _bridge is not None


def start() -> None:
    """Start the server from the preferences (interactive Blender)."""
    global _bridge, _dispatcher, _last_error
    if _bridge is not None:
        return
    prefs = _prefs()
    if not prefs.token:
        prefs.token = secrets.token_urlsafe(32)
    config = _config_from(prefs.host, prefs.port, prefs.token, prefs.allowed_clients,
                          prefs.allow_python, prefs.tls_cert, prefs.tls_key)
    _apply_settings(prefs.workdir, prefs.allow_python, prefs.use_undo)
    dispatcher = server.MainThreadDispatcher()
    bridge = server.Bridge(config, operations.OPERATIONS, dispatcher, _log if prefs.use_log else None)
    bridge.start_in_thread()
    _dispatcher = dispatcher
    _bridge = bridge
    _last_error = ""
    if not bpy.app.timers.is_registered(_drain):
        bpy.app.timers.register(_drain, first_interval=0.0, persistent=True)
    host, port = bridge.address
    _log("à l'écoute sur {}://{}:{}".format("https" if config.tls_cert else "http", host, port))


def stop() -> None:
    global _bridge, _dispatcher
    bridge, _bridge = _bridge, None
    if bridge is not None:
        bridge.stop()
    if _dispatcher is not None:
        _dispatcher.drain(budget_s=1.0)
    _dispatcher = None
    if bpy.app.timers.is_registered(_drain):
        bpy.app.timers.unregister(_drain)


def _restart_if_running(_self: object = None, _context: object = None) -> None:
    if is_running():
        stop()
        with_report(start)


def with_report(fn) -> str:  # type: ignore[no-untyped-def]
    global _last_error
    try:
        fn()
    except (OSError, ValueError) as error:
        _last_error = str(error)
        _log("démarrage impossible : " + _last_error)
        return _last_error
    return ""


class KesoBridgePreferences(bpy.types.AddonPreferences):
    bl_idname = __package__

    host: StringProperty(  # type: ignore[valid-type]
        name="Adresse d'écoute",
        description="127.0.0.1 : cette machine seulement. 0.0.0.0 : tout le réseau (filtré par les adresses autorisées)",
        default="127.0.0.1",
    )
    port: IntProperty(name="Port", default=DEFAULT_PORT, min=1024, max=65535)  # type: ignore[valid-type]
    token: StringProperty(  # type: ignore[valid-type]
        name="Jeton",
        description="Jeton Bearer exigé à chaque requête ; à coller comme secret du connecteur Keso",
        subtype="PASSWORD",
        default="",
    )
    allowed_clients: StringProperty(  # type: ignore[valid-type]
        name="Adresses autorisées",
        description="IP ou réseaux CIDR séparés par des virgules ; ajoutez l'adresse du serveur Keso",
        default=DEFAULT_ALLOWED,
    )
    workdir: StringProperty(  # type: ignore[valid-type]
        name="Dossier de travail",
        description="Seul dossier où le module lit et écrit (rendus, exports, imports, .blend). "
                    "Vide : Documents/Keso Blender",
        subtype="DIR_PATH",
        default="",
    )
    allow_python: BoolProperty(  # type: ignore[valid-type]
        name="Autoriser l'exécution de Python",
        description="Publie l'opération execute_python : accès complet à Blender et à cette machine. "
                    "Relancez la détection dans Keso après changement",
        default=False,
        update=_restart_if_running,
    )
    use_undo: BoolProperty(  # type: ignore[valid-type]
        name="Annulable (Ctrl+Z)",
        description="Chaque modification reçue crée une étape d'annulation",
        default=True,
    )
    use_autostart: BoolProperty(  # type: ignore[valid-type]
        name="Démarrer avec Blender",
        default=False,
    )
    use_log: BoolProperty(name="Journal dans la console", default=False)  # type: ignore[valid-type]
    tls_cert: StringProperty(name="Certificat TLS", subtype="FILE_PATH", default="")  # type: ignore[valid-type]
    tls_key: StringProperty(name="Clé TLS", subtype="FILE_PATH", default="")  # type: ignore[valid-type]

    def draw(self, context: bpy.types.Context) -> None:  # noqa: ARG002
        layout = self.layout
        row = layout.row()
        if is_running():
            host, port = _bridge.address if _bridge else (self.host, self.port)
            row.label(text="En marche sur {}:{}".format(host, port), icon="CHECKMARK")
            row.operator(KESO_OT_stop.bl_idname, icon="PAUSE")
        else:
            row.label(text="Arrêté", icon="X")
            row.operator(KESO_OT_start.bl_idname, icon="PLAY")
        if _last_error:
            layout.label(text=_last_error, icon="ERROR")

        box = layout.box()
        box.label(text="Réseau")
        box.prop(self, "host")
        box.prop(self, "port")
        box.prop(self, "allowed_clients")
        if not server.is_loopback_host(self.host.strip()):
            box.label(text="Ouvert au réseau : n'autorisez que l'adresse du serveur Keso.", icon="INFO")
        row = box.row(align=True)
        row.prop(self, "token")
        row.operator(KESO_OT_new_token.bl_idname, text="", icon="FILE_REFRESH")
        row.operator(KESO_OT_copy_token.bl_idname, text="", icon="COPYDOWN")
        sub = box.column()
        sub.prop(self, "tls_cert")
        sub.prop(self, "tls_key")

        box = layout.box()
        box.label(text="Fichiers et sécurité")
        box.prop(self, "workdir")
        box.prop(self, "use_undo")
        box.prop(self, "allow_python")
        if self.allow_python:
            box.label(text="Python actif : un jeton volé donne accès à cette machine.", icon="ERROR")

        box = layout.box()
        box.prop(self, "use_autostart")
        box.prop(self, "use_log")
        box.operator(KESO_OT_copy_keso_config.bl_idname, icon="COPYDOWN")


class KESO_OT_start(bpy.types.Operator):
    bl_idname = "keso_bridge.start"
    bl_label = "Démarrer"
    bl_description = "Démarrer le serveur Keso Bridge"

    def execute(self, context: bpy.types.Context) -> set[str]:  # noqa: ARG002
        error = with_report(start)
        if error:
            self.report({"ERROR"}, error)
            return {"CANCELLED"}
        self.report({"INFO"}, "Keso Bridge démarré")
        return {"FINISHED"}


class KESO_OT_stop(bpy.types.Operator):
    bl_idname = "keso_bridge.stop"
    bl_label = "Arrêter"
    bl_description = "Arrêter le serveur Keso Bridge"

    def execute(self, context: bpy.types.Context) -> set[str]:  # noqa: ARG002
        stop()
        return {"FINISHED"}


class KESO_OT_new_token(bpy.types.Operator):
    bl_idname = "keso_bridge.new_token"
    bl_label = "Nouveau jeton"
    bl_description = "Générer un nouveau jeton (l'ancien cesse de fonctionner)"

    def execute(self, context: bpy.types.Context) -> set[str]:  # noqa: ARG002
        _prefs().token = secrets.token_urlsafe(32)
        _restart_if_running()
        self.report({"INFO"}, "Nouveau jeton généré : mettez à jour le connecteur Keso")
        return {"FINISHED"}


class KESO_OT_copy_token(bpy.types.Operator):
    bl_idname = "keso_bridge.copy_token"
    bl_label = "Copier le jeton"
    bl_description = "Copier le jeton dans le presse-papiers"

    def execute(self, context: bpy.types.Context) -> set[str]:
        prefs = _prefs()
        if not prefs.token:
            prefs.token = secrets.token_urlsafe(32)
        context.window_manager.clipboard = prefs.token
        self.report({"INFO"}, "Jeton copié")
        return {"FINISHED"}


class KESO_OT_copy_keso_config(bpy.types.Operator):
    bl_idname = "keso_bridge.copy_keso_config"
    bl_label = "Copier les réglages du connecteur Keso"
    bl_description = "Copier un résumé des valeurs à saisir dans Keso (sans le jeton)"

    def execute(self, context: bpy.types.Context) -> set[str]:
        prefs = _prefs()
        host = prefs.host.strip()
        shown = "<adresse IP de cette machine>" if host in ("0.0.0.0", "::", "") else host
        context.window_manager.clipboard = "\n".join((
            "Identifiant : blender",
            "Schéma : " + ("https" if prefs.tls_cert else "http"),
            "Hôte : " + shown,
            "Port : {}".format(prefs.port),
            "Chemins autorisés : /openapi.json, /api/v1/",
            "Authentification : Bearer token (le jeton du module)",
            "Délai : 600000 ms (rendus longs)",
        ))
        self.report({"INFO"}, "Réglages copiés")
        return {"FINISHED"}


def _autostart() -> None:
    try:
        if _prefs().use_autostart and not bpy.app.background:
            with_report(start)
    except KeyError:
        pass
    return None


def _cli(argv: list[str]) -> int:
    """``blender -b [file.blend] --command keso_bridge [options]``."""
    parser = argparse.ArgumentParser(prog="keso_bridge", description="Keso Bridge sans interface")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--allow", default=DEFAULT_ALLOWED, help="IP ou CIDR autorisés, séparés par des virgules")
    parser.add_argument("--workdir", default="")
    parser.add_argument("--allow-python", action="store_true")
    parser.add_argument("--tls-cert", default="")
    parser.add_argument("--tls-key", default="")
    args = parser.parse_args(argv)
    token = os.environ.get("KESO_BRIDGE_TOKEN", "")
    if not token:
        print("Définissez KESO_BRIDGE_TOKEN (32 caractères au moins), par exemple :", file=sys.stderr)
        print("  " + secrets.token_urlsafe(32), file=sys.stderr)
        return 2
    try:
        config = _config_from(args.host, args.port, token, args.allow, args.allow_python, args.tls_cert, args.tls_key)
        _apply_settings(args.workdir, args.allow_python, undo=False)
        bridge = server.Bridge(config, operations.OPERATIONS, server.direct_dispatcher, _log)
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 2
    _log("à l'écoute sur {}:{} (Ctrl+C pour arrêter)".format(config.host, config.port))
    try:
        bridge.serve_blocking()
    except KeyboardInterrupt:
        pass
    return 0


CLASSES = (KesoBridgePreferences, KESO_OT_start, KESO_OT_stop, KESO_OT_new_token, KESO_OT_copy_token,
           KESO_OT_copy_keso_config)
_cli_handle = None


def register() -> None:
    global _cli_handle
    for cls in CLASSES:
        bpy.utils.register_class(cls)
    if hasattr(bpy.utils, "register_cli_command"):
        _cli_handle = bpy.utils.register_cli_command("keso_bridge", _cli)
    if not bpy.app.background:
        bpy.app.timers.register(_autostart, first_interval=1.0)


def unregister() -> None:
    global _cli_handle
    stop()
    if _cli_handle is not None:
        bpy.utils.unregister_cli_command(_cli_handle)
        _cli_handle = None
    for cls in reversed(CLASSES):
        bpy.utils.unregister_class(cls)
