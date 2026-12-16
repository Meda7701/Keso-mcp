# SPDX-License-Identifier: GPL-3.0-or-later
"""End-to-end test of Keso Bridge inside a real Blender, without interface.

    blender -b --factory-startup --python integrations/blender/tests/run_tests.py -- [openapi_out.json]

The server runs in Blender's main thread (as in background mode); a client
thread sends real HTTP requests. Exit code 0 means every check passed.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import threading
import traceback
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import bpy  # noqa: E402

from keso_bridge import operations, server, spec  # noqa: E402

TOKEN = "t" * 40
failures: list[str] = []
checks = 0


def check(condition: bool, label: str) -> None:
    global checks
    checks += 1
    if not condition:
        failures.append(label)
        print("ÉCHEC :", label)


class Client:
    def __init__(self, base: str) -> None:
        self.base = base

    def call(self, method: str, path: str, body: dict | None = None, token: str | None = TOKEN,
             raw: bytes | None = None, content_type: str = "application/json") -> tuple[int, dict]:
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        request = urllib.request.Request(self.base + path, data=data, method=method)
        if token is not None:
            request.add_header("Authorization", "Bearer " + token)
        if data is not None:
            request.add_header("Content-Type", content_type)
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read() or b"{}")


def scenario(c: Client, workdir: str) -> None:
    status, _ = c.call("GET", "/api/v1/status", token=None)
    check(status == 401, "sans jeton -> 401")
    status, _ = c.call("GET", "/api/v1/status", token="x" * 40)
    check(status == 401, "mauvais jeton -> 401")

    status, doc = c.call("GET", "/openapi.json")
    check(status == 200 and doc.get("openapi") == "3.0.3", "openapi.json servi")
    ids = {op["operationId"] for item in doc["paths"].values() for op in item.values()}
    check("execute_python" not in ids, "execute_python absent quand Python est désactivé")
    check(len(ids) == len(spec.ROUTES) - 1, "toutes les autres opérations publiées")

    status, body = c.call("GET", "/api/v1/status")
    check(status == 200 and body["python_enabled"] is False, "status")
    status, body = c.call("GET", "/api/v1/capabilities")
    check(status == 200 and "SUBSURF" in body["modifier_types"], "capabilities")

    for primitive in spec.PRIMITIVES:
        status, body = c.call("POST", "/api/v1/objects", {"primitive": primitive, "name": "T_" + primitive})
        check(status == 200 and body.get("name") == "T_" + primitive, "création " + primitive + " " + str(body))

    status, body = c.call("POST", "/api/v1/objects", {
        "primitive": "cube", "name": "Box", "location": [1, 2, 3], "rotation": [0, 0, 45],
        "scale": [1, 1, 2], "color": [1, 0, 0], "size": 1})
    check(status == 200 and body["location"] == [1, 2, 3] and body["rotation"][2] == 45, "cube placé")
    check(body["materials"] == ["Box Material"], "cube coloré")

    status, body = c.call("GET", "/api/v1/objects/Box")
    check(status == 200 and body["dimensions"] == [1, 1, 2], "lecture objet")
    status, body = c.call("PATCH", "/api/v1/objects/Box", {"location": [0, 0, 1], "new_name": "Box 2"})
    check(status == 200 and body["name"] == "Box 2", "renommage")
    status, body = c.call("GET", "/api/v1/objects/Box%202")
    check(status == 200 and body["location"] == [0, 0, 1], "nom avec espace encodé")

    status, body = c.call("POST", "/api/v1/objects/Box%202/duplicate", {"new_name": "Copy", "offset": [3, 0, 0]})
    check(status == 200 and body["location"] == [3, 0, 1], "duplication")

    status, body = c.call("POST", "/api/v1/objects/Copy/modifiers",
                          {"type": "SUBSURF", "name": "Lisse", "settings": {"levels": 2}})
    check(status == 200 and body["modifier"] == "Lisse", "modificateur " + str(body))
    status, body = c.call("POST", "/api/v1/objects/Copy/modifiers",
                          {"type": "MIRROR", "settings": {"mirror_object": "Box 2", "use_axis": [True, True, False]}})
    check(status == 200, "modificateur avec objet et vecteur " + str(body))
    status, body = c.call("POST", "/api/v1/objects/Copy/modifiers", {"type": "BEVEL", "settings": {"nope": 1}})
    check(status == 400 and body["error"] == "invalid_setting", "réglage inconnu refusé")
    check(len(bpy.data.objects["Copy"].modifiers) == 2, "modificateur refusé non conservé")
    status, body = c.call("DELETE", "/api/v1/objects/Copy/modifiers/Lisse")
    check(status == 200, "retrait modificateur")

    status, body = c.call("POST", "/api/v1/objects/Copy/material",
                          {"material": "Metal", "color": [0.2, 0.2, 0.9, 1], "metallic": 1, "roughness": 0.3})
    check(status == 200 and body["material"] == "Metal", "matériau " + str(body))
    status, body = c.call("POST", "/api/v1/objects/Copy/keyframes", {"frame": 10, "property": "location",
                                                                   "value": [0, 0, 5]})
    check(status == 200, "image clé")
    check(bpy.data.objects["Copy"].animation_data is not None, "animation créée")

    status, body = c.call("GET", "/api/v1/objects?type=mesh&limit=3")
    check(status == 200 and len(body["objects"]) == 3 and body["count"] > 3, "liste filtrée")
    status, body = c.call("GET", "/api/v1/materials")
    check(status == 200 and any(m["name"] == "Metal" for m in body["materials"]), "liste matériaux")

    status, body = c.call("POST", "/api/v1/render", {"filename": "a.png"})
    check(status == 409 and body["error"] == "no_camera", "rendu sans caméra refusé")
    status, body = c.call("PATCH", "/api/v1/scene", {
        "camera": "T_camera", "render_engine": "BLENDER_WORKBENCH", "resolution_x": 64, "resolution_y": 48,
        "frame_end": 20, "world_color": [0.1, 0.1, 0.1]})
    check(status == 200 and body["camera"] == "T_camera" and body["resolution"][:2] == [64, 48], "scène " + str(body))
    c.call("PATCH", "/api/v1/objects/T_camera", {"location": [0, -12, 4], "rotation": [75, 0, 0]})
    status, body = c.call("POST", "/api/v1/render", {"filename": "shot.png", "return_image": True})
    check(status == 200 and base64.b64decode(body.get("image_png_base64", ""))[:4] == b"\x89PNG", "rendu " + str(body)[:200])

    for fmt, name in (("glb", "scene.glb"), ("obj", "scene.obj"), ("stl", "scene.stl")):
        status, body = c.call("POST", "/api/v1/file/export", {"format": fmt, "filename": name})
        check(status == 200 and body["bytes"] > 0, "export " + fmt + " " + str(body))
    status, body = c.call("POST", "/api/v1/file/import", {"filename": "scene.obj"})
    check(status == 200 and len(body["imported"]) > 0, "import obj " + str(body)[:200])

    status, body = c.call("POST", "/api/v1/file/save", {})
    check(status == 409, "enregistrer sans nom refusé")
    status, body = c.call("POST", "/api/v1/file/save", {"filename": "test.blend"})
    check(status == 200 and body["file"].endswith("test.blend"), "enregistrement")
    status, body = c.call("GET", "/api/v1/files")
    names = {f["name"] for f in body.get("files", [])}
    check({"shot.png", "scene.glb", "test.blend"} <= names, "liste fichiers " + str(names))

    for bad in ("../evil.png", "sub/evil.png", "..png", ".hidden.png", "C:evil.png"):
        status, body = c.call("POST", "/api/v1/render", {"filename": bad})
        check(status == 400, "nom refusé : " + bad)
    status, body = c.call("POST", "/api/v1/file/export", {"format": "glb", "filename": "x.exe"})
    check(status == 400 and body["error"] == "invalid_extension", "extension refusée")

    status, body = c.call("DELETE", "/api/v1/objects/Copy")
    check(status == 200 and "Copy" not in bpy.data.objects, "suppression")
    status, body = c.call("GET", "/api/v1/objects/Copy")
    check(status == 404, "objet absent -> 404")
    status, body = c.call("POST", "/api/v1/objects", {"primitive": "cube", "evil": 1})
    check(status == 400 and body["error"] == "unknown_field", "champ inconnu refusé")
    status, body = c.call("POST", "/api/v1/objects", {"primitive": "teapot"})
    check(status == 400 and body["error"] == "invalid_primitive", "forme inconnue refusée")
    status, body = c.call("POST", "/api/v1/objects", {"primitive": "cube", "location": [1, 2]})
    check(status == 400, "vecteur incomplet refusé")
    status, body = c.call("POST", "/api/v1/objects", raw=b"{oops")
    check(status == 400 and body["error"] == "invalid_json", "JSON invalide refusé")
    status, body = c.call("POST", "/api/v1/objects", raw=b"x" * (server.MAX_REQUEST_BYTES + 1))
    check(status == 413, "corps trop gros refusé")
    status, body = c.call("POST", "/api/v1/python", {"code": "result = 1"})
    check(status == 403 and body["error"] == "python_disabled", "Python refusé par défaut")
    status, body = c.call("PUT", "/api/v1/objects/Box%202", {})
    check(status == 405, "méthode non permise")
    status, body = c.call("GET", "/api/v1/nothing")
    check(status == 404, "route inconnue")

    status, body = c.call("POST", "/api/v1/file/open", {"filename": "test.blend"})
    check(status == 200 and body["file"].endswith("test.blend"), "ouverture .blend " + str(body))
    check("Box 2" in bpy.data.objects, "fichier rouvert avec ses objets")


def unit_checks(workdir: str) -> None:
    config = server.BridgeConfig("127.0.0.1", 1, TOKEN, server.parse_networks("10.0.0.1"))
    bridge = server.Bridge(config, operations.OPERATIONS, server.direct_dispatcher)
    try:
        bridge.handle("GET", "/api/v1/status", "127.0.0.1", "Bearer " + TOKEN, None, "", None)
        check(False, "client hors liste refusé")
    except server.BridgeError as error:
        check(error.status == 403, "client hors liste refusé")
    check(server.client_allowed("::ffff:10.0.0.1", config.allowed_networks), "IPv4 mappée en IPv6 acceptée")
    for bad in (dict(token="court"), dict(allowed_networks=()), dict(tls_cert="a.pem")):
        values = dict(host="127.0.0.1", port=8765, token=TOKEN, allowed_networks=server.parse_networks("127.0.0.1"))
        values.update(bad)
        try:
            server.validate_config(server.BridgeConfig(**values))
            check(False, "configuration refusée " + str(bad))
        except ValueError:
            check(True, "configuration refusée")
    enabled = spec.openapi_document(True, "1")
    check(any("execute_python" == op["operationId"] for item in enabled["paths"].values() for op in item.values()),
          "execute_python publié quand activé")
    operations.settings.python_enabled = True
    result = operations.execute_python({"code": "print('hi')\nresult = len(bpy.data.objects)"})
    check(result["ok"] and result["stdout"] == "hi\n" and isinstance(result["result"], int), "Python activé")
    result = operations.execute_python({"code": "raise ValueError('boom')"})
    check(not result["ok"] and "boom" in result["error"], "erreur Python renvoyée")
    result = operations.execute_python({"code": (
        "with override():\n"
        "    bpy.ops.mesh.primitive_cube_add(size=1)\n"
        "    bpy.context.active_object.name = 'ViaOps'\n"
        "    bpy.ops.object.shade_smooth()\n"
        "result = [o.name for o in D.objects if o.name == 'ViaOps']")})
    check(result["ok"] and result["result"] == ["ViaOps"], "opérateur via override " + str(result.get("error"))[-600:])
    check(isinstance(operations.get_capabilities()["python"], dict), "mode d'emploi Python publié")
    operations.settings.python_enabled = False


def threaded_checks() -> None:
    """Interactive path: HTTP in threads, bpy work drained on the main thread
    (what the bpy.app.timers callback does in the interface)."""
    import time

    dispatcher = server.MainThreadDispatcher()
    config = server.BridgeConfig("127.0.0.1", 0, TOKEN, server.parse_networks("127.0.0.1"), version="test")
    bridge = server.Bridge(config, operations.OPERATIONS, dispatcher)
    bridge.start_in_thread()
    host, port = bridge.address
    client = Client("http://{}:{}".format(host, port))
    results: list[tuple[int, dict]] = []
    main_thread = threading.get_ident()
    seen_threads: set[int] = set()
    original = operations.OPERATIONS["create_object"]

    def spy(**kwargs):  # type: ignore[no-untyped-def]
        seen_threads.add(threading.get_ident())
        return original(**kwargs)

    operations.OPERATIONS["create_object"] = spy

    def worker(index: int) -> None:
        results.append(client.call("POST", "/api/v1/objects", {"primitive": "cube", "name": "Par{}".format(index)}))

    workers = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for thread in workers:
        thread.start()
    deadline = time.monotonic() + 60
    while any(thread.is_alive() for thread in workers) and time.monotonic() < deadline:
        dispatcher.drain()
        time.sleep(0.01)
    for thread in workers:
        thread.join(timeout=1)
    operations.OPERATIONS["create_object"] = original
    bridge.stop()
    check(len(results) == 8 and all(status == 200 for status, _ in results), "8 requêtes parallèles")
    check(seen_threads == {main_thread}, "travail Blender exécuté sur le fil principal")
    check(all("Par{}".format(i) in bpy.data.objects for i in range(8)), "objets créés en parallèle")


def main() -> int:
    argv = sys.argv[sys.argv.index("--") + 1:] if "--" in sys.argv else []
    workdir = tempfile.mkdtemp(prefix="keso-bridge-")
    operations.settings.workdir = workdir
    operations.settings.version = "test"
    for obj in list(bpy.data.objects):
        bpy.data.objects.remove(obj)

    config = server.BridgeConfig("127.0.0.1", 0, TOKEN, server.parse_networks("127.0.0.1, ::1"), version="test")
    bridge = server.Bridge(config, operations.OPERATIONS, server.direct_dispatcher)
    bridge.httpd = bridge._bind(threaded=False)
    host, port = bridge.address
    client = Client("http://{}:{}".format(host, port))
    if argv:
        with open(argv[0], "w", encoding="utf-8") as handle:
            json.dump(spec.openapi_document(False, "test"), handle)

    def run() -> None:
        try:
            scenario(client, workdir)
        except Exception:  # noqa: BLE001
            failures.append("exception : " + traceback.format_exc())
        finally:
            bridge.httpd.shutdown()

    thread = threading.Thread(target=run)
    thread.start()
    bridge.httpd.serve_forever()  # main thread: bpy is only touched here
    thread.join()
    bridge.httpd.server_close()
    unit_checks(workdir)
    threaded_checks()

    print("{} vérifications, {} échec(s)".format(checks, len(failures)))
    for failure in failures:
        print(" -", failure)
    return 1 if failures else 0


if __name__ == "__main__":
    code = main()
    sys.stdout.flush()
    os._exit(code)
