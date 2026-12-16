# SPDX-License-Identifier: GPL-3.0-or-later
"""Blender operations behind each route. Always called on the main thread.

The data API (``bpy.data``, ``bmesh``) is preferred over ``bpy.ops`` wherever
possible: it does not depend on the window, area or selection, so it behaves
the same from a timer, in background mode and in the interface. ``bpy.ops`` is
only used for render, file and import/export operators, inside a context
override when a window exists.
"""

from __future__ import annotations

import base64
import contextlib
import io
import math
import os
import re
import traceback
from collections.abc import Callable
from typing import Any

import bmesh
import bpy
from mathutils import Matrix

from . import spec
from .server import BridgeError

FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,120}$")
MAX_INLINE_IMAGE_BYTES = 6 * 1024 * 1024
MAX_LIST = 2000


class Settings:
    """Values read from the add-on preferences when the server starts."""

    workdir: str = ""
    undo: bool = True
    python_enabled: bool = False
    version: str = "0.0.0"


settings = Settings()


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def _r(value: float) -> float:
    return round(float(value), 4)


def _vec(values: Any) -> list[float]:
    return [_r(v) for v in values]


def _scene() -> bpy.types.Scene:
    scene = bpy.context.scene
    if scene is None:
        scene = bpy.data.scenes[0]
    return scene


def _bad(code: str, message: str) -> BridgeError:
    return BridgeError(400, code, message)


def _vector(body: dict, key: str, size: int = 3) -> list[float] | None:
    value = body.get(key)
    if value is None:
        return None
    if (not isinstance(value, list) or len(value) != size
            or not all(isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) for v in value)):
        raise _bad("invalid_vector", "{} attend {} nombres.".format(key, size))
    return [float(v) for v in value]


def _color(body: dict, key: str) -> list[float] | None:
    value = body.get(key)
    if value is None:
        return None
    if (not isinstance(value, list) or len(value) not in (3, 4)
            or not all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in value)):
        raise _bad("invalid_color", "{} attend [r, g, b] ou [r, g, b, a] entre 0 et 1.".format(key))
    rgba = [min(max(float(v), 0.0), 1.0) for v in value]
    return rgba if len(rgba) == 4 else rgba + [1.0]


def _number(body: dict, key: str, minimum: float | None = None, maximum: float | None = None) -> float | None:
    value = body.get(key)
    if value is None:
        return None
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value):
        raise _bad("invalid_number", "{} attend un nombre.".format(key))
    if (minimum is not None and value < minimum) or (maximum is not None and value > maximum):
        raise _bad("out_of_range", "{} doit être entre {} et {}.".format(key, minimum, maximum))
    return float(value)


def _integer(body: dict, key: str, minimum: int | None = None, maximum: int | None = None) -> int | None:
    value = body.get(key)
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool):
        raise _bad("invalid_integer", "{} attend un entier.".format(key))
    if (minimum is not None and value < minimum) or (maximum is not None and value > maximum):
        raise _bad("out_of_range", "{} doit être entre {} et {}.".format(key, minimum, maximum))
    return value


def _string(body: dict, key: str, max_length: int = 63) -> str | None:
    value = body.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > max_length:
        raise _bad("invalid_string", "{} attend un texte de {} caractères au plus.".format(key, max_length))
    return value


def _object(name: str) -> bpy.types.Object:
    obj = bpy.data.objects.get(name)
    if obj is None:
        raise BridgeError(404, "object_not_found", "Aucun objet nommé {!r}.".format(name))
    return obj


def _undo(message: str) -> None:
    if not settings.undo or bpy.app.background:
        return
    with contextlib.suppress(Exception):
        bpy.ops.ed.undo_push(message="Keso : " + message)


def _with_window(fn: Callable[[], Any]) -> Any:
    """Run an operator with a window context when one exists."""
    wm = bpy.context.window_manager
    window = bpy.context.window or (wm.windows[0] if wm is not None and len(wm.windows) else None)
    if window is None:
        return fn()
    with bpy.context.temp_override(window=window, screen=window.screen):
        return fn()


def _workdir() -> str:
    path = settings.workdir or os.path.join(os.path.expanduser("~"), "Documents", "Keso Blender")
    os.makedirs(path, exist_ok=True)
    return os.path.realpath(path)


def _workfile(filename: Any, extensions: tuple[str, ...] | None = None) -> str:
    if not isinstance(filename, str) or not FILENAME_RE.match(filename) or ".." in filename:
        raise _bad("invalid_filename", "Nom de fichier simple attendu (lettres, chiffres, espace, . _ -).")
    if extensions is not None and not filename.lower().endswith(extensions):
        raise _bad("invalid_extension", "Extension attendue : " + ", ".join(extensions))
    root = _workdir()
    path = os.path.realpath(os.path.join(root, filename))
    if os.path.dirname(path) != root:
        raise _bad("invalid_filename", "Le fichier doit rester dans le dossier de travail.")
    return path


def _object_summary(obj: bpy.types.Object) -> dict:
    return {"name": obj.name, "type": obj.type, "location": _vec(obj.location)}


def _object_detail(obj: bpy.types.Object) -> dict:
    # dimensions come from the evaluated object: refresh it after a change.
    with contextlib.suppress(Exception):
        bpy.context.view_layer.update()
    detail: dict[str, Any] = {
        "name": obj.name,
        "type": obj.type,
        "location": _vec(obj.location),
        "rotation": [_r(math.degrees(a)) for a in obj.rotation_euler],
        "scale": _vec(obj.scale),
        "dimensions": _vec(obj.dimensions),
        "parent": obj.parent.name if obj.parent else None,
        "children": [child.name for child in obj.children],
        "collections": [c.name for c in obj.users_collection],
        "hide_viewport": obj.hide_viewport,
        "hide_render": obj.hide_render,
        "materials": [slot.material.name for slot in obj.material_slots if slot.material],
        "modifiers": [{"name": m.name, "type": m.type} for m in obj.modifiers],
    }
    if obj.type == "MESH" and obj.data is not None:
        detail["mesh"] = {"vertices": len(obj.data.vertices), "faces": len(obj.data.polygons)}
    elif obj.type == "LIGHT":
        detail["light"] = {"type": obj.data.type, "energy": _r(obj.data.energy), "color": _vec(obj.data.color)}
    elif obj.type == "CAMERA":
        detail["camera"] = {"lens": _r(obj.data.lens), "active": _scene().camera == obj}
    elif obj.type == "FONT":
        detail["text"] = obj.data.body
    return detail


def _apply_transform(obj: bpy.types.Object, body: dict) -> None:
    location = _vector(body, "location")
    rotation = _vector(body, "rotation")
    scale = _vector(body, "scale")
    if location is not None:
        obj.location = location
    if rotation is not None:
        obj.rotation_mode = "XYZ"
        obj.rotation_euler = [math.radians(a) for a in rotation]
    if scale is not None:
        obj.scale = scale


def _collection(name: str | None) -> bpy.types.Collection:
    scene = _scene()
    if not name:
        return scene.collection
    collection = bpy.data.collections.get(name)
    if collection is None:
        collection = bpy.data.collections.new(name)
        scene.collection.children.link(collection)
    return collection


# --------------------------------------------------------------------------
# Mesh primitives (bmesh: no operator context needed)
# --------------------------------------------------------------------------

def _torus(bm: bmesh.types.BMesh, major: float, minor: float, segments: int = 48, rings: int = 12) -> None:
    verts = []
    for i in range(segments):
        u = 2 * math.pi * i / segments
        for j in range(rings):
            v = 2 * math.pi * j / rings
            radius = major + minor * math.cos(v)
            verts.append(bm.verts.new((radius * math.cos(u), radius * math.sin(u), minor * math.sin(v))))
    for i in range(segments):
        for j in range(rings):
            a = verts[i * rings + j]
            b = verts[((i + 1) % segments) * rings + j]
            c = verts[((i + 1) % segments) * rings + (j + 1) % rings]
            d = verts[i * rings + (j + 1) % rings]
            bm.faces.new((a, b, c, d))


def _mesh(primitive: str, name: str, size: float) -> bpy.types.Mesh:
    bm = bmesh.new()
    try:
        half = size / 2
        if primitive == "cube":
            bmesh.ops.create_cube(bm, size=size)
        elif primitive == "uv_sphere":
            bmesh.ops.create_uvsphere(bm, u_segments=32, v_segments=16, radius=half)
        elif primitive == "ico_sphere":
            bmesh.ops.create_icosphere(bm, subdivisions=2, radius=half)
        elif primitive == "cylinder":
            bmesh.ops.create_cone(bm, cap_ends=True, segments=32, radius1=half, radius2=half, depth=size)
        elif primitive == "cone":
            bmesh.ops.create_cone(bm, cap_ends=True, segments=32, radius1=half, radius2=0.0, depth=size)
        elif primitive == "plane":
            bmesh.ops.create_grid(bm, x_segments=1, y_segments=1, size=half)
        elif primitive == "torus":
            _torus(bm, major=half * 0.75, minor=half * 0.25)
        elif primitive == "monkey":
            bmesh.ops.create_monkey(bm, matrix=Matrix.Scale(half, 4))
        mesh = bpy.data.meshes.new(name)
        bm.to_mesh(mesh)
    finally:
        bm.free()
    for polygon in mesh.polygons:
        polygon.use_smooth = primitive in ("uv_sphere", "ico_sphere", "torus", "monkey")
    return mesh


# --------------------------------------------------------------------------
# Operations
# --------------------------------------------------------------------------

def get_status() -> dict:
    return {
        "bridge_version": settings.version,
        "blender_version": bpy.app.version_string,
        "background": bool(bpy.app.background),
        "file": bpy.data.filepath or None,
        "unsaved_changes": bool(bpy.data.is_dirty),
        "scene": _scene().name,
        "objects": len(_scene().objects),
        "python_enabled": settings.python_enabled,
        "workdir": _workdir(),
    }


def get_capabilities() -> dict:
    modifiers = sorted(item.identifier for item in bpy.types.Modifier.bl_rna.properties["type"].enum_items)
    return {
        "primitives": list(spec.PRIMITIVES),
        "export_formats": list(spec.EXPORT_FORMATS),
        "import_formats": list(spec.IMPORT_FORMATS),
        "render_engines": list(spec.RENDER_ENGINES),
        "keyframe_properties": list(spec.KEYFRAME_PATHS),
        "modifier_types": modifiers,
        "units": {"location": "mètres", "rotation": "degrés (Euler XYZ)", "color": "0 à 1, [r, g, b] ou [r, g, b, a]"},
        "files": "Les noms de fichiers sont relatifs au dossier de travail du module, sans sous-dossier.",
        "python_enabled": settings.python_enabled,
        "python": PYTHON_HELP if settings.python_enabled else "Désactivé dans les préférences du module.",
    }


PYTHON_HELP = {
    "usage": "execute_python {\"code\": \"...\"} exécute le code sur le fil principal de Blender. "
             "Affectez la valeur à renvoyer à la variable result (JSON) ; print() est renvoyé dans stdout.",
    "names": "bpy, C (bpy.context), D (bpy.data), bmesh, mathutils, override",
    "operators": "Les opérateurs liés à un éditeur (bpy.ops.object.*, bpy.ops.mesh.*, view3d…) "
                 "s'appellent dans « with override(): ... » (vue 3D) ou « with override('NODE_EDITOR'): ... ».",
    "example": "with override():\n    bpy.ops.mesh.primitive_cube_add(size=1)\nresult = C.active_object.name",
    "errors": "Une exception renvoie ok=false avec la trace ; la scène garde ce qui a été fait avant.",
}


def get_scene() -> dict:
    scene = _scene()
    render = scene.render
    world = scene.world
    color = None
    if world is not None:
        color = _vec(world.color)
    return {
        "name": scene.name,
        "frame_current": scene.frame_current,
        "frame_start": scene.frame_start,
        "frame_end": scene.frame_end,
        "fps": render.fps,
        "render_engine": render.engine,
        "resolution": [render.resolution_x, render.resolution_y, render.resolution_percentage],
        "camera": scene.camera.name if scene.camera else None,
        "world_color": color,
        "unit_system": scene.unit_settings.system,
        "objects": [_object_summary(obj) for obj in list(scene.objects)[:MAX_LIST]],
        "collections": [c.name for c in scene.collection.children_recursive],
    }


def update_scene(body: dict) -> dict:
    scene = _scene()
    render = scene.render
    frame_start = _integer(body, "frame_start", 0, 1_048_574)
    frame_end = _integer(body, "frame_end", 0, 1_048_574)
    frame_current = _integer(body, "frame_current", -1_048_574, 1_048_574)
    fps = _integer(body, "fps", 1, 1000)
    resolution_x = _integer(body, "resolution_x", 4, 16384)
    resolution_y = _integer(body, "resolution_y", 4, 16384)
    percentage = _integer(body, "resolution_percentage", 1, 100)
    engine = _string(body, "render_engine")
    camera_name = _string(body, "camera")
    world_color = _color(body, "world_color")
    if engine is not None and engine not in spec.RENDER_ENGINES:
        raise _bad("invalid_engine", "Moteurs : " + ", ".join(spec.RENDER_ENGINES))
    camera = None
    if camera_name is not None:
        camera = _object(camera_name)
        if camera.type != "CAMERA":
            raise _bad("not_a_camera", "{!r} n'est pas une caméra.".format(camera_name))
    if frame_start is not None:
        scene.frame_start = frame_start
    if frame_end is not None:
        scene.frame_end = frame_end
    if frame_current is not None:
        scene.frame_set(frame_current)
    if fps is not None:
        render.fps = fps
    if resolution_x is not None:
        render.resolution_x = resolution_x
    if resolution_y is not None:
        render.resolution_y = resolution_y
    if percentage is not None:
        render.resolution_percentage = percentage
    if engine is not None:
        render.engine = engine
    if camera is not None:
        scene.camera = camera
    if world_color is not None:
        if scene.world is None:
            scene.world = bpy.data.worlds.new("World")
        scene.world.color = world_color[:3]
        background = _world_background(scene.world)
        if background is not None:
            background.inputs["Color"].default_value = world_color
    _undo("scène modifiée")
    return get_scene()


def _world_background(world: bpy.types.World) -> Any:
    tree = getattr(world, "node_tree", None)
    if tree is None:
        return None
    for node in tree.nodes:
        if node.type == "BACKGROUND":
            return node
    return None


def list_objects(type: str | None = None, limit: int | None = None) -> dict:  # noqa: A002
    limit = 500 if limit is None else max(1, min(limit, MAX_LIST))
    objects = [obj for obj in _scene().objects if type is None or obj.type == type.upper()]
    return {"count": len(objects), "objects": [_object_summary(obj) for obj in objects[:limit]]}


def create_object(body: dict) -> dict:
    primitive = body.get("primitive")
    if primitive not in spec.PRIMITIVES:
        raise _bad("invalid_primitive", "Formes : " + ", ".join(spec.PRIMITIVES))
    name = _string(body, "name") or primitive.replace("light_", "").replace("_", " ").title().replace(" ", "")
    size = _number(body, "size", 0.0001, 100000) or 2.0
    energy = _number(body, "energy", 0, 1e9)
    color = _color(body, "color")
    text = _string(body, "text", 2000)
    collection = _collection(_string(body, "collection"))

    if primitive in ("cube", "uv_sphere", "ico_sphere", "cylinder", "cone", "torus", "plane", "monkey"):
        data: Any = _mesh(primitive, name, size)
    elif primitive == "empty":
        data = None
    elif primitive == "camera":
        data = bpy.data.cameras.new(name)
    elif primitive.startswith("light_"):
        data = bpy.data.lights.new(name, type=primitive[len("light_"):].upper())
        data.energy = energy if energy is not None else (5.0 if primitive == "light_sun" else 1000.0)
        if color is not None:
            data.color = color[:3]
    else:  # text
        data = bpy.data.curves.new(name, type="FONT")
        data.body = text or "Keso"
        data.size = size / 2

    obj = bpy.data.objects.new(name, data)
    if primitive == "empty":
        obj.empty_display_size = size / 2
    collection.objects.link(obj)
    _apply_transform(obj, body)
    if color is not None and obj.type in ("MESH", "FONT"):
        _material(obj, {"color": color})
    _undo("objet ajouté")
    return _object_detail(obj)


def get_object(name: str) -> dict:
    return _object_detail(_object(name))


def update_object(name: str, body: dict | None = None) -> dict:
    body = body or {}
    obj = _object(name)
    new_name = _string(body, "new_name")
    parent_name = _string(body, "parent")
    text = _string(body, "text", 2000)
    parent = None
    if parent_name:
        parent = _object(parent_name)
        if parent == obj or obj in parent.children_recursive:
            raise _bad("invalid_parent", "Un objet ne peut pas être son propre parent.")
    if text is not None and obj.type != "FONT":
        raise _bad("not_a_text", "{!r} n'est pas un objet texte.".format(name))
    _apply_transform(obj, body)
    if parent_name is not None:
        world = obj.matrix_world.copy()
        obj.parent = parent
        obj.matrix_world = world
    for key in ("hide_viewport", "hide_render"):
        if key in body:
            if not isinstance(body[key], bool):
                raise _bad("invalid_boolean", "{} attend true ou false.".format(key))
            setattr(obj, key, body[key])
    if text is not None:
        obj.data.body = text
    if new_name:
        obj.name = new_name
    _undo("objet modifié")
    return _object_detail(obj)


def delete_object(name: str) -> dict:
    obj = _object(name)
    data = obj.data
    bpy.data.objects.remove(obj, do_unlink=True)
    if data is not None and data.users == 0:
        _remove_orphan(data)
    _undo("objet supprimé")
    return {"deleted": name}


def _remove_orphan(data: Any) -> None:
    """Drop the mesh, camera, light or curve left without user."""
    for collection in (bpy.data.meshes, bpy.data.cameras, bpy.data.lights, bpy.data.curves):
        if collection.get(data.name) == data:
            collection.remove(data)
            return


def duplicate_object(name: str, body: dict | None = None) -> dict:
    body = body or {}
    source = _object(name)
    offset = _vector(body, "offset")
    linked = body.get("linked", False)
    if not isinstance(linked, bool):
        raise _bad("invalid_boolean", "linked attend true ou false.")
    copy = source.copy()
    if source.data is not None and not linked:
        copy.data = source.data.copy()
    new_name = _string(body, "new_name")
    if new_name:
        copy.name = new_name
    for collection in source.users_collection:
        collection.objects.link(copy)
    if not source.users_collection:
        _scene().collection.objects.link(copy)
    if offset is not None:
        copy.location = [a + b for a, b in zip(source.location, offset)]
    _undo("objet dupliqué")
    return _object_detail(copy)


def _principled(material: bpy.types.Material) -> Any:
    if hasattr(material, "use_nodes") and not material.use_nodes:
        with contextlib.suppress(Exception):
            material.use_nodes = True
    tree = material.node_tree
    if tree is None:
        return None
    for node in tree.nodes:
        if node.type == "BSDF_PRINCIPLED":
            return node
    return None


def _set_input(node: Any, names: tuple[str, ...], value: Any) -> None:
    for name in names:
        socket = node.inputs.get(name)
        if socket is not None:
            socket.default_value = value
            return


def _material(obj: bpy.types.Object, body: dict) -> bpy.types.Material:
    if obj.type not in ("MESH", "CURVE", "FONT", "SURFACE", "META"):
        raise _bad("no_material", "{!r} ne peut pas porter de matériau.".format(obj.name))
    name = _string(body, "material") or (obj.active_material.name if obj.active_material else obj.name + " Material")
    material = bpy.data.materials.get(name) or bpy.data.materials.new(name)
    color = _color(body, "color")
    emission = _color(body, "emission_color")
    metallic = _number(body, "metallic", 0, 1)
    roughness = _number(body, "roughness", 0, 1)
    strength = _number(body, "emission_strength", 0, 1e6)
    alpha = _number(body, "alpha", 0, 1)
    node = _principled(material)
    if color is not None:
        material.diffuse_color = color
        if node is not None:
            _set_input(node, ("Base Color",), color)
    if node is not None:
        if metallic is not None:
            _set_input(node, ("Metallic",), metallic)
        if roughness is not None:
            _set_input(node, ("Roughness",), roughness)
        if emission is not None:
            _set_input(node, ("Emission Color", "Emission"), emission)
        if strength is not None:
            _set_input(node, ("Emission Strength",), strength)
        if alpha is not None:
            _set_input(node, ("Alpha",), alpha)
    if metallic is not None:
        material.metallic = metallic
    if roughness is not None:
        material.roughness = roughness
    if obj.material_slots and obj.active_material_index < len(obj.material_slots):
        obj.material_slots[obj.active_material_index].material = material
    else:
        obj.data.materials.append(material)
    return material


def set_material(name: str, body: dict | None = None) -> dict:
    obj = _object(name)
    material = _material(obj, body or {})
    _undo("matériau modifié")
    return {"object": obj.name, "material": material.name, "diffuse_color": _vec(material.diffuse_color)}


def _assign_setting(target: Any, key: str, value: Any) -> None:
    rna = target.bl_rna.properties.get(key)
    if rna is None or key == "rna_type" or rna.is_readonly:
        raise _bad("invalid_setting", "Réglage inconnu ou en lecture seule : {}".format(key))
    if rna.type == "POINTER":
        if value in (None, ""):
            setattr(target, key, None)
            return
        if not isinstance(value, str):
            raise _bad("invalid_setting", "{} attend le nom d'un objet.".format(key))
        setattr(target, key, _object(value))
        return
    if rna.type == "COLLECTION":
        raise _bad("invalid_setting", "Réglage non modifiable : {}".format(key))
    try:
        setattr(target, key, value)
    except (TypeError, ValueError, AttributeError) as error:
        raise _bad("invalid_setting", "{} : {}".format(key, error)) from error


def add_modifier(name: str, body: dict) -> dict:
    obj = _object(name)
    kind = _string(body, "type")
    valid = {item.identifier for item in bpy.types.Modifier.bl_rna.properties["type"].enum_items}
    if kind not in valid:
        raise _bad("invalid_modifier", "Types valides : voir get_capabilities.")
    settings_in = body.get("settings") or {}
    if not isinstance(settings_in, dict) or len(settings_in) > 50:
        raise _bad("invalid_settings", "settings attend un objet (50 réglages au plus).")
    try:
        modifier = obj.modifiers.new(_string(body, "name") or kind.title(), kind)
    except (TypeError, RuntimeError) as error:
        raise _bad("invalid_modifier", str(error)) from error
    if modifier is None:
        raise _bad("invalid_modifier", "Ce modificateur ne s'applique pas à {!r}.".format(obj.name))
    try:
        for key, value in settings_in.items():
            _assign_setting(modifier, str(key), value)
    except BridgeError:
        obj.modifiers.remove(modifier)
        raise
    _undo("modificateur ajouté")
    return {"object": obj.name, "modifier": modifier.name, "type": modifier.type}


def remove_modifier(name: str, modifier: str) -> dict:
    obj = _object(name)
    found = obj.modifiers.get(modifier)
    if found is None:
        raise BridgeError(404, "modifier_not_found", "Aucun modificateur {!r} sur {!r}.".format(modifier, name))
    obj.modifiers.remove(found)
    _undo("modificateur retiré")
    return {"object": obj.name, "removed": modifier}


def insert_keyframe(name: str, body: dict) -> dict:
    obj = _object(name)
    frame = _integer(body, "frame", -1_048_574, 1_048_574)
    prop = body.get("property")
    if prop not in spec.KEYFRAME_PATHS:
        raise _bad("invalid_property", "Propriétés : " + ", ".join(spec.KEYFRAME_PATHS))
    value = _vector(body, "value")
    if value is not None:
        if prop == "rotation_euler":
            obj.rotation_mode = "XYZ"
            value = [math.radians(a) for a in value]
        setattr(obj, prop, value)
    obj.keyframe_insert(data_path=prop, frame=frame)
    _undo("image clé posée")
    return {"object": obj.name, "property": prop, "frame": frame}


def list_materials() -> dict:
    return {"materials": [
        {"name": m.name, "users": m.users, "diffuse_color": _vec(m.diffuse_color)}
        for m in list(bpy.data.materials)[:MAX_LIST]
    ]}


def render_image(body: dict | None = None) -> dict:
    body = body or {}
    scene = _scene()
    filename = body.get("filename") or "render.png"
    path = _workfile(filename, (".png",))
    frame = _integer(body, "frame", -1_048_574, 1_048_574)
    percentage = _integer(body, "resolution_percentage", 1, 100)
    return_image = body.get("return_image", False)
    if not isinstance(return_image, bool):
        raise _bad("invalid_boolean", "return_image attend true ou false.")
    if scene.camera is None:
        raise BridgeError(409, "no_camera", "La scène n'a pas de caméra active (update_scene camera).")
    render = scene.render
    previous = (render.filepath, render.resolution_percentage, render.image_settings.file_format)
    try:
        if frame is not None:
            scene.frame_set(frame)
        if percentage is not None:
            render.resolution_percentage = percentage
        render.filepath = path
        render.image_settings.file_format = "PNG"
        _with_window(lambda: bpy.ops.render.render(write_still=True))
    finally:
        render.filepath, render.resolution_percentage, render.image_settings.file_format = previous
    result: dict[str, Any] = {"file": os.path.basename(path), "path": path, "frame": scene.frame_current}
    if return_image:
        size = os.path.getsize(path)
        if size > MAX_INLINE_IMAGE_BYTES:
            raise BridgeError(413, "image_too_large", "Image de plus de 6 Mo : baissez resolution_percentage.")
        with open(path, "rb") as handle:
            result["image_png_base64"] = base64.b64encode(handle.read()).decode("ascii")
    return result


def list_files() -> dict:
    root = _workdir()
    entries = []
    for entry in sorted(os.scandir(root), key=lambda e: e.name)[:MAX_LIST]:
        if entry.is_file():
            entries.append({"name": entry.name, "bytes": entry.stat().st_size})
    return {"workdir": root, "files": entries}


def save_file(body: dict | None = None) -> dict:
    body = body or {}
    filename = body.get("filename")
    if filename is None:
        if not bpy.data.filepath:
            raise BridgeError(409, "unsaved_file", "Fichier jamais enregistré : indiquez filename.")
        _with_window(lambda: bpy.ops.wm.save_mainfile())
    else:
        path = _workfile(filename, (".blend",))
        _with_window(lambda: bpy.ops.wm.save_as_mainfile(filepath=path))
    return {"file": bpy.data.filepath}


def open_file(body: dict) -> dict:
    path = _workfile(body.get("filename"), (".blend",))
    if not os.path.isfile(path):
        raise BridgeError(404, "file_not_found", "Fichier absent du dossier de travail.")
    # Never auto-run scripts embedded in the file.
    _with_window(lambda: bpy.ops.wm.open_mainfile(filepath=path, use_scripts=False))
    return get_status()


def _export_operator(fmt: str, path: str, selected: bool) -> Callable[[], Any]:
    if fmt in ("glb", "gltf"):
        return lambda: bpy.ops.export_scene.gltf(
            filepath=path, export_format="GLB" if fmt == "glb" else "GLTF_SEPARATE", use_selection=selected)
    if fmt == "obj":
        return lambda: bpy.ops.wm.obj_export(filepath=path, export_selected_objects=selected)
    if fmt == "fbx":
        return lambda: bpy.ops.export_scene.fbx(filepath=path, use_selection=selected)
    if fmt == "stl":
        return lambda: bpy.ops.wm.stl_export(filepath=path, export_selected_objects=selected)
    return lambda: bpy.ops.wm.usd_export(filepath=path, selected_objects_only=selected)


def export_scene(body: dict) -> dict:
    fmt = body.get("format")
    if fmt not in spec.EXPORT_FORMATS:
        raise _bad("invalid_format", "Formats : " + ", ".join(spec.EXPORT_FORMATS))
    extension = {"usd": ".usdc"}.get(fmt, "." + fmt)
    path = _workfile(body.get("filename"), (extension,) if fmt != "usd" else (".usd", ".usdc", ".usda"))
    selected = body.get("selected_only", False)
    if not isinstance(selected, bool):
        raise _bad("invalid_boolean", "selected_only attend true ou false.")
    try:
        _with_window(_export_operator(fmt, path, selected))
    except (RuntimeError, AttributeError) as error:
        raise BridgeError(500, "export_failed", str(error).strip()[:300]) from error
    return {"file": os.path.basename(path), "bytes": os.path.getsize(path) if os.path.exists(path) else 0}


def import_file(body: dict) -> dict:
    extensions = tuple("." + ext for ext in spec.IMPORT_FORMATS)
    path = _workfile(body.get("filename"), extensions)
    if not os.path.isfile(path):
        raise BridgeError(404, "file_not_found", "Fichier absent du dossier de travail.")
    before = set(bpy.data.objects)
    ext = os.path.splitext(path)[1].lower()
    if ext in (".glb", ".gltf"):
        fn = lambda: bpy.ops.import_scene.gltf(filepath=path)  # noqa: E731
    elif ext == ".obj":
        fn = lambda: bpy.ops.wm.obj_import(filepath=path)  # noqa: E731
    elif ext == ".fbx":
        fn = lambda: bpy.ops.import_scene.fbx(filepath=path)  # noqa: E731
    elif ext == ".stl":
        fn = lambda: bpy.ops.wm.stl_import(filepath=path)  # noqa: E731
    else:
        fn = lambda: bpy.ops.wm.usd_import(filepath=path)  # noqa: E731
    try:
        _with_window(fn)
    except (RuntimeError, AttributeError) as error:
        raise BridgeError(500, "import_failed", str(error).strip()[:300]) from error
    added = [obj.name for obj in bpy.data.objects if obj not in before]
    _undo("fichier importé")
    return {"imported": added}


@contextlib.contextmanager
def area_override(area_type: str = "VIEW_3D"):  # type: ignore[no-untyped-def]
    """Context for operators that need an editor, e.g.
    ``with override(): bpy.ops.object.shade_smooth()``.

    Code sent by Keso runs from a timer, without area or region: operators
    tied to an editor fail with "context is incorrect" unless they get one.
    Without interface (``blender -b``) there is no editor: the block gets
    the scene and its view layer, which mesh and object operators need.
    """
    wm = bpy.context.window_manager
    for window in (wm.windows if wm is not None else ()):
        for area in window.screen.areas:
            if area.type != area_type:
                continue
            region = next((r for r in area.regions if r.type == "WINDOW"), None)
            with bpy.context.temp_override(window=window, screen=window.screen, area=area, region=region):
                yield
            return
    scene = _scene()
    with bpy.context.temp_override(scene=scene, view_layer=scene.view_layers[0]):
        yield


def execute_python(body: dict) -> dict:
    if not settings.python_enabled:
        raise BridgeError(403, "python_disabled", "L'exécution de Python est désactivée.")
    code = body.get("code")
    if not isinstance(code, str) or len(code) > 200_000:
        raise _bad("invalid_code", "code attend un texte de 200 000 caractères au plus.")
    import mathutils

    namespace: dict[str, Any] = {
        "bpy": bpy, "C": bpy.context, "D": bpy.data, "bmesh": bmesh, "mathutils": mathutils,
        "override": area_override, "__name__": "__keso__", "result": None,
    }
    stdout = io.StringIO()
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stdout):
            exec(compile(code, "<keso>", "exec"), namespace)  # noqa: S102 - opt-in, documented
    except Exception:  # noqa: BLE001 - the traceback is the useful answer here
        return {"ok": False, "stdout": stdout.getvalue()[-20000:], "error": traceback.format_exc(limit=5)[-5000:]}
    result = namespace.get("result")
    try:
        import json

        json.dumps(result)
    except (TypeError, ValueError):
        result = repr(result)[:20000]
    _undo("code Python")
    return {"ok": True, "stdout": stdout.getvalue()[-20000:], "result": result}


OPERATIONS: dict[str, Callable[..., Any]] = {
    name: globals()[name] for name in (route.operation_id for route in spec.ROUTES)
}
