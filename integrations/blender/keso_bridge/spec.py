# SPDX-License-Identifier: GPL-3.0-or-later
"""Operations published by Keso Bridge and their OpenAPI description.

Pure Python: no ``bpy`` import, so the route table and the document can be
checked outside Blender. The document follows what Keso's discovery accepts:
OpenAPI 3.0 in JSON, snake_case operationIds, path and query parameters of
scalar types, and flat JSON bodies with ``additionalProperties: false``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

API_PREFIX = "/api/v1"
OPENAPI_PATH = "/openapi.json"

PRIMITIVES = (
    "cube", "uv_sphere", "ico_sphere", "cylinder", "cone", "torus", "plane", "monkey",
    "empty", "camera", "light_point", "light_sun", "light_spot", "light_area", "text",
)
EXPORT_FORMATS = ("glb", "gltf", "obj", "fbx", "stl", "usd")
IMPORT_FORMATS = ("glb", "gltf", "obj", "fbx", "stl", "usd", "usda", "usdc", "usdz")
RENDER_ENGINES = ("BLENDER_EEVEE", "BLENDER_WORKBENCH", "CYCLES")
KEYFRAME_PATHS = ("location", "rotation_euler", "scale")


@dataclass(frozen=True)
class Param:
    name: str
    location: str  # "path" or "query"
    type: str
    required: bool = False
    description: str = ""


@dataclass(frozen=True)
class Route:
    method: str
    path: str  # relative to API_PREFIX, with {name} placeholders
    operation_id: str
    summary: str
    params: tuple[Param, ...] = ()
    body: dict[str, dict] | None = None
    body_required: tuple[str, ...] = ()
    mutating: bool = False
    long_running: bool = False
    python_only: bool = False
    pattern: re.Pattern[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        regex = re.sub(r"\\\{([a-z_]+)\\\}", r"(?P<\1>[^/]+)", re.escape(self.path))
        object.__setattr__(self, "pattern", re.compile("^" + regex + "$"))


def _vec(size: int, description: str) -> dict:
    return {"type": "array", "items": {"type": "number"}, "minItems": size, "maxItems": size, "description": description}


NAME = Param("name", "path", "string", True, "Nom exact de l'objet dans Blender.")
VEC3_LOCATION = _vec(3, "Position [x, y, z] en mètres.")
VEC3_ROTATION = _vec(3, "Rotation [x, y, z] en degrés (Euler XYZ).")
VEC3_SCALE = _vec(3, "Échelle [x, y, z].")
COLOR = {"type": "array", "items": {"type": "number"}, "minItems": 3, "maxItems": 4,
         "description": "Couleur [r, g, b] ou [r, g, b, a], valeurs entre 0 et 1."}
FILENAME = {"type": "string", "description": "Nom de fichier simple, sans dossier, dans le dossier de travail du module."}

ROUTES: tuple[Route, ...] = (
    Route("GET", "/status", "get_status", "État de Blender et du module"),
    Route("GET", "/capabilities", "get_capabilities",
          "Valeurs permises : formes, formats, moteurs de rendu, modificateurs, unités"),
    Route("GET", "/scene", "get_scene", "Résumé de la scène active"),
    Route("PATCH", "/scene", "update_scene", "Modifier la scène active (images, rendu, caméra)", body={
        "frame_current": {"type": "integer"},
        "frame_start": {"type": "integer"},
        "frame_end": {"type": "integer"},
        "fps": {"type": "integer"},
        "render_engine": {"type": "string", "enum": list(RENDER_ENGINES)},
        "resolution_x": {"type": "integer"},
        "resolution_y": {"type": "integer"},
        "resolution_percentage": {"type": "integer"},
        "camera": {"type": "string", "description": "Nom de l'objet caméra à rendre active."},
        "world_color": COLOR,
    }, mutating=True),
    Route("GET", "/objects", "list_objects", "Lister les objets de la scène", params=(
        Param("type", "query", "string", False, "Filtre par type Blender : MESH, CAMERA, LIGHT, EMPTY, CURVE, FONT…"),
        Param("limit", "query", "integer", False, "Nombre maximal d'objets (500 par défaut)."),
    )),
    Route("POST", "/objects", "create_object", "Ajouter un objet (forme de base, caméra, lumière, texte)", body={
        "primitive": {"type": "string", "enum": list(PRIMITIVES)},
        "name": {"type": "string"},
        "location": VEC3_LOCATION,
        "rotation": VEC3_ROTATION,
        "scale": VEC3_SCALE,
        "size": {"type": "number", "description": "Taille de la forme en mètres (2 par défaut)."},
        "text": {"type": "string", "description": "Texte affiché, pour la forme text."},
        "energy": {"type": "number", "description": "Puissance d'une lumière (W, ou intensité pour le soleil)."},
        "color": COLOR,
        "collection": {"type": "string", "description": "Collection cible (créée si absente)."},
    }, body_required=("primitive",), mutating=True),
    Route("GET", "/objects/{name}", "get_object", "Lire un objet", params=(NAME,)),
    Route("PATCH", "/objects/{name}", "update_object", "Déplacer, tourner, redimensionner ou renommer un objet",
          params=(NAME,), body={
              "location": VEC3_LOCATION,
              "rotation": VEC3_ROTATION,
              "scale": VEC3_SCALE,
              "new_name": {"type": "string"},
              "parent": {"type": "string", "description": "Nom du parent ; chaîne vide pour détacher."},
              "hide_viewport": {"type": "boolean"},
              "hide_render": {"type": "boolean"},
              "text": {"type": "string", "description": "Nouveau texte, pour un objet texte."},
          }, mutating=True),
    Route("DELETE", "/objects/{name}", "delete_object", "Supprimer un objet", params=(NAME,), mutating=True),
    Route("POST", "/objects/{name}/duplicate", "duplicate_object", "Dupliquer un objet", params=(NAME,), body={
        "new_name": {"type": "string"},
        "linked": {"type": "boolean", "description": "Partager le maillage avec l'original."},
        "offset": _vec(3, "Décalage [x, y, z] de la copie en mètres."),
    }, mutating=True),
    Route("POST", "/objects/{name}/material", "set_material", "Créer ou modifier le matériau d'un objet",
          params=(NAME,), body={
              "material": {"type": "string", "description": "Nom du matériau (réutilisé s'il existe)."},
              "color": COLOR,
              "metallic": {"type": "number"},
              "roughness": {"type": "number"},
              "emission_color": COLOR,
              "emission_strength": {"type": "number"},
              "alpha": {"type": "number"},
          }, mutating=True),
    Route("POST", "/objects/{name}/modifiers", "add_modifier", "Ajouter un modificateur", params=(NAME,), body={
        "type": {"type": "string", "description": "Type Blender : SUBSURF, BEVEL, ARRAY, MIRROR, SOLIDIFY…"},
        "name": {"type": "string"},
        "settings": {"type": "object", "description": "Réglages du modificateur, par nom de propriété Blender."},
    }, body_required=("type",), mutating=True),
    Route("DELETE", "/objects/{name}/modifiers/{modifier}", "remove_modifier", "Retirer un modificateur",
          params=(NAME, Param("modifier", "path", "string", True, "Nom du modificateur.")), mutating=True),
    Route("POST", "/objects/{name}/keyframes", "insert_keyframe", "Poser une image clé", params=(NAME,), body={
        "frame": {"type": "integer"},
        "property": {"type": "string", "enum": list(KEYFRAME_PATHS)},
        "value": _vec(3, "Valeur à poser avant l'image clé (rotation en degrés)."),
    }, body_required=("frame", "property"), mutating=True),
    Route("GET", "/materials", "list_materials", "Lister les matériaux"),
    Route("POST", "/render", "render_image", "Rendre une image fixe dans le dossier de travail", body={
        "filename": FILENAME,
        "frame": {"type": "integer"},
        "resolution_percentage": {"type": "integer"},
        "return_image": {"type": "boolean", "description": "Renvoyer aussi l'image PNG en base64."},
    }, long_running=True),
    Route("GET", "/files", "list_files", "Lister le dossier de travail"),
    Route("POST", "/file/save", "save_file", "Enregistrer le fichier .blend", body={
        "filename": FILENAME,
    }, mutating=True),
    Route("POST", "/file/open", "open_file", "Ouvrir un fichier .blend du dossier de travail", body={
        "filename": FILENAME,
    }, body_required=("filename",), mutating=True, long_running=True),
    Route("POST", "/file/export", "export_scene", "Exporter la scène dans le dossier de travail", body={
        "format": {"type": "string", "enum": list(EXPORT_FORMATS)},
        "filename": FILENAME,
        "selected_only": {"type": "boolean"},
    }, body_required=("format", "filename"), long_running=True),
    Route("POST", "/file/import", "import_file", "Importer un fichier du dossier de travail", body={
        "filename": FILENAME,
    }, body_required=("filename",), mutating=True, long_running=True),
    Route("POST", "/python", "execute_python",
          "Exécuter du code Python dans Blender (désactivé par défaut)", body={
              "code": {"type": "string", "description": "Code Python ; la variable result est renvoyée."},
          }, body_required=("code",), mutating=True, long_running=True, python_only=True),
)


def match_route(method: str, path: str) -> tuple[Route | None, dict[str, str], bool]:
    """Return (route, path arguments, path_known). path_known is True when the
    path exists for another method, so the caller can answer 405."""
    if not path.startswith(API_PREFIX + "/"):
        return None, {}, False
    relative = path[len(API_PREFIX):]
    known = False
    for route in ROUTES:
        found = route.pattern.match(relative)
        if found is None:
            continue
        known = True
        if route.method == method:
            return route, dict(found.groupdict()), True
    return None, {}, known


def openapi_document(python_enabled: bool, version: str) -> dict:
    """Build the OpenAPI 3.0 document. The Python operation only appears when
    it is enabled, so Keso never offers it otherwise."""
    paths: dict[str, dict] = {}
    for route in ROUTES:
        if route.python_only and not python_enabled:
            continue
        operation: dict = {
            "operationId": route.operation_id,
            "summary": route.summary,
            "responses": {"200": {"description": "OK", "content": {"application/json": {"schema": {"type": "object"}}}}},
        }
        if route.params:
            operation["parameters"] = [
                {"name": p.name, "in": p.location, "required": p.required, "description": p.description,
                 "schema": {"type": p.type}}
                for p in route.params
            ]
        if route.body is not None:
            schema: dict = {"type": "object", "additionalProperties": False, "properties": route.body}
            if route.body_required:
                schema["required"] = list(route.body_required)
            operation["requestBody"] = {
                "required": bool(route.body_required),
                "content": {"application/json": {"schema": schema}},
            }
        paths.setdefault(API_PREFIX + route.path, {})[route.method.lower()] = operation
    return {
        "openapi": "3.0.3",
        "info": {
            "title": "Keso Bridge for Blender",
            "version": version,
            "description": "Pilotage de Blender par HTTP, pour Keso ou tout client OpenAPI.",
        },
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
        "security": [{"bearer": []}],
        "paths": paths,
    }
