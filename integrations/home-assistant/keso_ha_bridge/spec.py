# SPDX-License-Identifier: GPL-3.0-or-later
"""Operations published by Keso Home Assistant Bridge and their OpenAPI spec.

Pure Python, standard library only. The generated OpenAPI 3.0.3 document
follows what Keso's discovery (``src/discovery/parse.ts``) and MCP schema
builder (``src/mcp/operations.ts``) require: snake_case operationIds, simple
identifier path placeholders, scalar path/query parameters, flat JSON POST
bodies with ``additionalProperties: false``, no ``nullable``, no ``readOnly``,
no combinators (``oneOf``/``anyOf``/``allOf``) and no binary formats.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

API_PREFIX = "/api/v1"
OPENAPI_PATH = "/openapi.json"

AUDIT_FILTER_MODES = ("unavailable", "unknown", "disabled", "orphaned", "all")
TRACE_DOMAINS = ("automation", "script")
REGISTRY_KINDS = ("areas", "devices", "floors", "labels")
AREA_ACTIONS = ("create", "update", "delete")
ENTITY_REGISTRY_ACTIONS = ("update", "remove")
BACKUP_MODES = ("full", "partial")
ADDON_ACTIONS = ("start", "stop", "restart", "reload")
RELOAD_TARGETS = (
    "automation", "script", "scene", "template", "group",
    "input_boolean", "input_number", "input_select", "input_text",
    "input_datetime", "input_button", "timer", "counter",
    "person", "zone", "core_config",
)


@dataclass(frozen=True)
class Param:
    name: str
    location: str  # "path" or "query"
    type: str
    required: bool = False
    description: str = ""
    enum: tuple[str, ...] | None = None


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
    pattern: re.Pattern[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        regex = re.sub(r"\\\{([a-z_]+)\\\}", r"(?P<\1>[^/]+)", re.escape(self.path))
        object.__setattr__(self, "pattern", re.compile("^" + regex + "$"))


def _str(description: str = "", enum: tuple[str, ...] | None = None) -> dict:
    schema: dict = {"type": "string"}
    if description:
        schema["description"] = description
    if enum:
        schema["enum"] = list(enum)
    return schema


def _int(description: str = "") -> dict:
    schema: dict = {"type": "integer"}
    if description:
        schema["description"] = description
    return schema


def _bool(description: str = "") -> dict:
    schema: dict = {"type": "boolean"}
    if description:
        schema["description"] = description
    return schema


def _arr(description: str = "", item_type: str = "string") -> dict:
    schema: dict = {"type": "array", "items": {"type": item_type}}
    if description:
        schema["description"] = description
    return schema


def _obj(description: str = "") -> dict:
    schema: dict = {"type": "object"}
    if description:
        schema["description"] = description
    return schema


ENTITY_ID_PARAM = Param("entity_id", "path", "string", True, "Identifiant de l'entité Home Assistant (ex. light.salon).")
AUTOMATION_ID_PARAM = Param("automation_id", "path", "string", True, "Identifiant de l'automatisation.")
SCRIPT_ID_PARAM = Param("script_id", "path", "string", True, "Identifiant du script.")
SLUG_PARAM = Param("slug", "path", "string", True, "Slug de l'add-on Supervisor.")


ROUTES: tuple[Route, ...] = (
    # 1-7: État, santé, journaux, réparations et intégrations
    Route("GET", "/status", "get_status", "État du bridge, mode (haos_addon/standalone) et connexion Home Assistant"),
    Route("GET", "/capabilities", "get_capabilities",
          "Capacités, domaines rechargeables, extensions protégées et workflow de maintenance"),
    Route("GET", "/health", "get_system_health",
          "Synthèse santé Core, Supervisor, intégrations en erreur et entités indisponibles"),
    Route("GET", "/logs/errors", "get_error_log", "Lire et filtrer le journal d'erreurs Home Assistant Core", params=(
        Param("tail_lines", "query", "integer", False, "Nombre maximal de lignes finales à retourner (défaut 100, max 500)."),
        Param("search", "query", "string", False, "Filtre texte insensible à la casse."),
        Param("level", "query", "string", False, "Filtre sur le niveau de log (ERROR, WARNING, INFO, DEBUG)."),
    )),
    Route("GET", "/repairs", "list_repairs", "Lister les problèmes ouverts dans Home Assistant Repairs"),
    Route("GET", "/integrations", "list_integrations", "Lister les entrées de configuration et leur état", params=(
        Param("domain", "query", "string", False, "Filtrer par domaine d'intégration."),
        Param("only_errors", "query", "boolean", False, "Ne retourner que les intégrations dont l'état n'est pas loaded."),
    )),
    Route("POST", "/integrations/reload", "reload_integration", "Recharger une entrée d'intégration par entry_id", body={
        "entry_id": _str("Identifiant de l'entrée de configuration à recharger."),
    }, body_required=("entry_id",), mutating=True),

    # 8-11: Audit entités et traces
    Route("GET", "/entities/audit", "audit_entities",
          "Auditer les entités indisponibles, inconnues, désactivées ou orphelines", params=(
              Param("filter_mode", "query", "string", False,
                    "Mode de filtrage : unavailable (défaut), unknown, disabled, orphaned, all.",
                    AUDIT_FILTER_MODES),
              Param("domain", "query", "string", False, "Filtrer par domaine d'entité (ex. light, sensor)."),
              Param("area_id", "query", "string", False, "Filtrer par identifiant de pièce."),
              Param("search", "query", "string", False, "Recherche texte sur entity_id ou nom."),
              Param("limit", "query", "integer", False, "Nombre maximal d'entités retournées (défaut 50, max 200)."),
          )),
    Route("GET", "/entities/detail/{entity_id}", "get_entity_details",
          "Lire l'état, l'entrée de registre et l'appareil d'une entité", params=(ENTITY_ID_PARAM,)),
    Route("GET", "/traces", "list_traces", "Lister les traces d'exécution d'automatisations ou scripts", params=(
        Param("domain", "query", "string", False, "Domaine ciblé : automation ou script.", TRACE_DOMAINS),
        Param("item_id", "query", "string", False, "Identifiant de l'automatisation ou du script."),
    )),
    Route("GET", "/traces/detail", "get_trace", "Lire le détail d'une exécution (trace) spécifique", params=(
        Param("domain", "query", "string", True, "Domaine : automation ou script.", TRACE_DOMAINS),
        Param("item_id", "query", "string", True, "Identifiant de l'automatisation ou du script."),
        Param("run_id", "query", "string", True, "Identifiant d'exécution de la trace."),
    )),

    # 12-20: Fichiers /config, validation et rechargement/redémarrage
    Route("GET", "/config/files", "list_config_files", "Lister les fichiers de configuration accessibles dans /config", params=(
        Param("subdir", "query", "string", False, "Sous-dossier relatif à lister dans /config."),
    )),
    Route("GET", "/config/file", "read_config_file", "Lire un fichier dans /config (pagination par lignes)", params=(
        Param("path", "query", "string", True, "Chemin relatif dans /config."),
        Param("start_line", "query", "integer", False, "Première ligne à lire (1 par défaut)."),
        Param("max_lines", "query", "integer", False, "Nombre maximal de lignes à lire (200 par défaut, max 1000)."),
    )),
    Route("GET", "/config/secret_keys", "list_secret_keys",
          "Lister uniquement les noms de clés top-level de secrets.yaml sans exposer de valeurs"),
    Route("POST", "/config/file", "write_config_file",
          "Écrire un fichier dans /config avec sauvegarde automatique et validation optionnelle", body={
              "path": _str("Chemin relatif du fichier dans /config."),
              "content": _str("Contenu complet UTF-8 à écrire."),
              "validate_after_write": _bool("Vérifier la configuration HA après écriture avec rollback si invalide."),
          }, body_required=("path", "content"), mutating=True),
    Route("GET", "/config/backups", "list_config_backups",
          "Lister les sauvegardes locales créées avant modification dans .keso_backups"),
    Route("POST", "/config/restore", "restore_config_backup",
          "Restaurer une sauvegarde de fichier depuis .keso_backups", body={
              "backup_name": _str("Nom de la sauvegarde à restaurer."),
              "validate_after_restore": _bool("Vérifier la configuration HA après restauration avec rollback si invalide."),
          }, body_required=("backup_name",), mutating=True),
    Route("POST", "/config/check", "check_config", "Vérifier la validité de la configuration Home Assistant Core",
          body={}, long_running=True),
    Route("POST", "/config/reload", "reload_domain", "Recharger à chaud un domaine YAML de Home Assistant", body={
        "target": _str("Domaine à recharger.", RELOAD_TARGETS),
    }, body_required=("target",), mutating=True),
    Route("POST", "/core/restart", "restart_core", "Redémarrer Home Assistant Core", body={
        "check_first": _bool("Exécuter check_config avant de redémarrer (true par défaut)."),
    }, mutating=True, long_running=True),

    # 21-26: Automatisations et scripts
    Route("GET", "/automations/{automation_id}", "get_automation_config",
          "Lire la configuration brute d'une automatisation", params=(AUTOMATION_ID_PARAM,)),
    Route("POST", "/automations/{automation_id}", "save_automation_config",
          "Créer ou mettre à jour la configuration d'une automatisation", params=(AUTOMATION_ID_PARAM,), body={
              "config": _obj("Objet de configuration de l'automatisation."),
              "reload": _bool("Recharger les automatisations après sauvegarde."),
          }, body_required=("config",), mutating=True),
    Route("DELETE", "/automations/{automation_id}", "delete_automation_config",
          "Supprimer une automatisation", params=(AUTOMATION_ID_PARAM,), mutating=True),
    Route("GET", "/scripts/{script_id}", "get_script_config",
          "Lire la configuration brute d'un script", params=(SCRIPT_ID_PARAM,)),
    Route("POST", "/scripts/{script_id}", "save_script_config",
          "Créer ou mettre à jour la configuration d'un script", params=(SCRIPT_ID_PARAM,), body={
              "config": _obj("Objet de configuration du script."),
              "reload": _bool("Recharger les scripts après sauvegarde."),
          }, body_required=("config",), mutating=True),
    Route("DELETE", "/scripts/{script_id}", "delete_script_config",
          "Supprimer un script", params=(SCRIPT_ID_PARAM,), mutating=True),

    # 27-33: Registres, Lovelace et Templates
    Route("GET", "/registries", "list_registries",
          "Lister un registre Home Assistant (areas, devices, floors, labels)", params=(
              Param("kind", "query", "string", True, "Type de registre : areas, devices, floors ou labels.",
                    REGISTRY_KINDS),
              Param("search", "query", "string", False, "Filtre texte insensible à la casse."),
              Param("area_id", "query", "string", False, "Filtrer par identifiant de pièce."),
              Param("limit", "query", "integer", False, "Nombre maximal d'entrées retournées."),
          )),
    Route("POST", "/registries/areas", "manage_area",
          "Créer, modifier ou supprimer une pièce dans le registre des zones", body={
              "action": _str("Opération sur le registre des pièces.", AREA_ACTIONS),
              "area_id": _str("Identifiant de la pièce (requis pour update/delete)."),
              "name": _str("Nom affiché de la pièce."),
              "floor_id": _str("Identifiant de l'étage associé."),
              "icon": _str("Icône MDI (ex. mdi:sofa)."),
              "aliases": _arr("Liste des alias de la pièce."),
          }, body_required=("action",), mutating=True),
    Route("POST", "/registries/entity", "update_entity_registry",
          "Mettre à jour ou supprimer une entrée du registre d'entités", body={
              "action": _str("Opération sur le registre d'entité.", ENTITY_REGISTRY_ACTIONS),
              "entity_id": _str("Identifiant courant de l'entité."),
              "new_entity_id": _str("Nouvel identifiant pour renommer l'entité."),
              "name": _str("Nom personnalisé de l'entité."),
              "area_id": _str("Identifiant de la pièce assignée."),
              "disabled_by": _str("Source de désactivation (ex. user ou chaîne vide pour réactiver)."),
              "hidden_by": _str("Source de masquage (ex. user ou chaîne vide pour réafficher)."),
              "labels": _arr("Liste d'identifiants de labels."),
          }, body_required=("action", "entity_id"), mutating=True),
    Route("GET", "/dashboards", "list_dashboards", "Lister les tableaux de bord Lovelace"),
    Route("GET", "/dashboards/config", "get_dashboard_config",
          "Lire la configuration YAML/JSON d'un tableau de bord Lovelace", params=(
              Param("url_path", "query", "string", False, "Chemin URL du dashboard (omis pour le dashboard par défaut)."),
          )),
    Route("POST", "/dashboards/config", "save_dashboard_config",
          "Sauvegarder la configuration d'un tableau de bord Lovelace", body={
              "config": _obj("Configuration Lovelace complète du tableau de bord."),
              "url_path": _str("Chemin URL du dashboard (omis pour le dashboard par défaut)."),
          }, body_required=("config",), mutating=True),
    Route("POST", "/templates/render", "render_template",
          "Évaluer un template Jinja2 via Home Assistant Core", body={
              "template": _str("Expression ou modèle Jinja2 à évaluer."),
          }, body_required=("template",)),

    # 34-39: HAOS Supervisor
    Route("GET", "/supervisor/backups", "list_backups", "Lister les sauvegardes Supervisor HAOS"),
    Route("POST", "/supervisor/backups", "create_backup",
          "Créer une sauvegarde complète ou partielle via Supervisor", body={
              "name": _str("Nom de la sauvegarde."),
              "mode": _str("Type de sauvegarde.", BACKUP_MODES),
              "homeassistant": _bool("Inclure Home Assistant Core (mode partiel)."),
              "folders": _arr("Dossiers à inclure (mode partiel)."),
              "addons": _arr("Slugs des add-ons à inclure (mode partiel)."),
          }, mutating=True, long_running=True),
    Route("GET", "/supervisor/updates", "list_updates",
          "Lister les mises à jour disponibles (Supervisor, Core, OS, add-ons)"),
    Route("GET", "/supervisor/addons", "list_addons", "Lister les add-ons installés dans Supervisor"),
    Route("GET", "/supervisor/addons/{slug}/logs", "get_addon_logs",
          "Lire les dernières lignes du journal d'un add-on Supervisor", params=(
              SLUG_PARAM,
              Param("tail_lines", "query", "integer", False, "Nombre maximal de lignes finales (défaut 100, max 500)."),
          )),
    Route("POST", "/supervisor/addons/{slug}/action", "addon_action",
          "Démarrer, arrêter, redémarrer ou recharger un add-on Supervisor", params=(SLUG_PARAM,), body={
              "action": _str("Action sur l'add-on.", ADDON_ACTIONS),
          }, body_required=("action",), mutating=True, long_running=True),
)


def match_route(method: str, path: str) -> tuple[Route | None, dict[str, str], bool]:
    """Return (route, path_args, path_known).

    ``path_known`` is True when ``path`` matches a known endpoint for another
    HTTP method, allowing the caller to answer with HTTP 405.
    """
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


def openapi_document(version: str = "0.1.0") -> dict:
    """Build the OpenAPI 3.0.3 document compatible with Keso discovery."""
    paths: dict[str, dict] = {}
    for route in ROUTES:
        operation: dict = {
            "operationId": route.operation_id,
            "summary": route.summary,
            "responses": {"200": {"description": "OK", "content": {"application/json": {"schema": {"type": "object"}}}}},
        }
        if route.params:
            parameters = []
            for p in route.params:
                param_schema: dict = {"type": p.type}
                if p.enum:
                    param_schema["enum"] = list(p.enum)
                parameters.append({
                    "name": p.name,
                    "in": p.location,
                    "required": p.required,
                    "description": p.description,
                    "schema": param_schema,
                })
            operation["parameters"] = parameters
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
            "title": "Keso Home Assistant Bridge",
            "version": version,
            "description": "Configuration, diagnostic et maintenance de Home Assistant (HAOS et autonome) via HTTP.",
        },
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
        "security": [{"bearer": []}],
        "paths": paths,
    }


__all__ = (
    "ADDON_ACTIONS",
    "API_PREFIX",
    "AREA_ACTIONS",
    "AUDIT_FILTER_MODES",
    "BACKUP_MODES",
    "ENTITY_REGISTRY_ACTIONS",
    "OPENAPI_PATH",
    "Param",
    "REGISTRY_KINDS",
    "RELOAD_TARGETS",
    "ROUTES",
    "Route",
    "TRACE_DOMAINS",
    "match_route",
    "openapi_document",
)
