# SPDX-License-Identifier: GPL-3.0-or-later
"""Home Assistant maintenance operations bound to each HTTP bridge."""

from __future__ import annotations

import re
from collections.abc import Callable
from functools import partial
from typing import Any

from . import __version__, spec
from .config_files import (
    BACKUPS_DIRNAME,
    MAX_BACKUPS,
    MAX_CONFIG_WRITE_BYTES,
    READABLE_EXTENSIONS,
    READONLY_EXTENSIONS,
    WRITABLE_EXTENSIONS,
    ConfigFileManager,
)
from .ha_client import HAClient
from .server import BridgeError, validate_identifier

MAX_LOG_RETURN_BYTES = 128 * 1024  # 128 KiB
MAX_ERROR_LOG_LINES = 500
MAX_AUDIT_LIMIT = 200
MAX_REGISTRY_LIMIT = 1000
MAX_HEALTH_ERROR_ENTRIES = 25

SELF_ADDON_SLUGS = frozenset({"self", "keso_ha_bridge", "local_keso_ha_bridge"})

_ENTRY_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,256}$")
_ENTITY_ID_RE = re.compile(r"^[a-z0-9_]+\.[a-z0-9_]+$")

_REGISTRY_COMMANDS = {
    "areas": "config/area_registry/list",
    "devices": "config/device_registry/list",
    "floors": "config/floor_registry/list",
    "labels": "config/label_registry/list",
}


def _tail_and_cap_lines(
    raw_text: str,
    *,
    tail_lines: int,
    level: str = "",
    search: str = "",
    max_bytes: int = MAX_LOG_RETURN_BYTES,
) -> dict[str, Any]:
    lines = raw_text.splitlines()
    total_lines = len(lines)

    filtered = lines
    clean_level = level.strip()
    if clean_level:
        level_re = re.compile(r"\b" + re.escape(clean_level) + r"\b", re.IGNORECASE)
        filtered = [line for line in filtered if level_re.search(line)]

    clean_search = search.strip().lower()
    if clean_search:
        filtered = [line for line in filtered if clean_search in line.lower()]

    matching_lines = len(filtered)
    selected = filtered[-tail_lines:] if tail_lines > 0 else []

    kept: list[str] = []
    byte_count = 0
    truncated_by_bytes = False
    for line in reversed(selected):
        line_bytes = len(line.encode("utf-8"))
        sep_bytes = 1 if kept else 0
        if byte_count + sep_bytes + line_bytes > max_bytes:
            if not kept:
                raw_tail = line.encode("utf-8")[-max_bytes:]
                kept.append(raw_tail.decode("utf-8", errors="ignore"))
            truncated_by_bytes = True
            break
        kept.append(line)
        byte_count += sep_bytes + line_bytes
    kept.reverse()

    return {
        "content": "\n".join(kept),
        "returned_lines": len(kept),
        "matching_lines": matching_lines,
        "total_lines": total_lines,
        "truncated": (len(filtered) > len(selected)) or truncated_by_bytes,
    }


def _is_update_available(item: dict[str, Any]) -> bool:
    if item.get("update_available") is True:
        return True
    version = item.get("version")
    latest = item.get("version_latest")
    return bool(version and latest and version != latest)


def _matches_search(item: dict[str, Any], needle: str) -> bool:
    fields = ("name", "name_by_user", "area_id", "id", "floor_id", "label_id", "manufacturer", "model")
    for field in fields:
        value = item.get(field)
        if isinstance(value, str) and needle in value.lower():
            return True
    aliases = item.get("aliases")
    if isinstance(aliases, list):
        for alias in aliases:
            if isinstance(alias, str) and needle in alias.lower():
                return True
    return False


class HAOperations:
    """Implementation of all 39 Keso Home Assistant Bridge operations."""

    def __init__(
        self,
        ha_client: HAClient,
        config_files: ConfigFileManager | None = None,
        *,
        allow_config_write: bool | None = None,
        allow_supervisor_actions: bool = False,
        version: str = __version__,
    ) -> None:
        self.ha = ha_client
        if config_files is None:
            eff_write = bool(allow_config_write) if allow_config_write is not None else False
            self.files = ConfigFileManager(None, allow_config_write=eff_write)
        else:
            self.files = config_files
            if allow_config_write is None:
                eff_write = bool(self.files.allow_config_write)
            else:
                eff_write = bool(allow_config_write)
                self.files.allow_config_write = eff_write
        self.allow_config_write = eff_write
        self.allow_supervisor_actions = bool(allow_supervisor_actions)
        self.version = version

    # -- Guards -----------------------------------------------------------

    def _require_config_write(self) -> None:
        if not self.allow_config_write or not self.files.allow_config_write:
            raise BridgeError(403, "config_write_disabled", "L'écriture dans /config est désactivée.")

    def _require_supervisor(self) -> None:
        if not self.ha.supervisor_available:
            raise BridgeError(
                501,
                "supervisor_unavailable",
                "API Supervisor indisponible en mode autonome (requiert un Add-on HAOS avec SUPERVISOR_TOKEN).",
            )

    def _require_supervisor_actions(self) -> None:
        self._require_supervisor()
        if not self.allow_supervisor_actions:
            raise BridgeError(
                403,
                "supervisor_actions_disabled",
                "Les actions Supervisor mutantes sont désactivées.",
            )

    # -- 1-4: Santé & journaux -------------------------------------------

    def get_status(self) -> dict[str, Any]:
        try:
            cfg = self.ha.core_get("/config")
            core: dict[str, Any] = {
                "connected": True,
                "version": cfg.get("version") if isinstance(cfg, dict) else None,
                "state": cfg.get("state") if isinstance(cfg, dict) else None,
                "location_name": cfg.get("location_name") if isinstance(cfg, dict) else None,
            }
        except BridgeError as error:
            core = {"connected": False, "error": error.code, "message": error.message}

        if not self.ha.supervisor_available:
            supervisor: dict[str, Any] = {"available": False, "connected": False}
        else:
            try:
                sup = self.ha.supervisor_get("/supervisor/info")
                supervisor = {
                    "available": True,
                    "connected": True,
                    "version": sup.get("version") if isinstance(sup, dict) else None,
                    "healthy": sup.get("healthy") if isinstance(sup, dict) else None,
                    "supported": sup.get("supported") if isinstance(sup, dict) else None,
                    "arch": sup.get("arch") if isinstance(sup, dict) else None,
                }
            except BridgeError as error:
                supervisor = {
                    "available": True,
                    "connected": False,
                    "error": error.code,
                    "message": error.message,
                }

        return {
            "version": self.version,
            "mode": self.ha.mode,
            "config_dir_available": self.files.available,
            "allow_config_write": self.allow_config_write,
            "allow_supervisor_actions": self.allow_supervisor_actions,
            "supervisor_available": self.ha.supervisor_available,
            "core": core,
            "supervisor": supervisor,
        }

    def get_capabilities(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "mode": self.ha.mode,
            "features": {
                "config_dir_available": self.files.available,
                "allow_config_write": self.allow_config_write,
                "allow_supervisor_actions": self.allow_supervisor_actions,
                "supervisor_available": self.ha.supervisor_available,
            },
            "reload_targets": list(spec.RELOAD_TARGETS),
            "audit_filter_modes": list(spec.AUDIT_FILTER_MODES),
            "trace_domains": list(spec.TRACE_DOMAINS),
            "registry_kinds": list(spec.REGISTRY_KINDS),
            "area_actions": list(spec.AREA_ACTIONS),
            "entity_registry_actions": list(spec.ENTITY_REGISTRY_ACTIONS),
            "backup_modes": list(spec.BACKUP_MODES),
            "addon_actions": list(spec.ADDON_ACTIONS),
            "protected_self_addons": sorted(SELF_ADDON_SLUGS),
            "config_files": {
                "readable_extensions": list(READABLE_EXTENSIONS),
                "writable_extensions": list(WRITABLE_EXTENSIONS),
                "readonly_extensions": list(READONLY_EXTENSIONS),
                "max_write_bytes": MAX_CONFIG_WRITE_BYTES,
                "max_backups": MAX_BACKUPS,
                "backups_dir": BACKUPS_DIRNAME,
                "protected_paths": [
                    "secrets.yaml",
                    "secrets.yml",
                    ".storage/*",
                    ".cloud/*",
                    ".git/*",
                    f"{BACKUPS_DIRNAME}/*",
                    "deps/*",
                    "tts/*",
                    "*.pem",
                    "*.key",
                    "*.pfx",
                    "*.p12",
                    "*.crt",
                    "*.der",
                    "*.db*",
                    "*.sqlite*",
                ],
            },
            "write_validation_contract": {
                "http_status_on_invalid_config": 200,
                "response_on_invalid_config": {
                    "ok": False,
                    "validated": True,
                    "valid": False,
                    "rolled_back": True,
                    "errors": "...",
                },
                "default_validate_after_write": "true for .yaml/.yml files, false otherwise unless explicitly requested",
                "default_validate_after_restore": True,
                "atomic_rollback": True,
            },
            "recommended_workflow": [
                "1. Inspecter la santé et les journaux (get_status, get_system_health, get_error_log, list_repairs).",
                "2. Diagnostiquer les intégrations et entités ciblées (list_integrations, audit_entities, list_traces).",
                "3. Créer une sauvegarde Supervisor (create_backup) avant toute modification majeure si disponible.",
                "4. Lire uniquement les clés de secrets (list_secret_keys) et les fichiers YAML pertinents (read_config_file).",
                "5. Modifier via write_config_file avec validate_after_write=true (backup .keso_backups et rollback atomique automatiques).",
                "6. Appliquer à chaud via reload_domain ou reload_integration, ou restart_core en dernier recours.",
            ],
        }

    def get_system_health(self) -> dict[str, Any]:
        core_cfg = self.ha.core_get("/config")
        states = self.ha.core_get("/states")
        entries = self.ha.ws_command("config_entries/get")

        states_list = states if isinstance(states, list) else []
        entries_list = entries if isinstance(entries, list) else []

        unavailable_count = sum(
            1 for item in states_list if isinstance(item, dict) and item.get("state") == "unavailable"
        )
        unknown_count = sum(
            1 for item in states_list if isinstance(item, dict) and item.get("state") == "unknown"
        )

        loaded_count = sum(
            1 for entry in entries_list if isinstance(entry, dict) and entry.get("state") == "loaded"
        )
        error_entries = [
            entry for entry in entries_list if isinstance(entry, dict) and entry.get("state") != "loaded"
        ]

        supervisor_section: dict[str, Any]
        supervisor_ok = True
        if not self.ha.supervisor_available:
            supervisor_section = {"available": False}
        else:
            supervisor_section = {"available": True}
            for key, endpoint in (
                ("supervisor", "/supervisor/info"),
                ("core", "/core/info"),
                ("os", "/os/info"),
                ("host", "/host/info"),
                ("resolution", "/resolution/info"),
            ):
                try:
                    supervisor_section[key] = self.ha.supervisor_get(endpoint)
                except BridgeError as error:
                    supervisor_section[key] = {"error": error.code, "message": error.message}
                    if key in ("supervisor", "core"):
                        supervisor_ok = False
            sup_info = supervisor_section.get("supervisor")
            if isinstance(sup_info, dict) and "error" not in sup_info:
                supervisor_ok = supervisor_ok and bool(sup_info.get("healthy", True))

        core_state = core_cfg.get("state", "RUNNING") if isinstance(core_cfg, dict) else "UNKNOWN"
        healthy = bool(core_state == "RUNNING" and not error_entries and supervisor_ok)

        return {
            "healthy": healthy,
            "mode": self.ha.mode,
            "core": {
                "version": core_cfg.get("version") if isinstance(core_cfg, dict) else None,
                "state": core_cfg.get("state") if isinstance(core_cfg, dict) else None,
                "location_name": core_cfg.get("location_name") if isinstance(core_cfg, dict) else None,
                "time_zone": core_cfg.get("time_zone") if isinstance(core_cfg, dict) else None,
            },
            "entities": {
                "total": len(states_list),
                "unavailable": unavailable_count,
                "unknown": unknown_count,
            },
            "integrations": {
                "total": len(entries_list),
                "loaded": loaded_count,
                "in_error": len(error_entries),
                "errors": [
                    {
                        "entry_id": entry.get("entry_id"),
                        "domain": entry.get("domain"),
                        "title": entry.get("title"),
                        "state": entry.get("state"),
                        "reason": entry.get("reason"),
                    }
                    for entry in error_entries[:MAX_HEALTH_ERROR_ENTRIES]
                ],
            },
            "supervisor": supervisor_section,
        }

    def get_error_log(self, tail_lines: int = 100, search: str = "", level: str = "") -> dict[str, Any]:
        if isinstance(tail_lines, bool) or not isinstance(tail_lines, int) or not 1 <= tail_lines <= MAX_ERROR_LOG_LINES:
            raise BridgeError(
                400,
                "invalid_parameter",
                f"tail_lines doit être compris entre 1 et {MAX_ERROR_LOG_LINES}.",
            )
        raw = self.ha.core_get("/error_log", expect_text=True)
        return _tail_and_cap_lines(
            raw if isinstance(raw, str) else str(raw),
            tail_lines=tail_lines,
            level=level,
            search=search,
        )

    # -- 5-11: Diagnostic Core (WebSocket + REST) -------------------------

    def list_repairs(self) -> dict[str, Any]:
        res = self.ha.ws_command("repairs/list_issues")
        if isinstance(res, dict) and isinstance(res.get("issues"), list):
            issues = res["issues"]
        elif isinstance(res, list):
            issues = res
        else:
            issues = []
        return {"issues": issues, "count": len(issues)}

    def list_integrations(self, domain: str = "", only_errors: bool = False) -> dict[str, Any]:
        res = self.ha.ws_command("config_entries/get")
        entries = [entry for entry in res if isinstance(entry, dict)] if isinstance(res, list) else []
        clean_domain = domain.strip().lower()
        filtered = []
        for entry in entries:
            if clean_domain and str(entry.get("domain") or "").lower() != clean_domain:
                continue
            if only_errors and entry.get("state") == "loaded":
                continue
            filtered.append(entry)
        return {"entries": filtered, "count": len(filtered), "total": len(entries)}

    def reload_integration(self, body: dict[str, Any]) -> dict[str, Any]:
        entry_id = body["entry_id"].strip()
        if entry_id in (".", "..") or not _ENTRY_ID_RE.fullmatch(entry_id):
            raise BridgeError(400, "invalid_field", "Identifiant entry_id invalide.")
        res = self.ha.core_post(f"/config/config_entries/entry/{entry_id}/reload", {})
        return {
            "ok": True,
            "entry_id": entry_id,
            "require_restart": bool(res.get("require_restart")) if isinstance(res, dict) else False,
            "result": res,
        }

    def audit_entities(
        self,
        filter_mode: str = "unavailable",
        domain: str = "",
        area_id: str = "",
        search: str = "",
        limit: int = 50,
    ) -> dict[str, Any]:
        eff_mode = filter_mode.strip() if filter_mode.strip() else "unavailable"
        if eff_mode not in spec.AUDIT_FILTER_MODES:
            raise BridgeError(400, "invalid_parameter", f"filter_mode invalide : {eff_mode}")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_AUDIT_LIMIT:
            raise BridgeError(400, "invalid_parameter", f"limit doit être compris entre 1 et {MAX_AUDIT_LIMIT}.")

        states_raw = self.ha.core_get("/states")
        reg_raw = self.ha.ws_command("config/entity_registry/list")
        dev_raw = self.ha.ws_command("config/device_registry/list")

        states_by_id: dict[str, dict[str, Any]] = {}
        if isinstance(states_raw, list):
            for st in states_raw:
                if isinstance(st, dict) and isinstance(st.get("entity_id"), str):
                    states_by_id[st["entity_id"]] = st

        reg_by_id: dict[str, dict[str, Any]] = {}
        if isinstance(reg_raw, list):
            for reg in reg_raw:
                if isinstance(reg, dict) and isinstance(reg.get("entity_id"), str):
                    reg_by_id[reg["entity_id"]] = reg

        dev_by_id: dict[str, dict[str, Any]] = {}
        if isinstance(dev_raw, list):
            for dev in dev_raw:
                if isinstance(dev, dict) and isinstance(dev.get("id"), str):
                    dev_by_id[dev["id"]] = dev

        all_ids = sorted(set(states_by_id) | set(reg_by_id))
        counts = {
            "total": len(all_ids),
            "unavailable": 0,
            "unknown": 0,
            "disabled": 0,
            "orphaned": 0,
        }

        clean_domain = domain.strip().lower()
        clean_area = area_id.strip()
        clean_search = search.strip().lower()
        matched: list[dict[str, Any]] = []

        for eid in all_ids:
            st = states_by_id.get(eid)
            reg = reg_by_id.get(eid)
            attrs = st.get("attributes") if isinstance(st, dict) and isinstance(st.get("attributes"), dict) else {}
            state_val = st.get("state") if isinstance(st, dict) else None
            disabled_by = reg.get("disabled_by") if isinstance(reg, dict) else None

            is_unavailable = state_val == "unavailable"
            is_unknown = state_val == "unknown"
            is_disabled = bool(disabled_by)
            is_restored = bool(attrs.get("restored") is True)
            is_orphaned = bool(is_restored or (reg is not None and not is_disabled and st is None))

            if is_unavailable:
                counts["unavailable"] += 1
            if is_unknown:
                counts["unknown"] += 1
            if is_disabled:
                counts["disabled"] += 1
            if is_orphaned:
                counts["orphaned"] += 1

            if eff_mode == "unavailable" and not is_unavailable:
                continue
            if eff_mode == "unknown" and not is_unknown:
                continue
            if eff_mode == "disabled" and not is_disabled:
                continue
            if eff_mode == "orphaned" and not is_orphaned:
                continue

            item_domain = eid.split(".", 1)[0] if "." in eid else ""
            if clean_domain and item_domain.lower() != clean_domain:
                continue

            device_id = reg.get("device_id") if isinstance(reg, dict) else None
            device = dev_by_id.get(device_id) if isinstance(device_id, str) else None
            reg_area = reg.get("area_id") if isinstance(reg, dict) else None
            dev_area = device.get("area_id") if isinstance(device, dict) else None
            if reg_area:
                eff_area = reg_area
                area_inherited = False
            elif dev_area:
                eff_area = dev_area
                area_inherited = True
            else:
                eff_area = None
                area_inherited = False

            if clean_area and (eff_area or "") != clean_area:
                continue

            friendly_name = attrs.get("friendly_name")
            name = (
                (reg.get("name") if isinstance(reg, dict) else None)
                or (reg.get("original_name") if isinstance(reg, dict) else None)
                or (friendly_name if isinstance(friendly_name, str) else None)
                or eid
            )
            if clean_search and clean_search not in eid.lower() and clean_search not in str(name).lower():
                continue

            matched.append({
                "entity_id": eid,
                "name": name,
                "domain": item_domain,
                "state": state_val,
                "area_id": eff_area,
                "area_inherited": area_inherited,
                "device_id": device_id,
                "platform": reg.get("platform") if isinstance(reg, dict) else None,
                "config_entry_id": reg.get("config_entry_id") if isinstance(reg, dict) else None,
                "disabled_by": disabled_by,
                "orphaned": is_orphaned,
                "restored": is_restored,
            })

        returned_items = matched[:limit]
        return {
            "filter_mode": eff_mode,
            "counts": counts,
            "matched": len(matched),
            "returned": len(returned_items),
            "truncated": len(matched) > len(returned_items),
            "entities": returned_items,
        }

    def get_entity_details(self, entity_id: str) -> dict[str, Any]:
        validate_identifier("entity_id", entity_id)
        try:
            state = self.ha.core_get(f"/states/{entity_id}")
        except BridgeError as error:
            if error.status != 404:
                raise
            state = None

        try:
            registry = self.ha.ws_command("config/entity_registry/get", {"entity_id": entity_id})
        except BridgeError as error:
            if error.status != 404:
                raise
            registry = None

        if state is None and registry is None:
            raise BridgeError(404, "ha_not_found", f"Entité introuvable : {entity_id}")

        device: dict[str, Any] | None = None
        device_id = registry.get("device_id") if isinstance(registry, dict) else None
        if isinstance(device_id, str) and device_id:
            devices = self.ha.ws_command("config/device_registry/list")
            if isinstance(devices, list):
                for item in devices:
                    if isinstance(item, dict) and item.get("id") == device_id:
                        device = item
                        break

        reg_area = registry.get("area_id") if isinstance(registry, dict) else None
        dev_area = device.get("area_id") if isinstance(device, dict) else None
        return {
            "entity_id": entity_id,
            "state": state,
            "entity_registry": registry,
            "device": device,
            "area_id": reg_area or dev_area,
        }

    def list_traces(self, domain: str = "", item_id: str = "") -> dict[str, Any]:
        clean_domain = domain.strip()
        clean_item = item_id.strip()
        if clean_domain:
            if clean_domain not in spec.TRACE_DOMAINS:
                raise BridgeError(400, "invalid_parameter", f"Domaine de trace invalide : {clean_domain}")
            domains = (clean_domain,)
        else:
            domains = spec.TRACE_DOMAINS

        traces: list[Any] = []
        for dom in domains:
            payload: dict[str, Any] = {"domain": dom}
            if clean_item:
                payload["item_id"] = clean_item
            res = self.ha.ws_command("trace/list", payload)
            if isinstance(res, list):
                traces.extend(res)
        return {"traces": traces, "count": len(traces)}

    def get_trace(self, domain: str, item_id: str, run_id: str) -> dict[str, Any]:
        clean_domain = domain.strip()
        clean_item = item_id.strip()
        clean_run = run_id.strip()
        if clean_domain not in spec.TRACE_DOMAINS:
            raise BridgeError(400, "invalid_parameter", f"Domaine de trace invalide : {clean_domain}")
        if not clean_item or not clean_run:
            raise BridgeError(400, "invalid_parameter", "item_id et run_id sont obligatoires.")
        trace = self.ha.ws_command(
            "trace/get",
            {"domain": clean_domain, "item_id": clean_item, "run_id": clean_run},
        )
        return {
            "domain": clean_domain,
            "item_id": clean_item,
            "run_id": clean_run,
            "trace": trace,
        }

    # -- 12-20: Fichiers /config, validation & reload ---------------------

    def list_config_files(self, subdir: str = "") -> dict[str, Any]:
        items = self.files.list_files(subdir.strip() or None)
        return {"files": items, "count": len(items), "allow_config_write": self.allow_config_write}

    def read_config_file(self, path: str, start_line: int = 1, max_lines: int = 200) -> dict[str, Any]:
        return self.files.read_file(path, start_line=start_line, max_lines=max_lines)

    def list_secret_keys(self) -> dict[str, Any]:
        keys = self.files.list_secret_keys()
        return {"keys": keys, "count": len(keys)}

    def _validate_and_maybe_rollback(
        self,
        write_token: dict[str, Any],
        result_payload: dict[str, Any],
    ) -> dict[str, Any]:
        try:
            check_res = self.ha.core_post("/config/core/check_config", {})
        except BaseException:
            try:
                self.files.rollback_write(write_token)
            except BridgeError:
                pass
            raise

        is_valid = isinstance(check_res, dict) and check_res.get("result") == "valid"
        warnings = check_res.get("warnings") if isinstance(check_res, dict) else None
        if not is_valid:
            rollback_res = self.files.rollback_write(write_token)
            errors = check_res.get("errors") if isinstance(check_res, dict) else check_res
            return {
                "ok": False,
                "validated": True,
                "valid": False,
                "rolled_back": True,
                "errors": errors,
                "warnings": warnings,
                "rollback": rollback_res,
                **result_payload,
            }
        return {
            "ok": True,
            "validated": True,
            "valid": True,
            "rolled_back": False,
            "errors": None,
            "warnings": warnings,
            **result_payload,
        }

    def write_config_file(self, body: dict[str, Any]) -> dict[str, Any]:
        self._require_config_write()
        rel_path = body["path"]
        content = body["content"]
        is_yaml = rel_path.strip().lower().endswith((".yaml", ".yml"))
        validate = body.get("validate_after_write", is_yaml)

        write_res = self.files.write_file(rel_path, content)
        if not validate:
            return {
                "ok": True,
                "validated": False,
                "valid": None,
                "rolled_back": False,
                "errors": None,
                **write_res,
            }
        return self._validate_and_maybe_rollback(write_res, write_res)

    def list_config_backups(self) -> dict[str, Any]:
        backups = self.files.list_backups()
        return {"backups": backups, "count": len(backups)}

    def restore_config_backup(self, body: dict[str, Any]) -> dict[str, Any]:
        self._require_config_write()
        validate = body.get("validate_after_restore", True)
        restore_res = self.files.restore_backup(body["backup_name"], backup_existing=True)
        if not validate:
            return {
                "ok": True,
                "validated": False,
                "valid": None,
                "rolled_back": False,
                "errors": None,
                **restore_res,
            }
        undo_token = {
            "path": restore_res["path"],
            "backup_name": restore_res["previous_backup_name"],
            "created": restore_res["previous_backup_name"] is None,
        }
        return self._validate_and_maybe_rollback(undo_token, restore_res)

    def check_config(self, body: dict[str, Any]) -> dict[str, Any]:
        _ = body
        res = self.ha.core_post("/config/core/check_config", {})
        if isinstance(res, dict):
            return {"valid": res.get("result") == "valid", **res}
        return {"valid": False, "result": "unknown", "raw": res}

    def reload_domain(self, body: dict[str, Any]) -> dict[str, Any]:
        target = body["target"].strip()
        if target not in spec.RELOAD_TARGETS:
            raise BridgeError(400, "invalid_field", f"Domaine de rechargement invalide : {target}")
        endpoint = "/services/homeassistant/reload_core_config" if target == "core_config" else f"/services/{target}/reload"
        res = self.ha.core_post(endpoint, {})
        return {
            "ok": True,
            "target": target,
            "service": endpoint,
            "changed_states": len(res) if isinstance(res, list) else 0,
        }

    def restart_core(self, body: dict[str, Any]) -> dict[str, Any]:
        if not (self.allow_config_write or self.allow_supervisor_actions):
            raise BridgeError(
                403,
                "restart_forbidden",
                "Le redémarrage de Home Assistant Core requiert allow_config_write ou allow_supervisor_actions.",
            )
        check_first = body.get("check_first", True)
        if check_first:
            check_res = self.ha.core_post("/config/core/check_config", {})
            if not isinstance(check_res, dict) or check_res.get("result") != "valid":
                errors = check_res.get("errors") if isinstance(check_res, dict) else check_res
                raise BridgeError(
                    422,
                    "invalid_ha_config",
                    f"Redémarrage refusé : configuration invalide ({errors}).",
                )
        self.ha.core_post("/services/homeassistant/restart", {})
        return {
            "ok": True,
            "restarting": True,
            "checked_config": bool(check_first),
        }

    # -- 21-26: Automatisations & scripts ---------------------------------

    def get_automation_config(self, automation_id: str) -> dict[str, Any]:
        validate_identifier("automation_id", automation_id)
        cfg = self.ha.core_get(f"/config/automation/config/{automation_id}")
        return {"automation_id": automation_id, "config": cfg}

    def save_automation_config(self, automation_id: str, body: dict[str, Any]) -> dict[str, Any]:
        validate_identifier("automation_id", automation_id)
        self._require_config_write()
        res = self.ha.core_post(f"/config/automation/config/{automation_id}", body["config"])
        do_reload = bool(body.get("reload", False))
        if do_reload:
            self.ha.core_post("/services/automation/reload", {})
        return {
            "ok": True,
            "automation_id": automation_id,
            "reloaded": do_reload,
            "result": res,
        }

    def delete_automation_config(self, automation_id: str) -> dict[str, Any]:
        validate_identifier("automation_id", automation_id)
        self._require_config_write()
        res = self.ha.core_delete(f"/config/automation/config/{automation_id}")
        return {"ok": True, "deleted": True, "automation_id": automation_id, "result": res}

    def get_script_config(self, script_id: str) -> dict[str, Any]:
        validate_identifier("script_id", script_id)
        cfg = self.ha.core_get(f"/config/script/config/{script_id}")
        return {"script_id": script_id, "config": cfg}

    def save_script_config(self, script_id: str, body: dict[str, Any]) -> dict[str, Any]:
        validate_identifier("script_id", script_id)
        self._require_config_write()
        res = self.ha.core_post(f"/config/script/config/{script_id}", body["config"])
        do_reload = bool(body.get("reload", False))
        if do_reload:
            self.ha.core_post("/services/script/reload", {})
        return {
            "ok": True,
            "script_id": script_id,
            "reloaded": do_reload,
            "result": res,
        }

    def delete_script_config(self, script_id: str) -> dict[str, Any]:
        validate_identifier("script_id", script_id)
        self._require_config_write()
        res = self.ha.core_delete(f"/config/script/config/{script_id}")
        return {"ok": True, "deleted": True, "script_id": script_id, "result": res}

    # -- 27-33: Registres, Lovelace & Templates ---------------------------

    def list_registries(
        self,
        kind: str,
        search: str = "",
        area_id: str = "",
        limit: int = 200,
    ) -> dict[str, Any]:
        clean_kind = kind.strip()
        cmd = _REGISTRY_COMMANDS.get(clean_kind)
        if cmd is None:
            raise BridgeError(400, "invalid_parameter", f"Type de registre invalide : {clean_kind}")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_REGISTRY_LIMIT:
            raise BridgeError(400, "invalid_parameter", f"limit doit être compris entre 1 et {MAX_REGISTRY_LIMIT}.")

        raw = self.ha.ws_command(cmd)
        all_items = [item for item in raw if isinstance(item, dict)] if isinstance(raw, list) else []

        clean_area = area_id.strip()
        clean_search = search.strip().lower()
        filtered = []
        for item in all_items:
            if clean_area and (item.get("area_id") or "") != clean_area:
                continue
            if clean_search and not _matches_search(item, clean_search):
                continue
            filtered.append(item)

        page = filtered[:limit]
        return {
            "kind": clean_kind,
            "items": page,
            "count": len(page),
            "total": len(all_items),
            "truncated": len(filtered) > len(page),
        }

    def manage_area(self, body: dict[str, Any]) -> dict[str, Any]:
        self._require_config_write()
        action = body["action"].strip()
        if action not in spec.AREA_ACTIONS:
            raise BridgeError(400, "invalid_field", f"Action de pièce invalide : {action}")

        payload: dict[str, Any] = {}
        if action == "create":
            name = str(body.get("name", "")).strip()
            if not name:
                raise BridgeError(400, "missing_field", "Le champ name est obligatoire pour créer une pièce.")
            payload["name"] = name
        else:
            area_id = str(body.get("area_id", "")).strip()
            if not area_id:
                raise BridgeError(400, "missing_field", f"Le champ area_id est obligatoire pour {action}.")
            payload["area_id"] = area_id
            if action == "update" and "name" in body:
                name = body["name"].strip()
                if not name:
                    raise BridgeError(400, "invalid_field", "Le nom d'une pièce ne peut pas être vide.")
                payload["name"] = name

        if action in ("create", "update"):
            for key in ("floor_id", "icon"):
                if key in body:
                    payload[key] = body[key].strip() or None
            if "aliases" in body:
                payload["aliases"] = body["aliases"]

        res = self.ha.ws_command(f"config/area_registry/{action}", payload)
        return {"ok": True, "action": action, "area": res}

    def update_entity_registry(self, body: dict[str, Any]) -> dict[str, Any]:
        self._require_config_write()
        action = body["action"].strip()
        if action not in spec.ENTITY_REGISTRY_ACTIONS:
            raise BridgeError(400, "invalid_field", f"Action de registre d'entité invalide : {action}")

        entity_id = body["entity_id"].strip()
        if not _ENTITY_ID_RE.fullmatch(entity_id):
            raise BridgeError(400, "invalid_field", f"entity_id invalide : {entity_id}")

        if action == "remove":
            res = self.ha.ws_command("config/entity_registry/remove", {"entity_id": entity_id})
            return {"ok": True, "action": action, "entity_id": entity_id, "result": res}

        payload: dict[str, Any] = {"entity_id": entity_id}
        if "new_entity_id" in body and body["new_entity_id"].strip():
            new_id = body["new_entity_id"].strip()
            if not _ENTITY_ID_RE.fullmatch(new_id):
                raise BridgeError(400, "invalid_field", f"new_entity_id invalide : {new_id}")
            payload["new_entity_id"] = new_id
        if "labels" in body:
            payload["labels"] = body["labels"]
        for key in ("name", "area_id", "disabled_by", "hidden_by"):
            if key in body:
                payload[key] = body[key].strip() or None

        res = self.ha.ws_command("config/entity_registry/update", payload)
        return {"ok": True, "action": action, "entity_id": entity_id, "result": res}

    def list_dashboards(self) -> dict[str, Any]:
        res = self.ha.ws_command("lovelace/dashboards/list")
        items = list(res) if isinstance(res, list) else []
        return {"dashboards": items, "count": len(items)}

    def get_dashboard_config(self, url_path: str = "") -> dict[str, Any]:
        clean_path = url_path.strip()
        payload = {"url_path": clean_path} if clean_path else {}
        cfg = self.ha.ws_command("lovelace/config", payload)
        return {"url_path": clean_path or None, "config": cfg}

    def save_dashboard_config(self, body: dict[str, Any]) -> dict[str, Any]:
        self._require_config_write()
        clean_path = str(body.get("url_path", "")).strip()
        payload: dict[str, Any] = {"config": body["config"]}
        if clean_path:
            payload["url_path"] = clean_path
        res = self.ha.ws_command("lovelace/config/save", payload)
        return {"ok": True, "url_path": clean_path or None, "result": res}

    def render_template(self, body: dict[str, Any]) -> dict[str, Any]:
        rendered = self.ha.core_post("/template", {"template": body["template"]}, expect_text=True)
        return {"rendered": rendered if isinstance(rendered, str) else str(rendered)}

    # -- 34-39: HAOS Supervisor -------------------------------------------

    def list_backups(self) -> dict[str, Any]:
        data = self.ha.supervisor_get("/backups")
        if isinstance(data, dict) and isinstance(data.get("backups"), list):
            backups = data["backups"]
        elif isinstance(data, list):
            backups = data
        else:
            backups = []
        return {"backups": backups, "count": len(backups)}

    def create_backup(self, body: dict[str, Any]) -> dict[str, Any]:
        mode_raw = body.get("mode", "full")
        mode = mode_raw.strip() if isinstance(mode_raw, str) and mode_raw.strip() else "full"
        if mode not in spec.BACKUP_MODES:
            raise BridgeError(400, "invalid_field", f"Mode de sauvegarde invalide : {mode}")

        self._require_supervisor_actions()
        payload: dict[str, Any] = {}
        name = str(body.get("name", "")).strip()
        if name:
            payload["name"] = name

        if mode == "partial":
            for key in ("homeassistant", "folders", "addons"):
                if key in body:
                    payload[key] = body[key]
            endpoint = "/backups/new/partial"
        else:
            endpoint = "/backups/new/full"

        res = self.ha.supervisor_post(endpoint, payload)
        if isinstance(res, dict):
            return {"ok": True, "mode": mode, **res}
        return {"ok": True, "mode": mode, "result": res}

    def list_updates(self) -> dict[str, Any]:
        sup = self.ha.supervisor_get("/supervisor/info")
        core = self.ha.supervisor_get("/core/info")
        try:
            os_info = self.ha.supervisor_get("/os/info")
        except BridgeError as error:
            if error.status != 404:
                raise
            os_info = None
        addons_data = self.ha.supervisor_get("/addons")

        updates: list[dict[str, Any]] = []
        for comp_type, slug, name, info in (
            ("supervisor", "supervisor", "Home Assistant Supervisor", sup),
            ("core", "core", "Home Assistant Core", core),
            ("os", "os", "Home Assistant OS", os_info),
        ):
            if isinstance(info, dict) and _is_update_available(info):
                updates.append({
                    "type": comp_type,
                    "slug": slug,
                    "name": name,
                    "version": info.get("version"),
                    "version_latest": info.get("version_latest"),
                })

        addons = addons_data.get("addons", []) if isinstance(addons_data, dict) else (
            addons_data if isinstance(addons_data, list) else []
        )
        for addon in addons:
            if isinstance(addon, dict) and _is_update_available(addon):
                updates.append({
                    "type": "addon",
                    "slug": addon.get("slug"),
                    "name": addon.get("name"),
                    "version": addon.get("version"),
                    "version_latest": addon.get("version_latest"),
                })

        return {"updates": updates, "count": len(updates)}

    def list_addons(self) -> dict[str, Any]:
        data = self.ha.supervisor_get("/addons")
        if isinstance(data, dict) and isinstance(data.get("addons"), list):
            addons = data["addons"]
        elif isinstance(data, list):
            addons = data
        else:
            addons = []
        return {"addons": addons, "count": len(addons)}

    def get_addon_logs(self, slug: str, tail_lines: int = 100) -> dict[str, Any]:
        validate_identifier("slug", slug)
        if isinstance(tail_lines, bool) or not isinstance(tail_lines, int) or not 1 <= tail_lines <= MAX_ERROR_LOG_LINES:
            raise BridgeError(
                400,
                "invalid_parameter",
                f"tail_lines doit être compris entre 1 et {MAX_ERROR_LOG_LINES}.",
            )
        raw = self.ha.supervisor_get(f"/addons/{slug}/logs", expect_text=True)
        capped = _tail_and_cap_lines(raw if isinstance(raw, str) else str(raw), tail_lines=tail_lines)
        return {
            "slug": slug,
            "content": capped["content"],
            "returned_lines": capped["returned_lines"],
            "total_lines": capped["total_lines"],
            "truncated": capped["truncated"],
        }

    def addon_action(self, slug: str, body: dict[str, Any]) -> dict[str, Any]:
        validate_identifier("slug", slug)
        action = body["action"].strip()
        if action not in spec.ADDON_ACTIONS:
            raise BridgeError(400, "invalid_field", f"Action d'add-on invalide : {action}")

        self._require_supervisor()
        lowered = slug.strip().lower()
        if action == "stop" and (lowered in SELF_ADDON_SLUGS or lowered.endswith("_keso_ha_bridge")):
            raise BridgeError(403, "self_stop_forbidden", "Impossible d'arrêter l'add-on Keso HA Bridge lui-même.")

        self._require_supervisor_actions()
        res = self.ha.supervisor_post(f"/addons/{slug}/{action}", {})
        return {"ok": True, "slug": slug, "action": action, "result": res}


OPERATIONS: dict[str, Callable[..., Any]] = {
    "get_status": HAOperations.get_status,
    "get_capabilities": HAOperations.get_capabilities,
    "get_system_health": HAOperations.get_system_health,
    "get_error_log": HAOperations.get_error_log,
    "list_repairs": HAOperations.list_repairs,
    "list_integrations": HAOperations.list_integrations,
    "reload_integration": HAOperations.reload_integration,
    "audit_entities": HAOperations.audit_entities,
    "get_entity_details": HAOperations.get_entity_details,
    "list_traces": HAOperations.list_traces,
    "get_trace": HAOperations.get_trace,
    "list_config_files": HAOperations.list_config_files,
    "read_config_file": HAOperations.read_config_file,
    "list_secret_keys": HAOperations.list_secret_keys,
    "write_config_file": HAOperations.write_config_file,
    "list_config_backups": HAOperations.list_config_backups,
    "restore_config_backup": HAOperations.restore_config_backup,
    "check_config": HAOperations.check_config,
    "reload_domain": HAOperations.reload_domain,
    "restart_core": HAOperations.restart_core,
    "get_automation_config": HAOperations.get_automation_config,
    "save_automation_config": HAOperations.save_automation_config,
    "delete_automation_config": HAOperations.delete_automation_config,
    "get_script_config": HAOperations.get_script_config,
    "save_script_config": HAOperations.save_script_config,
    "delete_script_config": HAOperations.delete_script_config,
    "list_registries": HAOperations.list_registries,
    "manage_area": HAOperations.manage_area,
    "update_entity_registry": HAOperations.update_entity_registry,
    "list_dashboards": HAOperations.list_dashboards,
    "get_dashboard_config": HAOperations.get_dashboard_config,
    "save_dashboard_config": HAOperations.save_dashboard_config,
    "render_template": HAOperations.render_template,
    "list_backups": HAOperations.list_backups,
    "create_backup": HAOperations.create_backup,
    "list_updates": HAOperations.list_updates,
    "list_addons": HAOperations.list_addons,
    "get_addon_logs": HAOperations.get_addon_logs,
    "addon_action": HAOperations.addon_action,
}

if set(OPERATIONS) != {route.operation_id for route in spec.ROUTES}:
    raise RuntimeError("OpenAPI routes and bridge operations disagree")


def build_operations(
    ha_client: HAClient,
    config_files: ConfigFileManager | None = None,
    *,
    allow_config_write: bool | None = None,
    allow_supervisor_actions: bool = False,
    version: str = __version__,
) -> dict[str, Callable[..., Any]]:
    context = HAOperations(
        ha_client,
        config_files,
        allow_config_write=allow_config_write,
        allow_supervisor_actions=allow_supervisor_actions,
        version=version,
    )
    return {name: partial(handler, context) for name, handler in OPERATIONS.items()}


__all__ = (
    "HAOperations",
    "MAX_LOG_RETURN_BYTES",
    "OPERATIONS",
    "SELF_ADDON_SLUGS",
    "build_operations",
)
