# SPDX-License-Identifier: GPL-3.0-or-later
"""Confined Home Assistant ``/config`` file manager (standard library only).

Enforces strict confinement inside ``config_dir``, blocks sensitive paths
(``secrets.yaml``, ``.storage/*``, keys, certificates, databases), extracts
top-level secret key names without leaking values, and provides atomic writes
with bounded ``.keso_backups`` rotation and restore.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import tempfile
import threading
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .server import BridgeError

WRITABLE_EXTENSIONS = (".yaml", ".yml", ".json", ".jinja", ".txt", ".md")
READONLY_EXTENSIONS = (".log",)
READABLE_EXTENSIONS = WRITABLE_EXTENSIONS + READONLY_EXTENSIONS

MAX_CONFIG_WRITE_BYTES = 512 * 1024  # 512 KiB
MAX_BACKUPS = 30
BACKUPS_DIRNAME = ".keso_backups"

SECRET_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]+(?=\s*:)")
_BACKUP_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,180}\.bak$")

_BLACKLISTED_SEGMENTS = frozenset({
    "secrets.yaml",
    "secrets.yml",
    ".storage",
    ".cloud",
    BACKUPS_DIRNAME.lower(),
    ".git",
})
_BLACKLISTED_ROOT_DIRS = frozenset({"deps", "tts"})
_BLACKLISTED_PATTERNS = (
    "*.pem",
    "*.key",
    "*.pfx",
    "*.p12",
    "*.crt",
    "*.der",
    "*.db",
    "*.db-wal",
    "*.db-shm",
    "*.sqlite*",
)
_WINDOWS_RESERVED = frozenset({
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})


def _is_inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _is_reparse_point(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(os.path, "isjunction", None)
    if is_junction is not None:
        try:
            return bool(is_junction(path))
        except OSError:
            return False
    return False


def _split_rel_path(rel_path: Any, *, allow_empty: bool = False) -> tuple[str, ...]:
    if not isinstance(rel_path, str):
        raise BridgeError(400, "invalid_path", "Chemin de fichier attendu en chaîne.")
    cleaned = rel_path.strip()
    if not cleaned:
        if allow_empty:
            return ()
        raise BridgeError(400, "invalid_path", "Chemin de fichier vide.")
    if len(cleaned) > 1024:
        raise BridgeError(400, "invalid_path", "Chemin de fichier trop long.")
    if cleaned.startswith("/") or "\\" in cleaned or ":" in cleaned:
        raise BridgeError(400, "invalid_path", "Seuls les chemins relatifs POSIX dans /config sont autorisés.")
    if any(ch == "\x00" or unicodedata.category(ch).startswith("C") for ch in cleaned):
        raise BridgeError(400, "invalid_path", "Caractères de contrôle interdits dans le chemin.")
    raw_parts = cleaned.split("/")
    parts: list[str] = []
    for idx, part in enumerate(raw_parts):
        if part == "":
            if allow_empty and idx == len(raw_parts) - 1:
                continue
            raise BridgeError(400, "invalid_path", "Segment de chemin vide interdit.")
        if part in (".", "..") or part.endswith((" ", ".")):
            raise BridgeError(400, "invalid_path", "Traversée ou segment invalide dans le chemin.")
        if part.split(".", 1)[0].upper() in _WINDOWS_RESERVED:
            raise BridgeError(400, "invalid_path", "Nom de fichier réservé interdit.")
        parts.append(part)
    if not parts and not allow_empty:
        raise BridgeError(400, "invalid_path", "Chemin de fichier vide.")
    return tuple(parts)


def _is_blacklisted_parts(parts: tuple[str, ...]) -> bool:
    if not parts:
        return False
    lowered = [part.lower() for part in parts]
    if any(part in _BLACKLISTED_SEGMENTS for part in lowered):
        return True
    if lowered[0] in _BLACKLISTED_ROOT_DIRS:
        return True
    for part in lowered:
        if any(fnmatch.fnmatchcase(part, pattern) for pattern in _BLACKLISTED_PATTERNS):
            return True
    return False


def _extension_of(name: str) -> str:
    lower = name.lower()
    idx = lower.rfind(".")
    return lower[idx:] if idx > 0 else ""


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".keso-tmp-", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == "posix":
            os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


class ConfigFileManager:
    """Confined file operations inside Home Assistant's ``/config`` directory."""

    def __init__(
        self,
        config_dir: str | os.PathLike[str] | None,
        *,
        allow_config_write: bool = False,
        max_backups: int = MAX_BACKUPS,
    ) -> None:
        self._raw_config_dir = str(config_dir).strip() if config_dir is not None else ""
        self.allow_config_write = bool(allow_config_write)
        self.max_backups = max(0, int(max_backups))
        self._lock = threading.Lock()
        self._backup_seq = 0

    @property
    def available(self) -> bool:
        if not self._raw_config_dir:
            return False
        candidate = Path(self._raw_config_dir)
        return candidate.is_dir()

    @property
    def root(self) -> Path:
        return self._require_root()

    def _require_root(self) -> Path:
        if not self._raw_config_dir:
            raise BridgeError(501, "config_dir_unavailable", "Répertoire /config non configuré.")
        candidate = Path(self._raw_config_dir)
        if not candidate.is_dir():
            raise BridgeError(501, "config_dir_unavailable", "Répertoire /config introuvable ou inaccessible.")
        return candidate.resolve()

    def _resolve_confined(self, rel_path: Any, *, allow_empty: bool = False) -> tuple[Path, str, Path]:
        root = self._require_root()
        parts = _split_rel_path(rel_path, allow_empty=allow_empty)
        if _is_blacklisted_parts(parts):
            raise BridgeError(403, "forbidden_path", "Accès interdit à ce chemin sensible.")
        if not parts:
            return root, "", root

        # Check each existing prefix before resolve() to catch symlink/junction traversal early.
        cursor = root
        for part in parts:
            cursor = cursor / part
            if cursor.exists() or _is_reparse_point(cursor):
                if _is_reparse_point(cursor):
                    resolved_step = cursor.resolve()
                    if not _is_inside(resolved_step, root):
                        raise BridgeError(400, "invalid_path", "Lien symbolique sortant de /config interdit.")

        candidate = root.joinpath(*parts)
        resolved = candidate.resolve()
        if not _is_inside(resolved, root) or resolved == root:
            raise BridgeError(400, "invalid_path", "Le chemin sort du répertoire /config.")
        resolved_parts = resolved.relative_to(root).parts
        if _is_blacklisted_parts(resolved_parts):
            raise BridgeError(403, "forbidden_path", "Accès interdit à ce chemin sensible.")
        return root, "/".join(parts), resolved

    def _backups_dir(self, root: Path, *, create: bool = False) -> Path:
        bdir = root / BACKUPS_DIRNAME
        if _is_reparse_point(bdir):
            raise BridgeError(400, "invalid_path", "Le dossier des sauvegardes ne peut pas être un lien.")
        if create:
            bdir.mkdir(parents=True, exist_ok=True)
        return bdir

    def _create_backup(self, root: Path, source: Path, norm_rel: str) -> str:
        bdir = self._backups_dir(root, create=True)
        raw = source.read_bytes()
        sha256 = hashlib.sha256(raw).hexdigest()
        now = datetime.now(timezone.utc)
        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        slug = re.sub(r"[^A-Za-z0-9._-]+", "_", norm_rel.replace("/", "__")).strip("._-")[:48] or "file"

        # Determine next sequence higher than existing entries with this timestamp to keep lexical order == creation order.
        existing_max = 0
        prefix = f"{stamp}_"
        for entry in bdir.iterdir():
            if entry.name.startswith(prefix) and entry.name.endswith(".bak"):
                rest = entry.name[len(prefix):]
                seq_part, _, _ = rest.partition("_")
                if seq_part.isdigit():
                    existing_max = max(existing_max, int(seq_part))
        self._backup_seq = max(self._backup_seq, existing_max) + 1
        while True:
            backup_name = f"{stamp}_{self._backup_seq:06d}_{slug}.bak"
            bak_path = bdir / backup_name
            meta_path = bdir / (backup_name + ".json")
            if not bak_path.exists() and not meta_path.exists():
                break
            self._backup_seq += 1

        meta = {
            "backup_name": backup_name,
            "path": norm_rel,
            "created_at": now.isoformat(),
            "size": len(raw),
            "sha256": sha256,
        }
        _atomic_write_bytes(bak_path, raw)
        _atomic_write_bytes(
            meta_path,
            (json.dumps(meta, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"),
        )
        self._rotate_backups(bdir)
        return backup_name

    def _rotate_backups(self, bdir: Path) -> None:
        if not bdir.is_dir():
            return
        entries = sorted(
            (entry for entry in bdir.iterdir() if entry.is_file() and entry.name.endswith(".bak") and not _is_reparse_point(entry)),
            key=lambda p: p.name,
        )
        excess = len(entries) - self.max_backups
        if excess <= 0:
            return
        for old in entries[:excess]:
            meta = bdir / (old.name + ".json")
            old.unlink(missing_ok=True)
            meta.unlink(missing_ok=True)

    # -- Public API -------------------------------------------------------

    def list_files(self, subdir: str | None = None) -> list[dict[str, Any]]:
        root, _, target = self._resolve_confined(subdir or "", allow_empty=True)
        if not target.is_dir():
            raise BridgeError(404, "directory_not_found", f"Sous-dossier introuvable : {subdir}")
        if target == root:
            base_parts: tuple[str, ...] = ()
        else:
            base_parts = target.relative_to(root).parts

        items: list[dict[str, Any]] = []
        for dirpath, dirnames, filenames in os.walk(target, topdown=True, followlinks=False):
            current = Path(dirpath)
            rel_dir_parts = () if current == root else current.relative_to(root).parts
            # Prune blacklisted or escaping directories before descending.
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                cand = current / dname
                if _is_reparse_point(cand):
                    continue
                cand_parts = (*rel_dir_parts, dname)
                if _is_blacklisted_parts(cand_parts):
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                fpath = current / fname
                if _is_reparse_point(fpath):
                    resolved_file = fpath.resolve()
                    if not _is_inside(resolved_file, root):
                        continue
                    if _is_blacklisted_parts(resolved_file.relative_to(root).parts):
                        continue
                rel_parts = (*rel_dir_parts, fname)
                if _is_blacklisted_parts(rel_parts):
                    continue
                ext = _extension_of(fname)
                if ext not in READABLE_EXTENSIONS:
                    continue
                try:
                    st = fpath.stat()
                except OSError:
                    continue
                if not fpath.is_file():
                    continue
                items.append({
                    "path": "/".join(rel_parts),
                    "size": st.st_size,
                    "writable": bool(ext in WRITABLE_EXTENSIONS and self.allow_config_write),
                    "mtime": int(st.st_mtime),
                })

        _ = base_parts
        items.sort(key=lambda item: item["path"])
        return items

    def read_file(self, rel_path: str, *, start_line: int = 1, max_lines: int = 200) -> dict[str, Any]:
        if isinstance(start_line, bool) or not isinstance(start_line, int) or start_line < 1:
            raise BridgeError(400, "invalid_parameter", "start_line doit être un entier >= 1.")
        if isinstance(max_lines, bool) or not isinstance(max_lines, int) or not 1 <= max_lines <= 1000:
            raise BridgeError(400, "invalid_parameter", "max_lines doit être compris entre 1 et 1000.")

        _, norm_rel, resolved = self._resolve_confined(rel_path)
        ext = _extension_of(resolved.name)
        if ext not in READABLE_EXTENSIONS:
            raise BridgeError(400, "invalid_extension", "Extensions autorisées : " + ", ".join(READABLE_EXTENSIONS))
        if not resolved.is_file():
            raise BridgeError(404, "file_not_found", f"Fichier introuvable : {norm_rel}")

        st = resolved.stat()
        end_target = start_line + max_lines - 1
        selected: list[str] = []
        total_lines = 0
        with resolved.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                total_lines += 1
                if start_line <= total_lines <= end_target:
                    selected.append(line)

        if total_lines == 0 or start_line > total_lines:
            end_line = start_line - 1
            truncated = False
        else:
            end_line = start_line + len(selected) - 1
            truncated = end_line < total_lines

        return {
            "path": norm_rel,
            "content": "".join(selected),
            "start_line": start_line,
            "end_line": end_line,
            "total_lines": total_lines,
            "truncated": truncated,
            "size": st.st_size,
        }

    def list_secret_keys(self) -> list[str]:
        root = self._require_root()
        secrets_path = root / "secrets.yaml"
        if _is_reparse_point(secrets_path):
            resolved = secrets_path.resolve()
            if not _is_inside(resolved, root):
                raise BridgeError(400, "invalid_path", "secrets.yaml ne peut pas pointer hors de /config.")
            secrets_path = resolved
        if not secrets_path.is_file():
            return []

        keys: set[str] = set()
        with secrets_path.open("r", encoding="utf-8", errors="replace") as handle:
            for idx, line in enumerate(handle):
                if idx == 0 and line.startswith("\ufeff"):
                    line = line[1:]
                matched = SECRET_KEY_RE.match(line)
                if matched:
                    keys.add(matched.group(0))
        return sorted(keys)

    def write_file(self, rel_path: str, content: str) -> dict[str, Any]:
        if not isinstance(content, str):
            raise BridgeError(400, "invalid_field", "content doit être une chaîne.")
        root, norm_rel, resolved = self._resolve_confined(rel_path)
        ext = _extension_of(resolved.name)
        if ext in READONLY_EXTENSIONS:
            raise BridgeError(403, "readonly_extension", f"Les fichiers {ext} sont en lecture seule.")
        if ext not in WRITABLE_EXTENSIONS:
            raise BridgeError(400, "invalid_extension", "Extensions modifiables : " + ", ".join(WRITABLE_EXTENSIONS))
        if not self.allow_config_write:
            raise BridgeError(403, "config_write_disabled", "L'écriture dans /config est désactivée.")

        direct_candidate = root.joinpath(*norm_rel.split("/"))
        if _is_reparse_point(direct_candidate):
            raise BridgeError(400, "invalid_path", "Impossible d'écrire sur un lien symbolique.")

        normalized = content.replace("\r\n", "\n").replace("\r", "\n")
        encoded = normalized.encode("utf-8")
        if len(encoded) > MAX_CONFIG_WRITE_BYTES:
            raise BridgeError(413, "file_too_large", "Fichier limité à 512 Kio.")

        with self._lock:
            existed = resolved.is_file()
            backup_name: str | None = None
            if existed:
                backup_name = self._create_backup(root, resolved, norm_rel)
            _atomic_write_bytes(resolved, encoded)

        return {
            "path": norm_rel,
            "bytes_written": len(encoded),
            "created": not existed,
            "backup_name": backup_name,
        }

    def list_backups(self) -> list[dict[str, Any]]:
        root = self._require_root()
        bdir = self._backups_dir(root, create=False)
        if not bdir.is_dir():
            return []

        items: list[dict[str, Any]] = []
        for entry in bdir.iterdir():
            if not entry.is_file() or _is_reparse_point(entry) or not entry.name.endswith(".bak"):
                continue
            meta_path = bdir / (entry.name + ".json")
            meta: dict[str, Any] = {}
            if meta_path.is_file() and not _is_reparse_point(meta_path):
                try:
                    loaded = json.loads(meta_path.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        meta = loaded
                except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                    meta = {}
            st = entry.stat()
            items.append({
                "backup_name": entry.name,
                "path": meta.get("path", ""),
                "created_at": meta.get("created_at", datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()),
                "size": meta.get("size", st.st_size),
                "sha256": meta.get("sha256", ""),
            })
        items.sort(key=lambda item: (item["created_at"], item["backup_name"]), reverse=True)
        return items

    def restore_backup(self, backup_name: str, *, backup_existing: bool = True) -> dict[str, Any]:
        if not isinstance(backup_name, str) or not _BACKUP_NAME_RE.fullmatch(backup_name):
            raise BridgeError(400, "invalid_backup_name", "Nom de sauvegarde invalide.")
        root = self._require_root()
        if not self.allow_config_write:
            raise BridgeError(403, "config_write_disabled", "L'écriture dans /config est désactivée.")

        bdir = self._backups_dir(root, create=False)
        if not bdir.is_dir():
            raise BridgeError(404, "backup_not_found", f"Sauvegarde introuvable : {backup_name}")
        bak_path = (bdir / backup_name).resolve()
        meta_path = (bdir / (backup_name + ".json")).resolve()
        if not _is_inside(bak_path, bdir.resolve()) or not _is_inside(meta_path, bdir.resolve()):
            raise BridgeError(400, "invalid_backup_name", "Nom de sauvegarde invalide.")
        if not bak_path.is_file() or not meta_path.is_file() or _is_reparse_point(bak_path) or _is_reparse_point(meta_path):
            raise BridgeError(404, "backup_not_found", f"Sauvegarde introuvable : {backup_name}")

        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise BridgeError(400, "invalid_backup_metadata", "Métadonnées de sauvegarde illisibles.") from error
        target_rel = meta.get("path") if isinstance(meta, dict) else None
        if not isinstance(target_rel, str) or not target_rel:
            raise BridgeError(400, "invalid_backup_metadata", "Chemin cible absent de la sauvegarde.")

        _, norm_rel, resolved = self._resolve_confined(target_rel)
        ext = _extension_of(resolved.name)
        if ext not in WRITABLE_EXTENSIONS:
            raise BridgeError(403, "forbidden_path", "Extension de destination non modifiable.")
        raw = bak_path.read_bytes()
        if len(raw) > MAX_CONFIG_WRITE_BYTES:
            raise BridgeError(413, "file_too_large", "Sauvegarde dépassant 512 Kio.")

        with self._lock:
            prev_backup: str | None = None
            if backup_existing and resolved.is_file():
                prev_backup = self._create_backup(root, resolved, norm_rel)
            _atomic_write_bytes(resolved, raw)

        return {
            "path": norm_rel,
            "restored_from": backup_name,
            "bytes_written": len(raw),
            "previous_backup_name": prev_backup,
        }

    def rollback_write(self, write_result: dict[str, Any]) -> dict[str, Any]:
        """Undo a previous ``write_file`` call (restore backup or remove new file)."""
        backup_name = write_result.get("backup_name")
        if isinstance(backup_name, str) and backup_name:
            return self.restore_backup(backup_name, backup_existing=False)
        if write_result.get("created") and isinstance(write_result.get("path"), str):
            _, norm_rel, resolved = self._resolve_confined(write_result["path"])
            with self._lock:
                if resolved.is_file() and not _is_reparse_point(resolved):
                    resolved.unlink()
            return {"path": norm_rel, "deleted": True}
        raise BridgeError(400, "invalid_rollback", "Impossible d'annuler cette écriture.")


ConfigFiles = ConfigFileManager

__all__ = (
    "BACKUPS_DIRNAME",
    "ConfigFileManager",
    "ConfigFiles",
    "MAX_BACKUPS",
    "MAX_CONFIG_WRITE_BYTES",
    "READABLE_EXTENSIONS",
    "READONLY_EXTENSIONS",
    "SECRET_KEY_RE",
    "WRITABLE_EXTENSIONS",
)
