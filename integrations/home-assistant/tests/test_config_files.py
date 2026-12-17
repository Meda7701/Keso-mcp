# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests for confined /config file access, secret key listing and backups."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from keso_ha_bridge.config_files import MAX_CONFIG_WRITE_BYTES, ConfigFileManager  # noqa: E402
from keso_ha_bridge.server import BridgeError  # noqa: E402


def _make_reparse_escape(link_path: Path, target_dir: Path) -> bool:
    """Create an OS symlink or Windows directory junction pointing outside root."""
    try:
        link_path.symlink_to(target_dir, target_is_directory=True)
        return True
    except OSError:
        if os.name == "nt":
            import _winapi

            _winapi.CreateJunction(str(target_dir), str(link_path))
            return True
    return False


class ConfigFileManagerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "config"
        self.outside = Path(self.tmp.name) / "outside"
        self.root.mkdir()
        self.outside.mkdir()
        (self.outside / "secret.yaml").write_text("external: true\n", encoding="utf-8")

        (self.root / "configuration.yaml").write_text("homeassistant:\n  name: Maison\n", encoding="utf-8")
        (self.root / "packages").mkdir()
        (self.root / "packages" / "lights.yaml").write_text("light: []\n", encoding="utf-8")
        (self.root / "home-assistant.log").write_text("l1\nl2\nl3\nl4\nl5\n", encoding="utf-8")
        (self.root / "secrets.yaml").write_text(
            "\ufeff# Secret comment fake_comment: should_never_appear\n"
            "api_key: super-secret-value-123\n"
            "mqtt.pass: another-secret-456\n"
            "multiline_cert: |\n"
            "  nested_fake: not_top_level\n"
            "zigbee-key_1: !secret something\n",
            encoding="utf-8",
        )
        (self.root / "packages" / "secrets.yml").write_text("nested: secret\n", encoding="utf-8")
        (self.root / ".storage").mkdir()
        (self.root / ".storage" / "auth").write_text('{"users":[]}\n', encoding="utf-8")
        (self.root / ".cloud").mkdir()
        (self.root / ".cloud" / "cloud.json").write_text("{}\n", encoding="utf-8")
        (self.root / ".git").mkdir()
        (self.root / ".git" / "config").write_text("[core]\n", encoding="utf-8")
        (self.root / "deps").mkdir()
        (self.root / "deps" / "pkg.yaml").write_text("x: 1\n", encoding="utf-8")
        (self.root / "tts").mkdir()
        (self.root / "tts" / "note.txt").write_text("audio\n", encoding="utf-8")
        (self.root / "ssl").mkdir()
        (self.root / "ssl" / "privkey.key").write_text("KEY", encoding="utf-8")
        (self.root / "ssl" / "fullchain.pem").write_text("PEM", encoding="utf-8")
        (self.root / "home-assistant_v2.db").write_bytes(b"SQLite")
        (self.root / "home-assistant_v2.db-wal").write_bytes(b"WAL")
        (self.root / "zigbee.sqlite3").write_bytes(b"DB")

        self.ro = ConfigFileManager(self.root, allow_config_write=False)
        self.rw = ConfigFileManager(self.root, allow_config_write=True)

    def assertBridgeError(self, status: int, code: str, fn, *args, **kwargs) -> None:  # noqa: N802
        with self.assertRaises(BridgeError) as caught:
            fn(*args, **kwargs)
        self.assertEqual((caught.exception.status, caught.exception.code), (status, code))

    def test_unavailable_config_dir_raises_501(self) -> None:
        for bad in (None, "", Path(self.tmp.name) / "missing-dir"):
            mgr = ConfigFileManager(bad)
            self.assertFalse(mgr.available)
            self.assertBridgeError(501, "config_dir_unavailable", mgr.list_files)
            self.assertBridgeError(501, "config_dir_unavailable", mgr.list_secret_keys)

    def test_confinement_and_escape_prevention(self) -> None:
        for bad in (
            "../outside/secret.yaml",
            "packages/../../outside/secret.yaml",
            "/etc/passwd",
            "C:/Windows/win.ini",
            "packages\\lights.yaml",
            "configuration.yaml\x00.txt",
            "CON.yaml",
            ".",
        ):
            self.assertBridgeError(400, "invalid_path", self.ro.read_file, bad)
            self.assertBridgeError(400, "invalid_path", self.rw.write_file, bad, "x: 1\n")

        escape_link = self.root / "escape_dir"
        self.assertTrue(_make_reparse_escape(escape_link, self.outside))
        self.assertBridgeError(400, "invalid_path", self.ro.read_file, "escape_dir/secret.yaml")
        self.assertBridgeError(400, "invalid_path", self.rw.write_file, "escape_dir/new.yaml", "x: 1\n")
        listed_paths = [entry["path"] for entry in self.ro.list_files()]
        self.assertNotIn("escape_dir/secret.yaml", listed_paths)

    def test_blacklist_blocks_read_write_and_listing(self) -> None:
        listed = {entry["path"] for entry in self.ro.list_files()}
        self.assertEqual(listed, {"configuration.yaml", "home-assistant.log", "packages/lights.yaml"})

        forbidden = (
            "secrets.yaml",
            "packages/secrets.yml",
            ".storage/auth",
            ".cloud/cloud.json",
            ".keso_backups/any.bak",
            ".git/config",
            "deps/pkg.yaml",
            "tts/note.txt",
            "ssl/privkey.key",
            "ssl/fullchain.pem",
            "cert.pfx",
            "cert.p12",
            "ca.crt",
            "ca.der",
            "home-assistant_v2.db",
            "home-assistant_v2.db-wal",
            "home-assistant_v2.db-shm",
            "zigbee.sqlite3",
        )
        for path in forbidden:
            self.assertBridgeError(403, "forbidden_path", self.ro.read_file, path)
            self.assertBridgeError(403, "forbidden_path", self.rw.write_file, path, "x: 1\n")

        # Subdir listing of blacklisted directory is also 403.
        self.assertBridgeError(403, "forbidden_path", self.ro.list_files, ".storage")
        self.assertBridgeError(403, "forbidden_path", self.ro.list_files, "deps")

    def test_list_secret_keys_never_leaks_values(self) -> None:
        keys = self.ro.list_secret_keys()
        self.assertEqual(keys, ["api_key", "mqtt.pass", "multiline_cert", "zigbee-key_1"])
        joined = "\n".join(keys)
        self.assertNotIn("super-secret-value-123", joined)
        self.assertNotIn("another-secret-456", joined)
        self.assertNotIn("fake_comment", joined)
        self.assertNotIn("nested_fake", joined)

        (self.root / "secrets.yaml").unlink()
        self.assertEqual(self.ro.list_secret_keys(), [])

    def test_extensions_pagination_and_write_guards(self) -> None:
        page = self.ro.read_file("home-assistant.log", start_line=2, max_lines=2)
        self.assertEqual(page["content"], "l2\nl3\n")
        self.assertEqual((page["start_line"], page["end_line"], page["total_lines"]), (2, 3, 5))
        self.assertTrue(page["truncated"])

        self.assertBridgeError(403, "readonly_extension", self.rw.write_file, "home-assistant.log", "x\n")
        self.assertBridgeError(400, "invalid_extension", self.ro.read_file, "script.py")
        self.assertBridgeError(400, "invalid_extension", self.rw.write_file, "script.py", "print(1)\n")
        self.assertBridgeError(403, "config_write_disabled", self.ro.write_file, "configuration.yaml", "x: 1\n")
        self.assertBridgeError(
            413, "file_too_large", self.rw.write_file, "big.yaml", "a" * (MAX_CONFIG_WRITE_BYTES + 1)
        )

    def test_atomic_write_backups_rotation_restore_and_rollback(self) -> None:
        # New file creation produces no backup.
        created = self.rw.write_file("packages/new.yaml", "a: 1\r\nb: 2\r\n")
        self.assertTrue(created["created"])
        self.assertIsNone(created["backup_name"])
        self.assertEqual((self.root / "packages" / "new.yaml").read_bytes(), b"a: 1\nb: 2\n")
        self.assertEqual(self.rw.list_backups(), [])

        # Rollback of newly created file removes it.
        self.rw.rollback_write(created)
        self.assertFalse((self.root / "packages" / "new.yaml").exists())

        # Overwrite existing file 35 times -> rotation keeps 30 newest backups.
        for idx in range(1, 36):
            res = self.rw.write_file("configuration.yaml", f"version: {idx}\n")
            self.assertFalse(res["created"])
            self.assertIsNotNone(res["backup_name"])

        backups = self.rw.list_backups()
        self.assertEqual(len(backups), 30)
        # Oldest 5 (original + versions 1..4) were rotated out; newest backup holds version 34.
        newest = backups[0]
        restored = self.rw.restore_backup(newest["backup_name"])
        self.assertEqual(restored["path"], "configuration.yaml")
        self.assertEqual((self.root / "configuration.yaml").read_text(encoding="utf-8"), "version: 34\n")

        # Update + rollback restores previous content without creating another user backup loop.
        edit_res = self.rw.write_file("configuration.yaml", "broken: [\n")
        self.rw.rollback_write(edit_res)
        self.assertEqual((self.root / "configuration.yaml").read_text(encoding="utf-8"), "version: 34\n")
        # Ensure no leftover .keso-tmp-* staging files.
        leftovers = [p.name for p in self.root.rglob(".keso-tmp-*")]
        self.assertEqual(leftovers, [])


if __name__ == "__main__":
    unittest.main()
