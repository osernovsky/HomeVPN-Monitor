"""Filesystem and recovery checks in the disposable Ubuntu systemd guest."""

import contextlib
import errno
import importlib.machinery
import importlib.util
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


loader = importlib.machinery.SourceFileLoader("homevpn_admin", "/fixture/initial/homevpn-admin")
module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(module)
SERVICE = (65534, 65534)
ROOT = (0, 0)
OLD = "old fixture"
NEW = "new fixture"


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(module, "account", return_value=SERVICE))
        self.base = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        for name in ("STATE", "CONFIG", "BACKUPS", "SYSTEMD", "LOCKDIR"):
            path = self.base / name.lower()
            path.mkdir(mode=0o700)
            self.stack.enter_context(patch.object(module, name, path))
        os.chown(module.STATE, *SERVICE)
        self.release = Path("v0.4.0-" + "0" * 40)
        self.outside = self.base / "outside"
        self.outside.write_text("synthetic outside file")
        self.outside.chmod(0o600)
        self.outside_bytes = self.outside.read_bytes()
        os.utime(self.outside, ns=(1, self.outside.stat().st_mtime_ns))
        self.outside_info = self.outside.stat()
        self.backup = module.BACKUPS / "input"
        self.backup.mkdir(mode=0o700)
        self.database(self.backup / module.DATABASE, NEW)
        self.private(self.backup / module.ENV, NEW, ROOT)
        self.private(self.backup / "monitor-settings.json", NEW, ROOT)
        self.private(module.CONFIG / module.ENV, OLD, ROOT)
        self.database(module.STATE / module.DATABASE, OLD, SERVICE)
        self.private(module.STATE / "monitor-settings.json", OLD, SERVICE)
        self.private(module.STATE / "control.url", OLD, SERVICE)
        self.starts = []
        self.stack.enter_context(patch.object(module, "require_restore_guard"))
        self.stack.enter_context(patch.object(module, "stop_services"))
        self.stack.enter_context(patch.object(module, "active_services", return_value=list(module.UNITS)))
        self.stack.enter_context(patch.object(module, "start_services", side_effect=lambda units: self.starts.append(units)))
        self.stack.enter_context(patch.object(module, "start_and_check", side_effect=lambda units, _: self.starts.append(units)))

    def private(self, path, body, owner):
        path.write_text(body)
        path.chmod(0o600)
        os.chown(path, *owner)

    def database(self, path, body, owner=ROOT):
        with module.db_connection(path, "rwc") as db:
            db.executescript("""
                PRAGMA application_id=1213616205;
                PRAGMA user_version=2;
                CREATE TABLE test(value);
            """)
            db.execute("INSERT INTO test VALUES(?)", (body,))
            db.commit()
        path.chmod(0o600)
        os.chown(path, *owner)

    def value(self, path):
        with module.db_connection(path, "ro") as db:
            return db.execute("SELECT value FROM test").fetchone()[0]

    def assert_outside_unchanged(self):
        # atime is compared before this test's own read of the fixture.
        current = self.outside.stat()
        self.assertEqual((current.st_uid, current.st_gid, current.st_mode, current.st_atime_ns, current.st_mtime_ns),
                         (self.outside_info.st_uid, self.outside_info.st_gid, self.outside_info.st_mode,
                          self.outside_info.st_atime_ns, self.outside_info.st_mtime_ns))
        self.assertEqual(self.outside.read_bytes(), self.outside_bytes)

    def assert_original(self):
        self.assertEqual(self.value(module.STATE / module.DATABASE), OLD)
        self.assertEqual((module.CONFIG / module.ENV).read_text(), OLD)
        self.assertEqual((module.STATE / "monitor-settings.json").read_text(), OLD)
        self.assertEqual((module.STATE / "control.url").read_text(), OLD)
        self.assertFalse(module.pending_restore())

    def test_backup_env_and_atomic_restore(self):
        path = module.CONFIG / module.ENV
        path.chmod(0o644)  # Existing v0.4.0 installation.
        self.assertTrue(module.restrict_env())
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(path.read_text(), OLD)
        module.restore(self.backup, self.release)
        self.assertEqual(self.value(module.STATE / module.DATABASE), NEW)
        self.assertEqual((module.CONFIG / module.ENV).read_text(), NEW)
        self.assertEqual((module.CONFIG / module.ENV).stat().st_mode & 0o777, 0o600)
        self.assertFalse((module.STATE / "control.url").exists())
        self.assertEqual(self.value(self.backup / module.DATABASE), NEW)
        snapshots = [p for p in module.BACKUPS.iterdir() if p != self.backup]
        self.assertEqual(len(snapshots), 1)
        self.assertEqual(self.value(snapshots[0] / module.DATABASE), OLD)

    def test_state_entry_rejects_link_wrong_owner_mode_and_special_file(self):
        path = module.STATE / "vpn.url"
        for label in ("symlink", "hardlink", "wrong-owner", "writable", "fifo"):
            with self.subTest(label=label):
                if label == "symlink":
                    path.symlink_to(self.outside)
                elif label == "hardlink":
                    os.link(self.outside, path)
                elif label == "fifo":
                    os.mkfifo(path, 0o600)
                else:
                    self.private(path, NEW, ROOT if label == "wrong-owner" else SERVICE)
                    if label == "writable":
                        path.chmod(0o666)
                with self.assertRaises((ValueError, OSError)):
                    module.backup_state(self.release)
                path.unlink()
        self.assert_outside_unchanged()

    def test_regular_or_linked_sidecar_is_rejected(self):
        for name in module.SIDECARS:
            path = module.STATE / name
            path.symlink_to(self.outside)
            with self.assertRaisesRegex(ValueError, "SQLite sidecar"):
                module.restore(self.backup, self.release)
            self.assertTrue(path.is_symlink())
            path.unlink()
            self.private(path, NEW, SERVICE)
            with self.assertRaisesRegex(ValueError, "SQLite sidecar"):
                module.backup_state(self.release)
            self.assertEqual(path.read_text(), NEW)
            path.unlink()
        self.assert_original()
        self.assert_outside_unchanged()

    def test_package_payload_accepts_valid_members_and_rejects_links(self):
        src, dst = self.base / "package", self.base / "staged"
        src.mkdir(mode=0o700)
        dst.mkdir(mode=0o700)
        self.private(src / "valid", NEW, ROOT)
        (src / "invalid").symlink_to(self.outside)
        with module.directory(src) as source, module.directory(dst) as target:
            module.copy_payload(source, target, ["valid"], frozenset({0}))
            with self.assertRaises(ValueError):
                module.copy_payload(source, target, ["invalid"], frozenset({0}))
        self.assertEqual((dst / "valid").read_text(), NEW)
        self.assert_outside_unchanged()

    def test_root_config_rejects_foreign_inode(self):
        path = module.CONFIG / module.ENV
        path.unlink()
        os.link(self.outside, path)
        with self.assertRaises(ValueError):
            module.restrict_env()
        self.assert_outside_unchanged()

    def test_backup_path_components_reject_symlink_and_writable_parent(self):
        alias = self.base / "alias"
        alias.symlink_to(module.BACKUPS)
        with self.assertRaises(OSError):
            module.restore(alias / "input", self.release)
        module.BACKUPS.chmod(0o777)
        with self.assertRaises(ValueError):
            module.restore(self.backup, self.release)
        module.BACKUPS.chmod(0o700)
        self.assert_original()

    def test_file_substitution_is_rejected(self):
        entry = module.STATE / "vpn.url"
        self.private(entry, NEW, SERVICE)
        original_open = os.open

        def substitute(name, flags, *args, **kwargs):
            if name == entry.name and flags & os.O_PATH:
                entry.rename(module.STATE / "displaced")
                entry.symlink_to(self.outside)
            return original_open(name, flags, *args, **kwargs)

        with patch.object(module.os, "open", side_effect=substitute):
            with self.assertRaises(ValueError):
                module.backup_state(self.release)
        self.assert_outside_unchanged()

    def test_invalid_backup_preserves_original(self):
        with module.db_connection(self.backup / module.DATABASE, "rw") as db:
            db.execute("PRAGMA user_version=1")
        with self.assertRaises(ValueError):
            module.restore(self.backup, self.release)
        self.assert_original()
        module.stop_services.assert_not_called()

    def test_partial_replace_reverts_and_keeps_source(self):
        original_replace = os.replace
        failed = False

        def no_space(old, new, *args, **kwargs):
            nonlocal failed
            if new == module.ENV and not failed:
                failed = True
                raise OSError(errno.ENOSPC, "synthetic space failure")
            return original_replace(old, new, *args, **kwargs)

        with patch.object(module.os, "replace", side_effect=no_space):
            with self.assertRaisesRegex(OSError, "synthetic space"):
                module.restore(self.backup, self.release)
        self.assertTrue(failed)
        self.assert_original()
        self.assertEqual(self.value(self.backup / module.DATABASE), NEW)

    def test_interrupted_transaction_recovers_missing_database_checkpoint(self):
        path = module.STATE / module.DATABASE
        path.unlink()
        work = Path(tempfile.mkdtemp(dir=module.BACKUPS, prefix=".restore-"))
        previous = work / "previous"
        previous.mkdir(mode=0o700)
        with module.state_access() as (state, config):
            module.stage_state(state, config, previous, require_database=False)
        module.mark_restore(work, list(module.UNITS))
        self.database(path, NEW, SERVICE)  # Simulates interruption after one rename.
        self.assertTrue(module.pending_restore())
        module.recover_restore()
        self.assertFalse(path.exists())
        self.assertFalse(module.pending_restore())
        self.assertEqual((module.CONFIG / module.ENV).read_text(), OLD)
        self.assertEqual(self.starts, [list(module.UNITS)])

    def test_concurrent_admin_and_watcher_are_refused(self):
        with module.maintenance_lock(), self.assertRaisesRegex(ValueError, "lock is busy"):
            with module.maintenance_lock():
                self.fail("overlapping maintenance entered")
        path = module.STATE / "watch.lock"
        self.private(path, "", SERVICE)
        with path.open("rb") as lock:
            module.fcntl.flock(lock.fileno(), module.fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                module.backup_state(self.release)


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main()
