"""Tests for quarantine-first execution, strict trash purge, collision avoidance, and undo."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import List, Optional, Tuple
from unittest import mock

from macsweep.executor import apply_findings, macos_trash_strict, purge_quarantine, undo_last_run
from macsweep.models import ActionKind, ActionTier, Finding
from macsweep.safety import SafetyGuard
from macsweep.state import LockBusyError, StateStore


class ExecutorAndUndoTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.home = self.root / "home"
        self.home.mkdir()
        self.store = StateStore(self.home / ".local/state/macsweep")
        self.guard = SafetyGuard(self.home, mounted_images=set())

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_dry_run_never_moves_or_quarantines_or_writes_journal(self) -> None:
        dl = self.home / "Downloads"
        dl.mkdir()
        dmg = dl / "Old.dmg"
        dmg.write_text("dmg", encoding="utf-8")
        finding = Finding(
            path=dmg,
            tier=ActionTier.SAFE_JUNK,
            action=ActionKind.TRASH,
            rule="stale_installer",
            reason="old",
            size_bytes=3,
        )

        entries = apply_findings([finding], self.guard, self.store, self.home, dry_run=True)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].status, "dry_run")
        self.assertTrue(dmg.exists())
        self.assertFalse(self.store.journal_path.exists())

    def test_apply_and_undo_work_even_when_macos_trash_is_unreadable(self) -> None:
        # Simulate macOS TCC blocking ~/.Trash (chmod 000): quarantine-first undo must still succeed.
        trash_dir = self.home / ".Trash"
        trash_dir.mkdir()
        os.chmod(trash_dir, 0o000)
        try:
            dl = self.home / "Downloads"
            dl.mkdir()
            dmg = dl / "Old.dmg"
            dmg.write_text("installer", encoding="utf-8")
            pdf = dl / "report.pdf"
            pdf.write_text("new-report", encoding="utf-8")

            docs = dl / "Documents"
            docs.mkdir()
            existing_pdf = docs / "report.pdf"
            existing_pdf.write_text("existing-report", encoding="utf-8")

            findings = [
                Finding(
                    path=dmg,
                    tier=ActionTier.SAFE_JUNK,
                    action=ActionKind.TRASH,
                    rule="stale_installer",
                    reason="old",
                    size_bytes=9,
                ),
                Finding(
                    path=pdf,
                    tier=ActionTier.ORGANIZE,
                    action=ActionKind.MOVE,
                    destination=existing_pdf,
                    rule="organize_downloads",
                    reason="sort",
                    size_bytes=10,
                ),
            ]

            applied = apply_findings(findings, self.guard, self.store, self.home, dry_run=False)
            self.assertEqual([e.status for e in applied], ["applied", "applied"])
            self.assertFalse(dmg.exists())
            self.assertTrue(Path(applied[0].dest or "").exists())
            self.assertEqual(existing_pdf.read_text(encoding="utf-8"), "existing-report")
            self.assertTrue((docs / "report (1).pdf").exists())

            restored = undo_last_run(self.store, self.guard, dry_run=False)
            self.assertEqual([r.status for r in restored], ["restored", "restored"])
            self.assertEqual(dmg.read_text(encoding="utf-8"), "installer")
            self.assertEqual(pdf.read_text(encoding="utf-8"), "new-report")
            self.assertEqual(existing_pdf.read_text(encoding="utf-8"), "existing-report")
            self.assertEqual(undo_last_run(self.store, self.guard, dry_run=False), [])
        finally:
            os.chmod(trash_dir, 0o700)

    def test_macos_trash_strict_uses_stop_flag_and_checks_source_removed(self) -> None:
        target = self.home / "sample.txt"
        target.write_text("hi", encoding="utf-8")

        # Non-zero exit code -> fails.
        fake_fail = subprocess.CompletedProcess(["/usr/bin/trash", "-s", str(target)], 1, "", "denied")
        with mock.patch("macsweep.executor.subprocess.run", return_value=fake_fail) as run_mock:
            ok, err = macos_trash_strict(target)
        self.assertFalse(ok)
        self.assertIn("denied", err or "")
        self.assertEqual(run_mock.call_args[0][0][:2], ["/usr/bin/trash", "-s"])

        # Zero exit code but file still exists -> fails.
        fake_noop = subprocess.CompletedProcess(["/usr/bin/trash", "-s", str(target)], 0, "", "")
        with mock.patch("macsweep.executor.subprocess.run", return_value=fake_noop):
            ok2, err2 = macos_trash_strict(target)
        self.assertFalse(ok2)
        self.assertIn("still exists", err2 or "")

    def test_purge_quarantine_graduates_only_expired_runs(self) -> None:
        now = 1_800_000_000.0
        old_run = self.store.quarantine_dir / "oldrun"
        new_run = self.store.quarantine_dir / "newrun"
        old_run.mkdir(parents=True)
        new_run.mkdir(parents=True)
        os.utime(old_run, (now - 20 * 86400, now - 20 * 86400))
        os.utime(new_run, (now - 2 * 86400, now - 2 * 86400))

        trashed: List[Path] = []

        def fake_trash(p: Path) -> Tuple[bool, Optional[str]]:
            trashed.append(p)
            return True, None

        results = purge_quarantine(
            self.store, max_age_days=14, dry_run=False, now=now, trash_fn=fake_trash
        )
        self.assertEqual([r[0] for r in results], [old_run])
        self.assertEqual(trashed, [old_run])

    def test_unload_and_trash_calls_bootout_before_quarantine(self) -> None:
        la = self.home / "Library/LaunchAgents"
        la.mkdir(parents=True)
        plist = la / "us.zoom.updater.plist"
        plist.write_text("plist", encoding="utf-8")

        events: List[str] = []

        def fake_bootout(p: Path, label: Optional[str]) -> None:
            self.assertTrue(p.exists())
            events.append(f"bootout:{label}")

        finding = Finding(
            path=plist,
            tier=ActionTier.SAFE_JUNK,
            action=ActionKind.UNLOAD_AND_TRASH,
            rule="dead_launch_agent",
            reason="dead",
            size_bytes=5,
            launchd_label="us.zoom.updater",
        )
        results = apply_findings(
            [finding],
            self.guard,
            self.store,
            self.home,
            dry_run=False,
            bootout_fn=fake_bootout,
        )
        self.assertEqual(results[0].status, "applied")
        self.assertEqual(events, ["bootout:us.zoom.updater"])
        self.assertFalse(plist.exists())

    def test_executor_blocks_protected_path_even_if_handed_directly(self) -> None:
        secret = self.home / ".ssh/id_ed25519"
        secret.parent.mkdir(parents=True)
        secret.write_text("SECRET", encoding="utf-8")
        finding = Finding(
            path=secret,
            tier=ActionTier.SAFE_JUNK,
            action=ActionKind.TRASH,
            rule="bad_rule",
            reason="should block",
            size_bytes=6,
        )
        results = apply_findings([finding], self.guard, self.store, self.home, dry_run=False)
        self.assertEqual(results[0].status, "blocked")
        self.assertTrue(secret.exists())

    def test_lock_prevents_concurrent_runs(self) -> None:
        with self.store.acquire_lock():
            with self.assertRaises(LockBusyError):
                with self.store.acquire_lock():
                    pass


if __name__ == "__main__":
    unittest.main()
