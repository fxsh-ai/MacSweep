"""Tests for CLI commands, locking, stable folder snoozes, review session undo, and notifications."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import List, Tuple
from unittest import mock

from macsweep.cli import main
from macsweep.models import ActionKind, ActionTier, Finding, Policy
from macsweep.scheduler import (
    build_launch_agent_plist,
    decide_and_notify,
    send_macos_notification,
)
from macsweep.state import StateStore


class CliAndSchedulerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.home = self.root / "home"
        self.apps_dir = self.root / "Applications"
        self.state_dir = self.home / ".local/state/macsweep"
        self.home.mkdir()
        self.apps_dir.mkdir()
        self.now = 1_800_000_000.0

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_scan_json_and_keep_command_protects_item_on_next_scan(self) -> None:
        stray = self.home / "notes.txt"
        stray.write_text("keep me", encoding="utf-8")

        out = io.StringIO()
        code = main(
            ["scan", "--json"],
            home=self.home,
            app_dirs=[self.apps_dir],
            state_dir=self.state_dir,
            now=self.now,
            out=out,
        )
        self.assertEqual(code, 0)
        self.assertEqual([item["path"] for item in json.loads(out.getvalue())["review"]], [str(stray)])

        self.assertEqual(
            main(
                ["keep", "add", str(stray)],
                home=self.home,
                app_dirs=[self.apps_dir],
                state_dir=self.state_dir,
                now=self.now,
                out=io.StringIO(),
            ),
            0,
        )
        out2 = io.StringIO()
        main(
            ["scan", "--json"],
            home=self.home,
            app_dirs=[self.apps_dir],
            state_dir=self.state_dir,
            now=self.now,
            out=out2,
        )
        self.assertEqual(json.loads(out2.getvalue())["review"], [])

    def test_snoozed_folder_stays_snoozed_even_after_contents_change(self) -> None:
        stray_dir = self.home / "OldProject"
        stray_dir.mkdir()
        (stray_dir / "a.txt").write_text("1", encoding="utf-8")

        out = io.StringIO()
        answers = iter(["s"])
        code = main(
            ["review"],
            home=self.home,
            app_dirs=[self.apps_dir],
            state_dir=self.state_dir,
            now=self.now,
            out=out,
            input_fn=lambda _p: next(answers),
        )
        self.assertEqual(code, 0)

        # Mutate the folder (new file + new mtime) -> folder fingerprint must stay stable.
        (stray_dir / "b.txt").write_text("222222", encoding="utf-8")
        os.utime(stray_dir, (self.now + 3600, self.now + 3600))

        out_mid = io.StringIO()
        main(
            ["scan", "--json"],
            home=self.home,
            app_dirs=[self.apps_dir],
            state_dir=self.state_dir,
            now=self.now + 10 * 86400,
            out=out_mid,
        )
        self.assertEqual(json.loads(out_mid.getvalue())["review"], [])

        # Reappears after 31 days.
        out_after = io.StringIO()
        main(
            ["scan", "--json"],
            home=self.home,
            app_dirs=[self.apps_dir],
            state_dir=self.state_dir,
            now=self.now + 31 * 86400,
            out=out_after,
        )
        self.assertEqual(len(json.loads(out_after.getvalue())["review"]), 1)

    def test_review_session_shares_single_run_id_so_undo_reverts_all_approved_items(self) -> None:
        f1 = self.home / "alpha.txt"
        f2 = self.home / "beta.txt"
        f1.write_text("a", encoding="utf-8")
        f2.write_text("b", encoding="utf-8")

        answers = iter(["t", "t"])
        self.assertEqual(
            main(
                ["review"],
                home=self.home,
                app_dirs=[self.apps_dir],
                state_dir=self.state_dir,
                now=self.now,
                out=io.StringIO(),
                input_fn=lambda _p: next(answers),
            ),
            0,
        )
        self.assertFalse(f1.exists())
        self.assertFalse(f2.exists())

        out_undo = io.StringIO()
        self.assertEqual(
            main(
                ["undo"],
                home=self.home,
                app_dirs=[self.apps_dir],
                state_dir=self.state_dir,
                now=self.now + 10,
                out=out_undo,
            ),
            0,
        )
        self.assertTrue(f1.exists())
        self.assertTrue(f2.exists())

    def test_clean_apply_and_review_respect_run_lock(self) -> None:
        store = StateStore(self.state_dir)
        with store.acquire_lock():
            out_clean = io.StringIO()
            rc_clean = main(
                ["clean", "--apply"],
                home=self.home,
                app_dirs=[self.apps_dir],
                state_dir=self.state_dir,
                now=self.now,
                out=out_clean,
            )
            self.assertEqual(rc_clean, 1)
            self.assertIn("already active", out_clean.getvalue())

            out_review = io.StringIO()
            rc_review = main(
                ["review"],
                home=self.home,
                app_dirs=[self.apps_dir],
                state_dir=self.state_dir,
                now=self.now,
                out=out_review,
                input_fn=lambda _p: "q",
            )
            self.assertEqual(rc_review, 1)
            self.assertIn("already active", out_review.getvalue())

    def test_anti_nag_notification_throttling_and_failed_delivery_retry(self) -> None:
        store = StateStore(self.state_dir)
        state = store.load()
        policy = Policy(digest_cooldown_days=7, digest_min_items=2, digest_min_bytes=1024)
        sent: List[Tuple[str, str]] = []

        def fake_notify(title: str, msg: str) -> bool:
            sent.append((title, msg))
            return True

        review_items = [
            Finding(
                path=self.home / "a.bin",
                tier=ActionTier.REVIEW,
                action=ActionKind.REVIEW_ONLY,
                rule="orphaned_app_data",
                reason="old",
                size_bytes=2000,
                fingerprint="fp-a",
            ),
            Finding(
                path=self.home / "b.bin",
                tier=ActionTier.REVIEW,
                action=ActionKind.REVIEW_ONLY,
                rule="orphaned_app_data",
                reason="old",
                size_bytes=2000,
                fingerprint="fp-b",
            ),
        ]

        # Failed notification must NOT mark fingerprints as notified.
        failed = decide_and_notify(state, review_items, 0, 0, policy, self.now, notify_fn=lambda _t, _m: False)
        self.assertIsNone(failed)
        self.assertEqual(state["notified_fingerprints"], [])

        # Successful delivery marks fingerprints and throttles next day.
        msg1 = decide_and_notify(state, review_items, 0, 0, policy, self.now, notify_fn=fake_notify)
        self.assertIsNotNone(msg1)
        self.assertEqual(len(sent), 1)

        msg2 = decide_and_notify(state, review_items, 0, 0, policy, self.now + 86400, notify_fn=fake_notify)
        self.assertIsNone(msg2)
        self.assertEqual(len(sent), 1)

    def test_default_policy_notifies_promptly_for_new_review_items(self) -> None:
        store = StateStore(self.state_dir)
        state = store.load()
        policy = Policy()
        sent: List[Tuple[str, str]] = []

        def fake_notify(title: str, msg: str) -> bool:
            sent.append((title, msg))
            return True

        item1 = Finding(
            path=self.home / "big.mov",
            tier=ActionTier.REVIEW,
            action=ActionKind.REVIEW_ONLY,
            rule="large_old_file",
            reason="large",
            size_bytes=50 * 1024 * 1024,
            fingerprint="fp-1",
        )
        msg1 = decide_and_notify(state, [item1], 0, 0, policy, self.now, notify_fn=fake_notify)
        self.assertIsNotNone(msg1)
        self.assertEqual(len(sent), 1)

        # Same item should not re-notify even after cooldown.
        msg_repeat = decide_and_notify(state, [item1], 0, 0, policy, self.now + 2 * 86400, notify_fn=fake_notify)
        self.assertIsNone(msg_repeat)

        # A brand-new review item should notify after the 1-day cooldown (not blocked for 7 days).
        item2 = Finding(
            path=self.home / "big2.mov",
            tier=ActionTier.REVIEW,
            action=ActionKind.REVIEW_ONLY,
            rule="large_old_file",
            reason="large",
            size_bytes=50 * 1024 * 1024,
            fingerprint="fp-2",
        )
        msg2 = decide_and_notify(state, [item1, item2], 0, 0, policy, self.now + 86400 + 60, notify_fn=fake_notify)
        self.assertIsNotNone(msg2)
        self.assertEqual(len(sent), 2)

    def test_launch_agent_plist_watches_only_apps_and_runs_hourly(self) -> None:
        runtime_root = self.home / ".local/share/macsweep"
        plist = build_launch_agent_plist(runtime_root, self.home, self.state_dir)
        self.assertEqual(plist["Label"], "com.macsweep.upkeep")
        self.assertEqual(plist["ProgramArguments"][0], "/usr/bin/python3")
        self.assertEqual(plist["EnvironmentVariables"]["PYTHONPATH"], str(runtime_root.resolve()))
        self.assertEqual(plist["StartInterval"], 3600)
        self.assertEqual(plist["ThrottleInterval"], 15)
        self.assertNotIn(str(self.home / "Downloads"), plist["WatchPaths"])
        self.assertNotIn(str(self.home / "Desktop"), plist["WatchPaths"])

    def test_send_macos_notification_uses_macsweep_app_binary_and_never_osascript(self) -> None:
        fake_app = self.root / "MacSweep.app/Contents/MacOS/MacSweep"
        fake_app.parent.mkdir(parents=True)
        fake_app.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_app.chmod(0o755)

        with mock.patch("macsweep.scheduler.subprocess.run") as run_mock:
            run_mock.return_value = mock.Mock(returncode=0)
            ok = send_macos_notification("MacSweep", "Cleaned 12 MB", app_binary=fake_app)
            self.assertTrue(ok)
            run_mock.assert_called_once_with(
                [str(fake_app), "--notify", "MacSweep", "Cleaned 12 MB"],
                capture_output=True,
                check=False,
                timeout=10,
            )

        with mock.patch("macsweep.scheduler.subprocess.run") as run_mock:
            run_mock.return_value = mock.Mock(returncode=1)
            self.assertFalse(send_macos_notification("MacSweep", "Denied", app_binary=fake_app))

        with mock.patch("macsweep.scheduler._find_macsweep_app_binary", return_value=None), mock.patch(
            "macsweep.scheduler.subprocess.run"
        ) as run_mock:
            self.assertFalse(send_macos_notification("MacSweep", "No app"))
            run_mock.assert_not_called()

    def test_no_osascript_display_notification_in_app_or_scheduler(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        for rel_path in ("macsweep/scheduler.py", "app/Bridge.swift", "app/MacSweepApp.swift"):
            text = (repo_root / rel_path).read_text(encoding="utf-8")
            self.assertNotIn("display notification", text, f"Found AppleScript notification in {rel_path}")


if __name__ == "__main__":
    unittest.main()
