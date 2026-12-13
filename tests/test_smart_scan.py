"""Tests for Smart Scan modules: explanations, SHA-256 duplicates, large/old files, logs, and cached Ollama."""

from __future__ import annotations

import json
import os
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from macsweep.clutter import list_startup_agents, scan_exact_duplicates, scan_large_old_files, scan_stale_logs
from macsweep.explain import explain_finding
from macsweep.models import ActionKind, ActionTier, Finding, Policy
from macsweep.ollama import advise_review_items
from macsweep.safety import SafetyGuard


class _FakeResp:
    def __init__(self, payload: dict) -> None:
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> "_FakeResp":
        return self

    def __exit__(self, *args: object) -> None:
        pass


class SmartScanTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.home = self.root / "home"
        self.home.mkdir()
        self.now = 1_800_000_000.0

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_plain_english_explanation_for_spotify_and_unknown_bundle(self) -> None:
        spotify = Finding(
            path=self.home / "Library/Caches/com.spotify.client",
            tier=ActionTier.REVIEW,
            action=ActionKind.REVIEW_ONLY,
            rule="oversized_app_cache",
            reason="Large app cache",
            size_bytes=10_000_000_000,
        )
        exp = explain_finding(spotify)
        self.assertEqual(exp.display_name, "Spotify Offline & Streaming Cache")
        self.assertIn("Spotify", exp.what_it_is)
        self.assertIn("Settings", exp.if_deleted)
        self.assertEqual(exp.risk_level, "medium")

        unknown = Finding(
            path=self.home / "Library/Caches/com.acme.widgetapp",
            tier=ActionTier.REVIEW,
            action=ActionKind.REVIEW_ONLY,
            rule="oversized_app_cache",
            reason="Large app cache",
            size_bytes=3_000_000_000,
        )
        exp2 = explain_finding(unknown)
        self.assertEqual(exp2.display_name, "Acme Widgetapp Cache")
        self.assertIn("Acme Widgetapp", exp2.if_deleted)

    def test_sha256_duplicate_finder_flags_only_identical_files_and_skips_git(self) -> None:
        dl = self.home / "Downloads"
        docs = self.home / "Documents"
        dl.mkdir()
        docs.mkdir()

        # Two identical copies -> older kept, newer flagged.
        f1 = docs / "deck.pdf"
        f2 = dl / "deck-copy.pdf"
        f1.write_bytes(b"identical-bytes-" * 100)
        f2.write_bytes(b"identical-bytes-" * 100)
        os.utime(f1, (self.now - 5000, self.now - 5000))
        os.utime(f2, (self.now - 1000, self.now - 1000))

        # Same size, different bytes -> NOT a duplicate.
        f3 = dl / "other.pdf"
        f3.write_bytes(b"different-bytes!" * 100)

        # Identical file inside a git repo -> skipped.
        repo = docs / "myrepo"
        (repo / ".git").mkdir(parents=True)
        (repo / "deck.pdf").write_bytes(b"identical-bytes-" * 100)

        guard = SafetyGuard(self.home, mounted_images=set())
        policy = Policy(duplicate_min_bytes=100)
        findings = scan_exact_duplicates(self.home, guard, policy, [])
        self.assertEqual([f.path for f in findings], [f2])
        self.assertEqual(findings[0].rule, "exact_duplicate_file")

    def test_large_old_files_and_stale_crash_reports(self) -> None:
        dl = self.home / "Downloads"
        dl.mkdir()
        old_big = dl / "old-video.mp4"
        old_big.write_bytes(b"v" * 2048)
        os.utime(old_big, (self.now - 45 * 86400, self.now - 45 * 86400))

        recent_big = dl / "new-video.mp4"
        recent_big.write_bytes(b"v" * 2048)
        os.utime(recent_big, (self.now - 5 * 86400, self.now - 5 * 86400))

        diag = self.home / "Library/Logs/DiagnosticReports"
        diag.mkdir(parents=True)
        old_crash = diag / "App-2025.ips"
        old_crash.write_text("crash", encoding="utf-8")
        os.utime(old_crash, (self.now - 45 * 86400, self.now - 45 * 86400))

        guard = SafetyGuard(self.home, mounted_images=set())
        policy = Policy(large_old_min_bytes=1024, large_old_min_age_days=30, stale_diagnostic_min_age_days=30)

        large_findings = scan_large_old_files(self.home, guard, policy, self.now, [])
        self.assertEqual([f.path for f in large_findings], [old_big])

        log_findings = scan_stale_logs(self.home, guard, policy, self.now, [])
        self.assertEqual([f.path for f in log_findings], [old_crash])
        self.assertEqual(log_findings[0].tier, ActionTier.SAFE_JUNK)

    def test_startup_agents_listing_reports_live_and_dead_targets(self) -> None:
        la = self.home / "Library/LaunchAgents"
        la.mkdir(parents=True)
        live_bin = self.root / "agent_bin"
        live_bin.write_text("#!/bin/sh\n", encoding="utf-8")

        with open(la / "com.example.live.plist", "wb") as h:
            plistlib.dump({"Label": "com.example.live", "Program": str(live_bin)}, h)
        with open(la / "com.example.dead.plist", "wb") as h:
            plistlib.dump({"Label": "com.example.dead", "Program": "/missing/bin"}, h)
        with open(la / "com.macsweep.upkeep.plist", "wb") as h:
            plistlib.dump({"Label": "com.macsweep.upkeep", "Program": "/usr/bin/python3"}, h)

        agents = list_startup_agents(self.home)
        by_label = {a["label"]: a for a in agents}
        self.assertTrue(by_label["com.example.live"]["target_exists"])
        self.assertFalse(by_label["com.example.dead"]["target_exists"])
        self.assertNotIn("com.macsweep.upkeep", by_label)

    def test_ollama_advice_uses_cache_on_repeat_calls(self) -> None:
        item = Finding(
            path=self.home / "Library/Caches/com.spotify.client",
            tier=ActionTier.REVIEW,
            action=ActionKind.REVIEW_ONLY,
            rule="oversized_app_cache",
            reason="Large cache",
            size_bytes=5_000_000_000,
            fingerprint="fp-spotify",
        )
        fake = _FakeResp(
            {
                "response": json.dumps(
                    {
                        "items": [
                            {
                                "id": 0,
                                "verdict": "keep",
                                "confidence": "high",
                                "what_it_is": "Spotify offline music and artwork cache.",
                                "risk_if_deleted": "Clear inside Spotify settings instead.",
                                "summary": "Clear inside Spotify settings.",
                            }
                        ]
                    }
                )
            }
        )
        cache = {}
        with mock.patch("macsweep.ollama.urllib.request.urlopen", return_value=fake) as req_mock:
            res1 = advise_review_items([item], self.home, model="gemma3:4b", cache=cache)
            res2 = advise_review_items([item], self.home, model="gemma3:4b", cache=cache)
        self.assertEqual(req_mock.call_count, 1)
        self.assertEqual(res1[str(item.path)].what_it_is, "Spotify offline music and artwork cache.")
        self.assertEqual(res2[str(item.path)].risk_if_deleted, "Clear inside Spotify settings instead.")


if __name__ == "__main__":
    unittest.main()
