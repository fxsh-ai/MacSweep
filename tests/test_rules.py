"""Tests for Downloads, caches, dead LaunchAgents, loose clutter, and PermissionError handling."""

from __future__ import annotations

import json
import os
import plistlib
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from macsweep.apps import scan_installed_apps
from macsweep.downloads import scan_downloads
from macsweep.models import ActionKind, ActionTier, Policy
from macsweep.rules import run_full_scan, scan_caches, scan_dead_launch_agents, scan_loose_clutter
from macsweep.safety import SafetyGuard


def _set_age(path: Path, now: float, days: float) -> None:
    ts = now - days * 86400.0
    os.utime(path, (ts, ts))


class ScannerRulesTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.home = self.root / "home"
        self.apps_dir = self.root / "Applications"
        self.home.mkdir()
        self.apps_dir.mkdir()
        self.now = 1_800_000_000.0

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_downloads_installers_zip_apps_finder_duplicates_and_organize(self) -> None:
        dl = self.home / "Downloads"
        dl.mkdir()
        for app_name, bid in (("Gaze", "com.gaze"), ("Mac Mouse Fix", "com.nuebling.mmf")):
            app_plist = self.apps_dir / f"{app_name}.app/Contents/Info.plist"
            app_plist.parent.mkdir(parents=True)
            with open(app_plist, "wb") as handle:
                plistlib.dump({"CFBundleIdentifier": bid, "CFBundleName": app_name}, handle)

        # Installed app DMG + equal-size duplicate
        gaze_dmg = dl / "Gaze.dmg"
        gaze_dmg.write_bytes(b"a" * 100)
        _set_age(gaze_dmg, self.now, 2)
        gaze_dup = dl / "Gaze (1).dmg"
        gaze_dup.write_bytes(b"a" * 100)
        _set_age(gaze_dup, self.now, 2)

        # Finder-style "foo.vsix 2" equal-size duplicate vs different-size non-duplicate
        vsix = dl / "continue.vsix"
        vsix.write_bytes(b"v" * 200)
        _set_age(vsix, self.now, 5)
        vsix_dup = dl / "continue.vsix 2"
        vsix_dup.write_bytes(b"v" * 200)
        _set_age(vsix_dup, self.now, 5)
        diff_dup = dl / "notes.pdf"
        diff_dup.write_bytes(b"short")
        _set_age(diff_dup, self.now, 2)
        diff_copy = dl / "notes (1).pdf"
        diff_copy.write_bytes(b"different-length-content")
        _set_age(diff_copy, self.now, 2)

        # Zip-packaged app installer matching installed app -> SAFE_JUNK (not Archives/)
        mmf_zip = dl / "MacMouseFixApp (3).zip"
        with zipfile.ZipFile(mmf_zip, "w") as zf:
            zf.writestr("Mac Mouse Fix.app/Contents/Info.plist", "plist")
        _set_age(mmf_zip, self.now, 5)

        # Orphan saved webpage _files folder (>14d, no matching .html) -> REVIEW
        web_files = dl / "Article_files"
        web_files.mkdir()
        (web_files / "style.css").write_text("body{}", encoding="utf-8")
        _set_age(web_files, self.now, 20)

        # Standalone Finder-renamed stale installer "orphan.vsix 2" (>30d, no base sibling) -> SAFE_JUNK
        orphan_vsix = dl / "orphan.vsix 2"
        orphan_vsix.write_bytes(b"o" * 100)
        _set_age(orphan_vsix, self.now, 45)

        # Old PDF (>7d) -> ORGANIZE into Downloads/Documents
        old_pdf = dl / "invoice.pdf"
        old_pdf.write_bytes(b"pdf")
        _set_age(old_pdf, self.now, 10)

        apps = scan_installed_apps([self.apps_dir], now=self.now, warnings=[])
        guard = SafetyGuard(self.home, mounted_images=set())
        findings = scan_downloads(self.home, apps, guard, Policy(), self.now, warnings=[])
        by_name = {f.path.name: f for f in findings}

        self.assertEqual(by_name["Gaze.dmg"].tier, ActionTier.SAFE_JUNK)
        self.assertEqual(by_name["Gaze (1).dmg"].rule, "duplicate_download")
        self.assertEqual(by_name["continue.vsix 2"].rule, "duplicate_download")
        self.assertEqual(by_name["orphan.vsix 2"].rule, "stale_installer")
        self.assertNotIn("notes (1).pdf", by_name)
        self.assertEqual(by_name["MacMouseFixApp (3).zip"].tier, ActionTier.SAFE_JUNK)
        self.assertEqual(by_name["MacMouseFixApp (3).zip"].rule, "installed_app_installer")
        self.assertEqual(by_name["Article_files"].tier, ActionTier.REVIEW)
        self.assertEqual(by_name["invoice.pdf"].destination, dl / "Documents/invoice.pdf")

    def test_caches_ignore_tmp_and_selfcheck_respect_running_tools_and_prune_old_playwright(self) -> None:
        caches = self.home / "Library/Caches"

        # npm cache with fresh tmp/ but old index -> SAFE_JUNK when npm not running
        npm_cache = self.home / ".npm/_cacache"
        (npm_cache / "tmp").mkdir(parents=True)
        (npm_cache / "index-v5").mkdir(parents=True)
        blob = npm_cache / "index-v5/data"
        blob.write_bytes(b"n" * 2048)
        _set_age(blob, self.now, 20)
        _set_age(npm_cache / "index-v5", self.now, 20)
        _set_age(npm_cache, self.now, 20)
        (npm_cache / "tmp/fresh").write_bytes(b"x")

        # pip legacy http cache -> SAFE_JUNK
        pip_http = caches / "pip/http"
        pip_http.mkdir(parents=True)
        (pip_http / "old.bin").write_bytes(b"p" * 2048)
        _set_age(pip_http / "old.bin", self.now, 30)
        _set_age(pip_http, self.now, 30)

        # Playwright builds: keep newest 1248, mark 1223 and 1234 SAFE_JUNK
        pw = caches / "ms-playwright"
        for rev in (1223, 1234, 1248):
            d = pw / f"chromium-{rev}"
            d.mkdir(parents=True)
            (d / "bin").write_bytes(b"b" * 1024)

        # Puppeteer cache (>14d old) -> auto-cleaned SAFE_JUNK
        pup = self.home / ".cache/puppeteer"
        pup.mkdir(parents=True)
        pup_bin = pup / "chrome.bin"
        pup_bin.write_bytes(b"c" * 2048)
        _set_age(pup_bin, self.now, 20)
        _set_age(pup, self.now, 20)

        policy = Policy(
            npm_cache_min_bytes=1024,
            pip_legacy_http_min_bytes=1024,
            browser_tool_review_min_bytes=1024,
        )
        guard = SafetyGuard(self.home, mounted_images=set())

        # When npm IS running, npm cache is skipped; Playwright old builds & pip/http still found.
        findings_busy = scan_caches(self.home, guard, policy, self.now, [], running_procs_fn=lambda: {"npm"})
        busy_paths = {f.path for f in findings_busy}
        self.assertNotIn(npm_cache, busy_paths)
        self.assertIn(pip_http, busy_paths)
        self.assertIn(pw / "chromium-1223", busy_paths)
        self.assertIn(pw / "chromium-1234", busy_paths)
        self.assertNotIn(pw / "chromium-1248", busy_paths)
        self.assertIn(pup, busy_paths)

        # When idle, npm cache IS flagged as SAFE_JUNK.
        findings_idle = scan_caches(self.home, guard, policy, self.now, [], running_procs_fn=set)
        idle_by_path = {f.path: f for f in findings_idle}
        self.assertEqual(idle_by_path[npm_cache].tier, ActionTier.SAFE_JUNK)

    def test_dead_launch_agents_only_flag_missing_executables(self) -> None:
        la = self.home / "Library/LaunchAgents"
        la.mkdir(parents=True)
        live_bin = self.root / "live_binary"
        live_bin.write_text("#!/bin/sh\n", encoding="utf-8")

        dead_plist = la / "us.zoom.updater.plist"
        with open(dead_plist, "wb") as handle:
            plistlib.dump({"Label": "us.zoom.updater", "ProgramArguments": ["/no/such/ZoomUpdater"]}, handle)
        live_plist = la / "com.example.live.plist"
        with open(live_plist, "wb") as handle:
            plistlib.dump({"Label": "com.example.live", "Program": str(live_bin)}, handle)

        guard = SafetyGuard(self.home, mounted_images=set())
        findings = scan_dead_launch_agents(self.home, guard, [])
        self.assertEqual([f.path for f in findings], [dead_plist])
        self.assertEqual(findings[0].suggested_action, ActionKind.UNLOAD_AND_TRASH)

    def test_loose_clutter_handles_empty_home_lockfile_and_installed_app_home_dir(self) -> None:
        code = self.home / "Documents/Code"
        code.mkdir(parents=True)
        stale_log = code / "old.log"
        stale_log.write_text("err", encoding="utf-8")
        _set_age(stale_log, self.now, 10)
        stray_nm = code / "node_modules"
        stray_nm.mkdir()
        (stray_nm / "pkg").write_text("x", encoding="utf-8")

        # Empty package-lock.json in ~ suggests TRASH, not MOVE
        lock = self.home / "package-lock.json"
        lock.write_text(json.dumps({"lockfileVersion": 3, "packages": {}}), encoding="utf-8")

        # Empty ~/Antigravity matching installed Antigravity.app is skipped
        app_plist = self.apps_dir / "Antigravity.app/Contents/Info.plist"
        app_plist.parent.mkdir(parents=True)
        with open(app_plist, "wb") as handle:
            plistlib.dump({"CFBundleIdentifier": "com.google.antigravity", "CFBundleName": "Antigravity"}, handle)
        (self.home / "Antigravity").mkdir()

        apps = scan_installed_apps([self.apps_dir], now=self.now, warnings=[])
        guard = SafetyGuard(self.home, mounted_images=set())
        findings = scan_loose_clutter(self.home, guard, Policy(), self.now, [], installed_apps=apps)
        by_path = {f.path: f for f in findings}

        self.assertEqual(by_path[stale_log].tier, ActionTier.SAFE_JUNK)
        self.assertEqual(by_path[stray_nm].tier, ActionTier.REVIEW)
        self.assertEqual(by_path[lock].suggested_action, ActionKind.TRASH)
        self.assertNotIn(self.home / "Antigravity", by_path)

    def test_large_video_being_organized_does_not_emit_duplicate_premove_review(self) -> None:
        dl = self.home / "Downloads"
        dl.mkdir()
        big_vid = dl / "big.webm"
        big_vid.write_bytes(b"v" * 2048)
        _set_age(big_vid, self.now, 20)

        policy = Policy(large_media_min_bytes=1024, large_media_min_age_days=14)
        guard = SafetyGuard(self.home, mounted_images=set())
        report, _ = run_full_scan(self.home, [self.apps_dir], guard, policy, self.now, running_procs_fn=set)

        big_findings = [f for f in report.findings if f.path == big_vid]
        self.assertEqual(len(big_findings), 1)
        self.assertEqual(big_findings[0].tier, ActionTier.ORGANIZE)

    def test_permission_error_produces_warning_without_crashing_scan(self) -> None:
        dl = self.home / "Downloads"
        dl.mkdir()
        guard = SafetyGuard(self.home, mounted_images=set())
        warnings = []
        with mock.patch.object(Path, "iterdir", side_effect=PermissionError("Operation not permitted")):
            findings = scan_downloads(self.home, {}, guard, Policy(), self.now, warnings)
        self.assertEqual(findings, [])
        self.assertTrue(any("Permission denied" in w for w in warnings))


if __name__ == "__main__":
    unittest.main()
