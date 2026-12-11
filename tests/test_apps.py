"""Tests for macOS app inventory, uninstall grace period, rename safety, and orphan detection."""

from __future__ import annotations

import plistlib
import tempfile
import unittest
from pathlib import Path

from macsweep.apps import (
    find_known_app_orphans,
    find_removed_app_leftovers,
    match_installer_to_app,
    scan_installed_apps,
)
from macsweep.models import ActionKind, ActionTier, AppRecord
from macsweep.safety import SafetyGuard
from macsweep.state import StateStore


def _create_fake_app(
    app_dir: Path,
    app_name: str,
    bundle_id: str,
    wrapped: bool = False,
) -> Path:
    bundle = app_dir / f"{app_name}.app"
    plist_parent = bundle / ("WrappedBundle" if wrapped else "Contents")
    plist_parent.mkdir(parents=True)
    with open(plist_parent / "Info.plist", "wb") as handle:
        plistlib.dump({"CFBundleIdentifier": bundle_id, "CFBundleName": app_name}, handle)
    return bundle


def _remove_tree(path: Path) -> None:
    for p in sorted(path.rglob("*"), reverse=True):
        p.unlink() if p.is_file() else p.rmdir()
    path.rmdir()


class AppInventoryAndUninstallTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.home = self.root / "home"
        self.apps_dir = self.root / "Applications"
        self.home.mkdir()
        self.apps_dir.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_reads_standard_wrapped_nested_and_handles_corrupt_plist(self) -> None:
        _create_fake_app(self.apps_dir, "Gaze", "com.gazeunlock.Gaze")
        _create_fake_app(self.apps_dir, "Among Us", "com.innersloth.amongus", wrapped=True)
        nested = self.apps_dir / "SteelSeries GG"
        _create_fake_app(nested, "GGHelper", "com.steelseries.gg")
        broken = self.apps_dir / "Broken.app/Contents"
        broken.mkdir(parents=True)
        (broken / "Info.plist").write_text('<?xml version="1.0"?><plist>\x00</plist>', encoding="utf-8")

        warnings = []
        apps = scan_installed_apps([self.apps_dir], now=1000.0, warnings=warnings)
        bundle_ids = {rec.bundle_id for rec in apps.values()}
        self.assertIn("com.gazeunlock.Gaze", bundle_ids)
        self.assertIn("com.innersloth.amongus", bundle_ids)
        self.assertIn("com.steelseries.gg", bundle_ids)
        self.assertEqual(len(apps), 4)
        self.assertEqual(len(warnings), 1)

    def test_matches_installer_dmgs_without_false_positives_or_sibling_products(self) -> None:
        _create_fake_app(self.apps_dir, "ResponsivelyApp", "app.responsively")
        _create_fake_app(self.apps_dir, "FluidVoice", "com.FluidApp.app")
        _create_fake_app(self.apps_dir, "T3 Code (Nightly)", "com.t3tools.t3code")
        _create_fake_app(self.apps_dir, "Stacher7", "com.electron.stacher7")
        _create_fake_app(self.apps_dir, "Gaze", "com.gazeunlock.Gaze")
        _create_fake_app(self.apps_dir, "Notion", "notion.id")
        _create_fake_app(self.apps_dir, "Mac Mouse Fix", "com.nuebling.mac-mouse-fix")

        apps = scan_installed_apps([self.apps_dir], now=1000.0, warnings=[])
        self.assertIsNotNone(match_installer_to_app("ResponsivelyApp-2.0.0-arm64.dmg", apps))
        self.assertIsNotNone(match_installer_to_app("Fluid-oss-1.6.13.dmg", apps))
        self.assertIsNotNone(match_installer_to_app("T3-Code-0.1.13-arm64.dmg", apps))
        self.assertIsNotNone(match_installer_to_app("Stacher_Setup_7.1.13_arm64.dmg", apps))
        self.assertIsNotNone(match_installer_to_app("Gaze (2).dmg", apps))
        self.assertIsNotNone(match_installer_to_app("MacMouseFixApp (3).zip", apps))
        self.assertIsNone(match_installer_to_app("Notion Calendar.dmg", apps))
        self.assertIsNone(match_installer_to_app("Cursor-darwin-arm64.dmg", apps))
        self.assertIsNone(match_installer_to_app("FreeFlow.dmg", apps))

    def test_uninstall_grace_period_ignores_brief_update_and_confirms_real_removal(self) -> None:
        store = StateStore(self.home / ".local/state/macsweep")
        app_path = _create_fake_app(self.apps_dir, "WidgetApp", "com.example.widget")
        t0 = 10_000.0

        state = store.load()
        apps_t0 = scan_installed_apps([self.apps_dir], now=t0, warnings=[])
        self.assertEqual(store.update_app_snapshot(state, apps_t0, t0, grace_seconds=600), [])

        t1 = t0 + 100.0
        _remove_tree(app_path)
        apps_t1 = scan_installed_apps([self.apps_dir], now=t1, warnings=[])
        self.assertEqual(store.update_app_snapshot(state, apps_t1, t1, grace_seconds=600), [])
        self.assertEqual(len(state["pending_removed_apps"]), 1)

        self.assertEqual(store.update_app_snapshot(state, apps_t1, t1 + 300.0, grace_seconds=600), [])
        confirmed = store.update_app_snapshot(state, apps_t1, t1 + 601.0, grace_seconds=600)
        self.assertEqual(len(confirmed), 1)
        self.assertEqual(confirmed[0].bundle_id, "com.example.widget")

        cache_dir = self.home / "Library/Caches/com.example.widget"
        cache_dir.mkdir(parents=True)
        (cache_dir / "data.bin").write_bytes(b"0" * 1024)
        support_dir = self.home / "Library/Application Support/WidgetApp"
        support_dir.mkdir(parents=True)
        (support_dir / "db.sqlite").write_bytes(b"1" * 512)
        la_plist = self.home / "Library/LaunchAgents/com.example.widget.agent.plist"
        la_plist.parent.mkdir(parents=True)
        with open(la_plist, "wb") as handle:
            plistlib.dump({"Label": "com.example.widget.agent", "Program": "/nope"}, handle)

        guard = SafetyGuard(self.home, mounted_images=set())
        leftovers = find_removed_app_leftovers(confirmed, self.home, guard, installed_apps=apps_t1)
        by_path = {f.path: f for f in leftovers}
        self.assertEqual(by_path[cache_dir].tier, ActionTier.SAFE_JUNK)
        self.assertEqual(by_path[cache_dir].action, ActionKind.TRASH)
        self.assertEqual(by_path[support_dir].tier, ActionTier.REVIEW)
        self.assertEqual(by_path[la_plist].suggested_action, ActionKind.UNLOAD_AND_TRASH)
        self.assertTrue(by_path[support_dir].urgent)

    def test_renamed_app_keeping_bundle_id_is_not_marked_uninstalled(self) -> None:
        store = StateStore(self.home / ".local/state/macsweep")
        old_app = _create_fake_app(self.apps_dir, "Stacher7", "com.electron.stacher")
        t0 = 10_000.0
        state = store.load()
        apps_t0 = scan_installed_apps([self.apps_dir], now=t0, warnings=[])
        store.update_app_snapshot(state, apps_t0, t0, grace_seconds=600)

        # Rename bundle Stacher7 -> Stacher8 while keeping the same CFBundleIdentifier.
        _remove_tree(old_app)
        _create_fake_app(self.apps_dir, "Stacher8", "com.electron.stacher")
        apps_t1 = scan_installed_apps([self.apps_dir], now=t0 + 100.0, warnings=[])
        confirmed = store.update_app_snapshot(state, apps_t1, t0 + 100.0, grace_seconds=600)
        self.assertEqual(confirmed, [])
        self.assertEqual(state["pending_removed_apps"], {})
        self.assertEqual(state["confirmed_removed_apps"], {})

    def test_system_apps_and_sibling_bundle_ids_are_protected_in_leftovers(self) -> None:
        # Install Chrome Canary while Chrome is removed.
        canary = _create_fake_app(self.apps_dir, "Google Chrome Canary", "com.google.Chrome.canary")
        installed = scan_installed_apps([self.apps_dir], now=1000.0, warnings=[])

        apple_cache = self.home / "Library/Caches/com.apple.Safari"
        apple_cache.mkdir(parents=True)
        canary_cache = self.home / "Library/Caches/com.google.Chrome.canary"
        canary_cache.mkdir(parents=True)
        chrome_cache = self.home / "Library/Caches/com.google.Chrome"
        chrome_cache.mkdir(parents=True)

        removed = [
            AppRecord(name="Safari", path="/System/Applications/Safari.app", bundle_id="com.apple.Safari", last_seen=0.0),
            AppRecord(name="Google Chrome", path="/Applications/Google Chrome.app", bundle_id="com.google.Chrome", last_seen=0.0),
        ]
        guard = SafetyGuard(self.home, mounted_images=set())
        leftovers = find_removed_app_leftovers(removed, self.home, guard, installed_apps=installed)
        paths = {f.path for f in leftovers}
        self.assertIn(chrome_cache, paths)
        self.assertNotIn(apple_cache, paths)
        self.assertNotIn(canary_cache, paths)
        self.assertTrue(canary.exists())

    def test_known_orphans_use_whole_word_matching_and_ignore_pwas(self) -> None:
        (self.home / "Library/Application Support/zoom.us").mkdir(parents=True)
        (self.home / "Library/Application Support/Arc").mkdir(parents=True)
        (self.home / ".codeium/windsurf/ws-browser").mkdir(parents=True)
        (self.home / ".codeium/windsurf/memories").mkdir(parents=True)
        # An installed app named "Arcade" must NOT hide the "Arc" browser orphan.
        _create_fake_app(self.apps_dir, "Arcade", "com.example.arcade")
        # A Chrome PWA named Zoom must NOT hide native Zoom leftovers.
        _create_fake_app(self.apps_dir / "Chrome Apps.localized", "Zoom", "com.google.Chrome.app.Default-abc")

        apps = scan_installed_apps([self.apps_dir], now=1000.0, warnings=[])
        guard = SafetyGuard(self.home, mounted_images=set())
        orphans = find_known_app_orphans(apps, self.home, guard)
        paths = {f.path for f in orphans}
        self.assertIn(self.home / "Library/Application Support/zoom.us", paths)
        self.assertIn(self.home / "Library/Application Support/Arc", paths)
        self.assertIn(self.home / ".codeium/windsurf/ws-browser", paths)
        self.assertNotIn(self.home / ".codeium/windsurf/memories", paths)
        self.assertNotIn(self.home / ".codeium", paths)


if __name__ == "__main__":
    unittest.main()
