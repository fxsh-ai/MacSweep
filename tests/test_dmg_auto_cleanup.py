"""Tests for auto-ejecting and quarantining DMG installers after installing an app."""

from __future__ import annotations

import io
import json
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from macsweep.apps import find_newly_installed_apps, scan_installed_apps
from macsweep.cli import main as cli_main
from macsweep.downloads import cleanup_installed_app_dmgs
from macsweep.models import Policy
from macsweep.safety import MountedDiskImage, SafetyGuard
from macsweep.scheduler import decide_and_notify
from macsweep.state import StateStore


def _make_app(root: Path, app_name: str, bundle_id: str) -> Path:
    app_path = root / f"{app_name}.app"
    plist_path = app_path / "Contents" / "Info.plist"
    plist_path.parent.mkdir(parents=True, exist_ok=True)
    with open(plist_path, "wb") as handle:
        plistlib.dump({"CFBundleIdentifier": bundle_id, "CFBundleName": app_name}, handle)
    return app_path


class DmgAutoCleanupTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.home = self.root / "home"
        self.apps_dir = self.root / "Applications"
        self.volumes_dir = self.root / "Volumes"
        self.state_dir = self.home / ".local/state/macsweep"
        self.downloads = self.home / "Downloads"
        for d in (self.home, self.apps_dir, self.volumes_dir, self.downloads):
            d.mkdir(parents=True, exist_ok=True)
        self.store = StateStore(self.state_dir)
        self.now = 1_800_000_000.0

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_mounted_dmg_matched_by_volume_bundle_id_is_ejected_and_quarantined(self) -> None:
        _make_app(self.apps_dir, "ExistingApp", "com.example.existing")
        initial_apps = scan_installed_apps([self.apps_dir], now=self.now - 60, warnings=[])
        state = self.store.load()
        self.store.update_app_snapshot(state, initial_apps, self.now - 60, grace_seconds=30)

        # User installs TinyTool.app from a mounted DMG with a generic filename.
        _make_app(self.apps_dir, "TinyTool", "com.example.tinytool")
        current_apps = scan_installed_apps([self.apps_dir], now=self.now, warnings=[])
        newly_installed = find_newly_installed_apps(state["known_apps"], current_apps, self.now)
        self.assertEqual([a.name for a in newly_installed], ["TinyTool"])

        dmg_path = (self.downloads / "release-arm64.dmg").resolve()
        dmg_path.write_bytes(b"d" * 4096)
        vol_tiny = self.volumes_dir / "TinyTool Installer"
        _make_app(vol_tiny, "TinyTool", "com.example.tinytool")

        # Unrelated mounted DMG must stay mounted and untouched.
        other_dmg = (self.downloads / "OtherApp.dmg").resolve()
        other_dmg.write_bytes(b"o" * 2048)
        vol_other = self.volumes_dir / "OtherApp"
        _make_app(vol_other, "OtherApp", "com.example.other")

        mounted = [
            MountedDiskImage(image_path=dmg_path, mount_points=(vol_tiny,)),
            MountedDiskImage(image_path=other_dmg, mount_points=(vol_other,)),
        ]
        guard = SafetyGuard(self.home, mounted_images={dmg_path, other_dmg})
        detached: list[Path] = []

        def fake_detach(mp: Path) -> bool:
            detached.append(mp)
            return True

        result = cleanup_installed_app_dmgs(
            newly_installed,
            self.home,
            guard,
            self.store,
            self.now,
            mounted_details=mounted,
            detach_fn=fake_detach,
            sleep_fn=lambda _s: None,
        )

        self.assertEqual(detached, [vol_tiny])
        self.assertEqual(result.cleaned_names, ["release-arm64.dmg"])
        self.assertEqual(result.cleaned_bytes, 4096)
        self.assertEqual(result.ejected_count, 1)
        self.assertEqual(result.installed_app_names, ["TinyTool"])
        self.assertFalse(dmg_path.exists())
        self.assertTrue(other_dmg.exists())
        self.assertEqual(len(self.store.last_run_entries()), 1)

    def test_attached_dmg_with_dev_entry_and_no_mount_point_is_detached_and_quarantined(self) -> None:
        _make_app(self.apps_dir, "ExistingApp", "com.example.existing")
        initial_apps = scan_installed_apps([self.apps_dir], now=self.now - 60, warnings=[])
        state = self.store.load()
        self.store.update_app_snapshot(state, initial_apps, self.now - 60, grace_seconds=30)

        _make_app(self.apps_dir, "MonitorControl", "app.monitorcontrol.MonitorControl")
        current_apps = scan_installed_apps([self.apps_dir], now=self.now, warnings=[])
        newly_installed = find_newly_installed_apps(state["known_apps"], current_apps, self.now)

        dmg_path = (self.downloads / "MonitorControl.4.4.0.dmg").resolve()
        dmg_path.write_bytes(b"m" * 2048)

        # Matches real macOS diskimages2 state where mount-point is absent and only dev-entry exists.
        mounted = [
            MountedDiskImage(
                image_path=dmg_path,
                mount_points=(),
                dev_entries=("/dev/disk4", "/dev/disk4s1"),
            )
        ]
        guard = SafetyGuard(self.home, mounted_images={dmg_path})
        detached: list[str] = []

        def fake_detach(target: Path | str) -> bool:
            detached.append(str(target))
            return True

        result = cleanup_installed_app_dmgs(
            newly_installed,
            self.home,
            guard,
            self.store,
            self.now,
            mounted_details=mounted,
            detach_fn=fake_detach,
            sleep_fn=lambda _s: None,
        )

        self.assertEqual(detached, ["/dev/disk4"])
        self.assertEqual(result.cleaned_names, ["MonitorControl.4.4.0.dmg"])
        self.assertEqual(result.ejected_count, 1)
        self.assertFalse(dmg_path.exists())

    def test_busy_mounted_dmg_is_not_quarantined_when_detach_fails(self) -> None:
        _make_app(self.apps_dir, "ExistingApp", "com.example.existing")
        initial_apps = scan_installed_apps([self.apps_dir], now=self.now - 60, warnings=[])
        state = self.store.load()
        self.store.update_app_snapshot(state, initial_apps, self.now - 60, grace_seconds=30)

        _make_app(self.apps_dir, "TinyTool", "com.example.tinytool")
        current_apps = scan_installed_apps([self.apps_dir], now=self.now, warnings=[])
        newly_installed = find_newly_installed_apps(state["known_apps"], current_apps, self.now)

        dmg_path = (self.downloads / "TinyTool-1.0.dmg").resolve()
        dmg_path.write_bytes(b"d" * 2048)
        vol_tiny = self.volumes_dir / "TinyTool"
        _make_app(vol_tiny, "TinyTool", "com.example.tinytool")

        attempts = 0

        def busy_detach(_mp: Path) -> bool:
            nonlocal attempts
            attempts += 1
            return False

        guard = SafetyGuard(self.home, mounted_images={dmg_path})
        result = cleanup_installed_app_dmgs(
            newly_installed,
            self.home,
            guard,
            self.store,
            self.now,
            mounted_details=[MountedDiskImage(image_path=dmg_path, mount_points=(vol_tiny,))],
            detach_fn=busy_detach,
            sleep_fn=lambda _s: None,
            detach_retries=2,
        )

        self.assertEqual(attempts, 2)
        self.assertEqual(result.cleaned_names, [])
        self.assertTrue(dmg_path.exists())

    def test_unmounted_fresh_dmg_is_quarantined_and_keep_list_is_respected(self) -> None:
        _make_app(self.apps_dir, "ExistingApp", "com.example.existing")
        initial_apps = scan_installed_apps([self.apps_dir], now=self.now - 60, warnings=[])
        state = self.store.load()
        self.store.update_app_snapshot(state, initial_apps, self.now - 60, grace_seconds=30)

        _make_app(self.apps_dir, "Keka", "com.aone.keka")
        _make_app(self.apps_dir, "ProtectedApp", "com.example.protected")
        current_apps = scan_installed_apps([self.apps_dir], now=self.now, warnings=[])
        newly_installed = find_newly_installed_apps(state["known_apps"], current_apps, self.now)

        keka_dmg = (self.downloads / "Keka-1.4.2.dmg").resolve()
        keka_dmg.write_bytes(b"k" * 1024)
        kept_dmg = (self.downloads / "ProtectedApp-1.0.dmg").resolve()
        kept_dmg.write_bytes(b"p" * 1024)

        guard = SafetyGuard(self.home, keep_paths=[str(kept_dmg)], mounted_images=set())
        result = cleanup_installed_app_dmgs(
            newly_installed,
            self.home,
            guard,
            self.store,
            self.now,
            mounted_details=[],
            sleep_fn=lambda _s: None,
        )

        self.assertEqual(result.cleaned_names, ["Keka-1.4.2.dmg"])
        self.assertEqual(result.ejected_count, 0)
        self.assertFalse(keka_dmg.exists())
        self.assertTrue(kept_dmg.exists())

    def test_first_run_with_empty_snapshot_does_not_flag_existing_apps_as_newly_installed(self) -> None:
        _make_app(self.apps_dir, "Preinstalled", "com.example.preinstalled")
        current_apps = scan_installed_apps([self.apps_dir], now=self.now, warnings=[])
        self.assertEqual(find_newly_installed_apps({}, current_apps, self.now), [])

    def test_check_apps_cli_and_notification_for_newly_installed_dmg(self) -> None:
        _make_app(self.apps_dir, "ExistingApp", "com.example.existing")
        # Prime known_apps snapshot.
        out_init = io.StringIO()
        with mock.patch("macsweep.downloads.list_mounted_disk_image_details", return_value=[]), mock.patch(
            "macsweep.safety.list_mounted_disk_image_details", return_value=[]
        ):
            rc = cli_main(
                ["check-apps", "--grace", "0", "--json"],
                home=self.home,
                app_dirs=[self.apps_dir],
                state_dir=self.state_dir,
                now=self.now - 60,
                out=out_init,
            )
        self.assertEqual(rc, 0)

        # Install new app with matching DMG in Downloads.
        _make_app(self.apps_dir, "Rectangle", "com.knollsoft.Rectangle")
        dmg = (self.downloads / "Rectangle0.84.dmg").resolve()
        dmg.write_bytes(b"r" * 3072)

        out = io.StringIO()
        with mock.patch("macsweep.downloads.list_mounted_disk_image_details", return_value=[]), mock.patch(
            "macsweep.safety.list_mounted_disk_image_details", return_value=[]
        ), mock.patch("macsweep.scheduler.send_macos_notification", return_value=True):
            rc = cli_main(
                ["check-apps", "--grace", "0", "--json"],
                home=self.home,
                app_dirs=[self.apps_dir],
                state_dir=self.state_dir,
                now=self.now,
                out=out,
            )

        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["cleaned_dmgs"], ["Rectangle0.84.dmg"])
        self.assertEqual(payload["cleaned_dmg_bytes"], 3072)
        self.assertEqual(payload["installed_apps"], ["Rectangle"])
        self.assertFalse(dmg.exists())

        # Verify decide_and_notify message text for ejected DMGs.
        sent: list[tuple[str, str]] = []
        note = decide_and_notify(
            self.store.load(),
            [],
            3072,
            0,
            Policy(),
            self.now,
            notify_fn=lambda title, msg: (sent.append((title, msg)), True)[1],
            cleaned_dmg_names=["Rectangle0.84.dmg"],
            cleaned_dmg_bytes=3072,
            ejected_dmgs=True,
            installed_app_names=["Rectangle"],
        )
        self.assertIsNotNone(note)
        assert note is not None
        self.assertIn("Ejected and cleaned Rectangle0.84.dmg", note)
        self.assertIn("Rectangle", note)


if __name__ == "__main__":
    unittest.main()
