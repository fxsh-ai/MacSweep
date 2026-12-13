"""macOS LaunchAgent scheduling (app WatchPaths + hourly/weekly) and anti-nag notifications."""

from __future__ import annotations

import os
import plistlib
import shutil
import subprocess
from pathlib import Path
from typing import Callable, Dict, Optional, Sequence, Tuple

from macsweep.models import Finding, Policy, format_bytes

LAUNCH_AGENT_LABEL = "com.macsweep.upkeep"

NotifyFn = Callable[[str, str], bool]


def launch_agent_plist_path(home: Path) -> Path:
    return home / "Library/LaunchAgents" / f"{LAUNCH_AGENT_LABEL}.plist"


def runtime_install_dir(home: Path) -> Path:
    """TCC-safe install directory outside ~/Documents, ~/Downloads, and ~/Desktop."""
    return home / ".local/share/macsweep"


def sync_runtime_package(repo_root: Path, home: Path) -> Path:
    """Copy the macsweep package into ~/.local/share/macsweep so launchd can import it outside TCC."""
    dest_root = runtime_install_dir(home)
    src_pkg = repo_root.resolve() / "macsweep"
    dest_pkg = dest_root / "macsweep"
    dest_pkg.mkdir(parents=True, exist_ok=True)
    for py_file in sorted(src_pkg.glob("*.py")):
        shutil.copy2(py_file, dest_pkg / py_file.name)
    return dest_root


def build_launch_agent_plist(
    runtime_root: Path,
    home: Path,
    state_dir: Path,
    python_path: str = "/usr/bin/python3",
) -> Dict[str, object]:
    """Build LaunchAgent watching only Applications folders plus an hourly timer."""
    watch_paths = [
        str(p)
        for p in (Path("/Applications"), home / "Applications")
        if p.exists() or p == Path("/Applications")
    ]
    log_path = str(state_dir / "launchd.log")
    return {
        "Label": LAUNCH_AGENT_LABEL,
        "ProgramArguments": [python_path, "-m", "macsweep.cli", "auto"],
        "EnvironmentVariables": {
            "PYTHONPATH": str(runtime_root.resolve()),
            "HOME": str(home.resolve()),
        },
        "WatchPaths": watch_paths,
        "StartInterval": 3600,
        "StartCalendarInterval": {"Weekday": 0, "Hour": 10, "Minute": 0},
        "ThrottleInterval": 15,
        "StandardOutPath": log_path,
        "StandardErrorPath": log_path,
        "RunAtLoad": False,
    }


def install_launch_agent(
    repo_root: Path,
    home: Path,
    state_dir: Path,
    load: bool = True,
    kickstart: bool = True,
) -> Tuple[Path, Optional[str]]:
    """Sync runtime outside ~/Documents, write plist, load with launchctl, and optionally kickstart."""
    state_dir.mkdir(parents=True, exist_ok=True)
    runtime_root = sync_runtime_package(repo_root, home)
    plist_path = launch_agent_plist_path(home)
    plist_path.parent.mkdir(parents=True, exist_ok=True)

    payload = build_launch_agent_plist(runtime_root, home, state_dir)
    with open(plist_path, "wb") as handle:
        plistlib.dump(payload, handle)

    if not load:
        return plist_path, None

    domain = f"gui/{os.getuid()}"
    subprocess.run(
        ["/bin/launchctl", "bootout", domain, str(plist_path)],
        capture_output=True,
        check=False,
        timeout=10,
    )
    proc = subprocess.run(
        ["/bin/launchctl", "bootstrap", domain, str(plist_path)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"launchctl exited {proc.returncode}").strip()
        return plist_path, err

    if kickstart:
        ks = subprocess.run(
            ["/bin/launchctl", "kickstart", "-k", f"{domain}/{LAUNCH_AGENT_LABEL}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if ks.returncode != 0:
            err = (ks.stderr or ks.stdout or f"launchctl kickstart exited {ks.returncode}").strip()
            return plist_path, err

    return plist_path, None


def uninstall_launch_agent(home: Path, unload: bool = True) -> bool:
    """Unload and remove the macsweep LaunchAgent plist."""
    plist_path = launch_agent_plist_path(home)
    if unload and plist_path.exists():
        domain = f"gui/{os.getuid()}"
        subprocess.run(
            ["/bin/launchctl", "bootout", domain, str(plist_path)],
            capture_output=True,
            check=False,
            timeout=10,
        )
    if plist_path.exists():
        plist_path.unlink()
        return True
    return False


def _find_macsweep_app_binary(home: Optional[Path] = None) -> Optional[Path]:
    """Locate the installed or bundled MacSweep.app binary for native notifications."""
    here = Path(__file__).resolve()
    candidates = []
    if len(here.parents) >= 3:
        candidates.append(here.parents[2] / "MacOS/MacSweep")
    user_home = home if home is not None else Path.home()
    candidates.append(user_home / "Applications/MacSweep.app/Contents/MacOS/MacSweep")
    candidates.append(Path("/Applications/MacSweep.app/Contents/MacOS/MacSweep"))
    candidates.append(here.parent.parent / "build/MacSweep.app/Contents/MacOS/MacSweep")
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def send_macos_notification(
    title: str,
    message: str,
    app_binary: Optional[Path] = None,
) -> bool:
    """Post a native macOS notification via MacSweep.app so it uses the MacSweep icon."""
    binary = app_binary if app_binary is not None else _find_macsweep_app_binary()
    if binary is None or not binary.is_file():
        return False
    try:
        proc = subprocess.run(
            [str(binary), "--notify", title, message],
            capture_output=True,
            check=False,
            timeout=10,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def decide_and_notify(
    state: Dict[str, object],
    review_items: Sequence[Finding],
    cleaned_bytes: int,
    organized_count: int,
    policy: Policy,
    now: float,
    notify_fn: NotifyFn = send_macos_notification,
    removed_app_names: Sequence[str] = (),
    cleaned_dmg_names: Sequence[str] = (),
    cleaned_dmg_bytes: int = 0,
    ejected_dmgs: bool = False,
    installed_app_names: Sequence[str] = (),
) -> Optional[str]:
    """Send at most one quiet notification when warranted; immediate banner on app install/uninstall cleanup."""
    notified_set = set(state.get("notified_fingerprints", []))
    urgent_new = [item for item in review_items if item.urgent and item.fingerprint not in notified_set]
    unnotified = [item for item in review_items if item.fingerprint not in notified_set]
    last_digest = float(state.get("last_digest_notified_at", 0.0))

    message: Optional[str] = None
    fps_to_mark: set = set()
    update_digest_ts = False

    if removed_app_names and cleaned_bytes > 0:
        names = ", ".join(removed_app_names[:2])
        message = (
            f"Cleaned {format_bytes(cleaned_bytes)} of leftovers from {names}. "
            "Open MacSweep anytime to undo."
        )
    elif cleaned_dmg_names:
        verb = "Ejected and cleaned" if ejected_dmgs else "Cleaned"
        dmg_label = ", ".join(cleaned_dmg_names[:2])
        app_suffix = (
            f" after installing {', '.join(installed_app_names[:2])}"
            if installed_app_names
            else ""
        )
        size_part = f" ({format_bytes(cleaned_dmg_bytes)})" if cleaned_dmg_bytes > 0 else ""
        message = (
            f"{verb} {dmg_label}{size_part}{app_suffix}. "
            "Open MacSweep anytime to undo."
        )
    elif urgent_new:
        total = format_bytes(sum(i.size_bytes for i in urgent_new))
        message = (
            f"Found leftovers from a deleted app ({len(urgent_new)} items, {total}). "
            "Open MacSweep to review."
        )
        fps_to_mark = {i.fingerprint for i in urgent_new}
    elif cleaned_bytes >= policy.auto_quarantined_notify_min_bytes:
        extra = f" and organized {organized_count} file(s)" if organized_count else ""
        message = (
            f"Cleaned {format_bytes(cleaned_bytes)} of junk{extra}. "
            "Undoable in MacSweep for 14 days."
        )
    elif (
        unnotified
        and now - last_digest >= policy.digest_cooldown_days * 86400
        and (
            len(unnotified) >= policy.digest_min_items
            or sum(i.size_bytes for i in unnotified) >= policy.digest_min_bytes
        )
    ):
        total = format_bytes(sum(i.size_bytes for i in unnotified))
        message = (
            f"{len(unnotified)} item(s) ({total}) waiting for your decision in MacSweep."
        )
        fps_to_mark = {i.fingerprint for i in unnotified}
        update_digest_ts = True

    if message is None:
        return None

    delivered = notify_fn("MacSweep", message)
    if not delivered:
        return None

    if fps_to_mark:
        notified_set.update(fps_to_mark)
        state["notified_fingerprints"] = sorted(notified_set)
    if update_digest_ts:
        state["last_digest_notified_at"] = now
    return message
