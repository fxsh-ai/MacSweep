"""Deterministic scanners for caches, dead LaunchAgents, loose clutter, and scan orchestration."""

from __future__ import annotations

import json
import plistlib
import re
import subprocess
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple
from xml.parsers.expat import ExpatError

from macsweep.apps import (
    find_known_app_orphans,
    find_removed_app_leftovers,
    normalize_token,
    scan_installed_apps,
)
from macsweep.downloads import scan_downloads
from macsweep.models import ActionKind, ActionTier, AppRecord, Finding, Policy, ScanReport, format_bytes
from macsweep.safety import SafetyGuard, is_empty_dir, measure_path_size, safe_iterdir, safe_mtime
from macsweep.state import make_fingerprint

STANDARD_HOME_ENTRIES: Set[str] = {
    "Applications",
    "Desktop",
    "Documents",
    "Downloaded Movies",
    "Downloads",
    "Library",
    "Movies",
    "Music",
    "Pictures",
    "Public",
}

UPDATER_CACHE_PATTERNS: Tuple[str, ...] = ("-updater", ".shipit", "updater")
PLAYWRIGHT_BUILD_RE = re.compile(r"^(?P<prefix>.+)-(?P<rev>\d+)$")

RunningProcsFn = Callable[[], Set[str]]


def list_running_package_tools() -> Set[str]:
    """Return active package manager tool names ('npm', 'pip', 'brew') via ps."""
    try:
        proc = subprocess.run(
            ["/bin/ps", "-axo", "comm,args"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return set()
    if proc.returncode != 0:
        return set()

    active: Set[str] = set()
    for line in proc.stdout.splitlines():
        lower = line.lower()
        if re.search(r"(?:^|/|\s)npm\s+(?:install|i|ci|update|up|add|pack|publish|rebuild)(?:\s|$)", lower):
            active.add("npm")
        if re.search(r"(?:^|/|\s)pip3?\s+(?:install|download|wheel)(?:\s|$)", lower):
            active.add("pip")
        if re.search(r"(?:^|/|\s)brew\s+(?:install|upgrade|reinstall|fetch)(?:\s|$)", lower):
            active.add("brew")
    return active


def _recent_activity_mtime(path: Path, ignore_children: Set[str] = frozenset()) -> float:
    """Return the newest mtime of a directory and its immediate children, excluding noisy subdirs."""
    if not path.is_dir() or path.is_symlink():
        return safe_mtime(path)
    newest = 0.0
    try:
        for child in path.iterdir():
            if child.name in ignore_children:
                continue
            newest = max(newest, safe_mtime(child))
    except OSError:
        return safe_mtime(path)
    return newest if newest > 0.0 else safe_mtime(path)


def _scan_playwright_revisions(
    pw_dir: Path,
    guard: SafetyGuard,
    warnings: List[str],
) -> List[Finding]:
    """Keep the newest Playwright browser revision per browser family; mark older builds SAFE_JUNK."""
    if not pw_dir.is_dir() or guard.block_reason(pw_dir) is not None:
        return []
    grouped: Dict[str, List[Tuple[int, Path]]] = {}
    for entry in safe_iterdir(pw_dir, warnings):
        if not entry.is_dir() or entry.is_symlink():
            continue
        match = PLAYWRIGHT_BUILD_RE.match(entry.name)
        if not match:
            continue
        grouped.setdefault(match.group("prefix"), []).append((int(match.group("rev")), entry))

    findings: List[Finding] = []
    for prefix, builds in grouped.items():
        if len(builds) < 2:
            continue
        builds.sort(key=lambda item: item[0])
        newest_rev = builds[-1][0]
        for rev, path in builds[:-1]:
            if guard.block_reason(path) is not None:
                continue
            size = measure_path_size(path)
            if size <= 0:
                continue
            mtime = safe_mtime(path)
            findings.append(
                Finding(
                    path=path,
                    tier=ActionTier.SAFE_JUNK,
                    action=ActionKind.TRASH,
                    rule="old_playwright_build",
                    reason=f"Superseded Playwright build {prefix}-{rev} (newer {newest_rev} installed, {format_bytes(size)})",
                    size_bytes=size,
                    fingerprint=make_fingerprint(path, size, mtime, rule="old_playwright_build", is_dir=True),
                )
            )
    return findings


def scan_caches(
    home: Path,
    guard: SafetyGuard,
    policy: Policy,
    now: float,
    warnings: List[str],
    running_procs_fn: RunningProcsFn = list_running_package_tools,
) -> List[Finding]:
    """Identify safe rebuildable updater/dev caches and reviewable browser/oversized caches."""
    findings: List[Finding] = []
    caches_dir = home / "Library/Caches"
    active_tools = running_procs_fn()
    updater_paths: Set[Path] = set()

    if caches_dir.is_dir():
        for entry in safe_iterdir(caches_dir, warnings):
            lower = entry.name.lower()
            if lower.startswith("com.apple.") or guard.block_reason(entry) is not None:
                continue
            if any(lower.endswith(pat) for pat in UPDATER_CACHE_PATTERNS):
                recent = _recent_activity_mtime(entry)
                if now - recent >= policy.updater_cache_min_age_days * 86400:
                    size = measure_path_size(entry)
                    if size > 0:
                        updater_paths.add(entry)
                        findings.append(
                            Finding(
                                path=entry,
                                tier=ActionTier.SAFE_JUNK,
                                action=ActionKind.TRASH,
                                rule="app_updater_cache",
                                reason=f"Stale app auto-updater payload cache ({format_bytes(size)})",
                                size_bytes=size,
                                fingerprint=make_fingerprint(
                                    entry, size, recent, rule="app_updater_cache", is_dir=entry.is_dir()
                                ),
                            )
                        )

    # Rebuildable dev caches: ignore noisy tmp/selfcheck dirs and skip while the tool is running.
    dev_targets: Tuple[Tuple[Path, int, int, str, Optional[str], Set[str]], ...] = (
        (
            home / ".npm/_cacache",
            policy.npm_cache_min_bytes,
            2 * 1024 * 1024 * 1024,
            "npm package cache",
            "npm",
            {"tmp"},
        ),
        (
            caches_dir / "pip",
            policy.pip_cache_min_bytes,
            1 * 1024 * 1024 * 1024,
            "pip wheel cache",
            "pip",
            {"selfcheck"},
        ),
        (
            caches_dir / "pip/http",
            policy.pip_legacy_http_min_bytes,
            policy.pip_legacy_http_min_bytes,
            "legacy pip HTTP cache",
            "pip",
            set(),
        ),
        (
            caches_dir / "Homebrew/downloads",
            policy.brew_cache_min_bytes,
            500 * 1024 * 1024,
            "Homebrew download cache",
            "brew",
            set(),
        ),
        (
            caches_dir / "node-gyp",
            policy.dev_extra_cache_min_bytes,
            500 * 1024 * 1024,
            "node-gyp build headers cache",
            "npm",
            set(),
        ),
        (
            caches_dir / "electron",
            policy.dev_extra_cache_min_bytes,
            500 * 1024 * 1024,
            "Electron binary download cache",
            "npm",
            set(),
        ),
    )

    covered_parents: Set[Path] = set()
    for target, min_bytes, oversize_bytes, label, tool_name, ignore_dirs in dev_targets:
        if tool_name and tool_name in active_tools:
            continue
        if any(parent in covered_parents for parent in target.parents):
            continue
        if not target.exists() or guard.block_reason(target) is not None:
            continue
        size = measure_path_size(target)
        if size < min_bytes:
            continue
        recent = _recent_activity_mtime(target, ignore_children=ignore_dirs)
        idle_seconds = max(0.0, now - recent)
        if (size >= oversize_bytes and idle_seconds >= 3600) or (
            idle_seconds >= policy.dev_cache_min_age_days * 86400
        ):
            covered_parents.add(target)
            findings.append(
                Finding(
                    path=target,
                    tier=ActionTier.SAFE_JUNK,
                    action=ActionKind.TRASH,
                    rule="rebuildable_dev_cache",
                    reason=f"Rebuildable {label} ({format_bytes(size)})",
                    size_bytes=size,
                    fingerprint=make_fingerprint(
                        target, size, recent, rule="rebuildable_dev_cache", is_dir=target.is_dir()
                    ),
                )
            )

    # Older Playwright browser revisions are SAFE_JUNK; other browser-test caches are REVIEW.
    findings.extend(_scan_playwright_revisions(caches_dir / "ms-playwright", guard, warnings))
    browser_tool_caches = (
        (caches_dir / "ms-playwright-go", "Playwright Go browser cache"),
        (home / ".cache/puppeteer", "Puppeteer browser cache"),
        (home / ".cache/chrome-devtools-mcp", "Chrome DevTools MCP browser cache"),
    )
    for cache_path, label in browser_tool_caches:
        if not cache_path.exists() or guard.block_reason(cache_path) is not None:
            continue
        size = measure_path_size(cache_path)
        if size >= policy.browser_tool_review_min_bytes:
            recent = _recent_activity_mtime(cache_path)
            findings.append(
                Finding(
                    path=cache_path,
                    tier=ActionTier.REVIEW,
                    action=ActionKind.REVIEW_ONLY,
                    suggested_action=ActionKind.TRASH,
                    rule="browser_tool_cache",
                    reason=f"{label} ({format_bytes(size)}; re-downloads when tools run)",
                    size_bytes=size,
                    fingerprint=make_fingerprint(
                        cache_path, size, recent, rule="browser_tool_cache", is_dir=cache_path.is_dir()
                    ),
                )
            )

    # Advisory-only review for oversized app caches (>2 GB, e.g., Spotify/Chrome); clear inside app.
    excluded_oversized = {"ms-playwright", "ms-playwright-go", "pip", "Homebrew"}
    if caches_dir.is_dir():
        for entry in safe_iterdir(caches_dir, warnings):
            if (
                entry.name.startswith("com.apple.")
                or entry.name in excluded_oversized
                or entry in updater_paths
                or not entry.is_dir()
                or entry.is_symlink()
                or guard.block_reason(entry) is not None
            ):
                continue
            size = measure_path_size(entry)
            if size >= policy.oversized_app_cache_min_bytes:
                findings.append(
                    Finding(
                        path=entry,
                        tier=ActionTier.REVIEW,
                        action=ActionKind.REVIEW_ONLY,
                        suggested_action=ActionKind.REVIEW_ONLY,
                        rule="oversized_app_cache",
                        reason=f"Large app cache ({format_bytes(size)}); clear from inside the app's settings",
                        size_bytes=size,
                        fingerprint=make_fingerprint(
                            entry, size, 0.0, rule="oversized_app_cache", is_dir=True
                        ),
                    )
                )

    return findings


def scan_dead_launch_agents(
    home: Path,
    guard: SafetyGuard,
    warnings: List[str],
) -> List[Finding]:
    """Flag user LaunchAgents whose configured executable no longer exists on disk."""
    launch_dir = home / "Library/LaunchAgents"
    if not launch_dir.is_dir():
        return []

    findings: List[Finding] = []
    for plist_path in safe_iterdir(launch_dir, warnings):
        if plist_path.suffix != ".plist":
            continue
        if plist_path.name.startswith("com.apple.") or plist_path.name.startswith("com.macsweep."):
            continue
        if guard.block_reason(plist_path) is not None:
            continue
        try:
            with open(plist_path, "rb") as handle:
                data = plistlib.load(handle)
        except (OSError, plistlib.InvalidFileException, ExpatError, ValueError, TypeError) as exc:
            warnings.append(f"Could not parse LaunchAgent {plist_path.name}: {exc}")
            continue

        program = data.get("Program")
        if not program:
            args = data.get("ProgramArguments")
            if isinstance(args, list) and args and isinstance(args[0], str):
                program = args[0]

        if not isinstance(program, str) or not program.startswith("/") or Path(program).exists():
            continue

        label = data.get("Label")
        size = measure_path_size(plist_path)
        mtime = safe_mtime(plist_path)
        findings.append(
            Finding(
                path=plist_path,
                tier=ActionTier.REVIEW,
                action=ActionKind.REVIEW_ONLY,
                suggested_action=ActionKind.UNLOAD_AND_TRASH,
                launchd_label=str(label) if isinstance(label, str) and label else None,
                rule="dead_launch_agent",
                reason=f"LaunchAgent points to missing executable ({program})",
                size_bytes=size,
                fingerprint=make_fingerprint(plist_path, size, mtime, rule="dead_launch_agent", is_dir=False),
            )
        )
    return findings


def scan_loose_clutter(
    home: Path,
    guard: SafetyGuard,
    policy: Policy,
    now: float,
    warnings: List[str],
    installed_apps: Optional[Dict[str, AppRecord]] = None,
) -> List[Finding]:
    """Find stale logs/stray node_modules in Code and unorganized loose items in Home/Desktop."""
    findings: List[Finding] = []
    findings.extend(_scan_code_root_clutter(home, guard, policy, now, warnings))
    findings.extend(_scan_desktop_clutter(home, guard, policy, now, installed_apps or {}, warnings))
    findings.extend(_scan_home_loose_items(home, guard, installed_apps or {}, warnings))
    return findings


def _scan_code_root_clutter(
    home: Path,
    guard: SafetyGuard,
    policy: Policy,
    now: float,
    warnings: List[str],
) -> List[Finding]:
    code_dir = home / "Documents/Code"
    if not code_dir.is_dir():
        return []
    findings: List[Finding] = []
    for entry in safe_iterdir(code_dir, warnings):
        if entry.name.startswith("."):
            continue
        is_log = entry.is_file() and entry.suffix.lower() == ".log"
        is_stray_nm = entry.is_dir() and entry.name == "node_modules" and not (code_dir / "package.json").exists()
        if not is_log and not is_stray_nm:
            continue
        if guard.block_reason(entry, allow_code_root_loose=True) is not None:
            continue
        mtime = safe_mtime(entry)
        if is_log:
            if now - mtime >= policy.stale_log_min_age_days * 86400:
                size = measure_path_size(entry)
                findings.append(
                    Finding(
                        path=entry,
                        tier=ActionTier.SAFE_JUNK,
                        action=ActionKind.TRASH,
                        rule="stale_code_log",
                        reason=f"Loose log file in Documents/Code older than {policy.stale_log_min_age_days}d",
                        size_bytes=size,
                        fingerprint=make_fingerprint(entry, size, mtime, rule="stale_code_log", is_dir=False),
                    )
                )
        elif is_stray_nm:
            size = measure_path_size(entry)
            findings.append(
                Finding(
                    path=entry,
                    tier=ActionTier.REVIEW,
                    action=ActionKind.REVIEW_ONLY,
                    suggested_action=ActionKind.TRASH,
                    rule="stray_node_modules",
                    reason="Stray node_modules in Documents/Code with no package.json",
                    size_bytes=size,
                    fingerprint=make_fingerprint(entry, size, mtime, rule="stray_node_modules", is_dir=True),
                )
            )
    return findings


def _scan_desktop_clutter(
    home: Path,
    guard: SafetyGuard,
    policy: Policy,
    now: float,
    installed_apps: Dict[str, AppRecord],
    warnings: List[str],
) -> List[Finding]:
    desktop = home / "Desktop"
    if not desktop.is_dir():
        return []
    installed_bundle_names = {Path(rec.path).name.lower(): Path(rec.path) for rec in installed_apps.values()}
    findings: List[Finding] = []
    for entry in safe_iterdir(desktop, warnings):
        if entry.name.startswith(".") or guard.block_reason(entry) is not None:
            continue
        mtime = safe_mtime(entry)
        if entry.suffix == ".app" and entry.is_dir():
            match_path = installed_bundle_names.get(entry.name.lower())
            if match_path is not None and match_path != entry.resolve():
                size = measure_path_size(entry)
                findings.append(
                    Finding(
                        path=entry,
                        tier=ActionTier.REVIEW,
                        action=ActionKind.REVIEW_ONLY,
                        suggested_action=ActionKind.TRASH,
                        rule="duplicate_desktop_app",
                        reason=f"Duplicate of app already installed at {match_path.parent} ({format_bytes(size)})",
                        size_bytes=size,
                        fingerprint=make_fingerprint(entry, size, mtime, rule="duplicate_desktop_app", is_dir=True),
                    )
                )
        elif is_empty_dir(entry) and now - mtime >= policy.empty_dir_min_age_days * 86400:
            findings.append(
                Finding(
                    path=entry,
                    tier=ActionTier.REVIEW,
                    action=ActionKind.REVIEW_ONLY,
                    suggested_action=ActionKind.TRASH,
                    rule="empty_desktop_dir",
                    reason=f"Empty Desktop folder untouched for >{policy.empty_dir_min_age_days}d",
                    size_bytes=0,
                    fingerprint=make_fingerprint(entry, 0, mtime, rule="empty_desktop_dir", is_dir=True),
                )
            )
    return findings


def _is_empty_orphan_package_lock(entry: Path, home: Path) -> bool:
    if entry.name != "package-lock.json" or (home / "package.json").exists():
        return False
    try:
        data = json.loads(entry.read_text(encoding="utf-8"))
        return isinstance(data, dict) and data.get("packages") == {}
    except (OSError, ValueError, TypeError):
        return False


def _scan_home_loose_items(
    home: Path,
    guard: SafetyGuard,
    installed_apps: Dict[str, AppRecord],
    warnings: List[str],
) -> List[Finding]:
    installed_tokens = {
        normalize_token(rec.name) for rec in installed_apps.values() if rec.name
    } | {normalize_token(Path(rec.path).stem) for rec in installed_apps.values()}
    findings: List[Finding] = []
    for entry in safe_iterdir(home, warnings):
        if entry.name.startswith(".") or entry.name in STANDARD_HOME_ENTRIES:
            continue
        if guard.block_reason(entry) is not None:
            continue
        if entry.is_dir() and normalize_token(entry.name) in installed_tokens:
            continue
        size = measure_path_size(entry)
        mtime = safe_mtime(entry)
        if is_empty_dir(entry):
            findings.append(
                Finding(
                    path=entry,
                    tier=ActionTier.REVIEW,
                    action=ActionKind.REVIEW_ONLY,
                    suggested_action=ActionKind.TRASH,
                    rule="empty_home_dir",
                    reason="Empty stray folder in home directory",
                    size_bytes=0,
                    fingerprint=make_fingerprint(entry, 0, mtime, rule="empty_home_dir", is_dir=True),
                )
            )
        elif entry.is_file():
            if _is_empty_orphan_package_lock(entry, home):
                findings.append(
                    Finding(
                        path=entry,
                        tier=ActionTier.REVIEW,
                        action=ActionKind.REVIEW_ONLY,
                        suggested_action=ActionKind.TRASH,
                        rule="empty_home_lockfile",
                        reason="Empty package-lock.json in home directory with no package.json",
                        size_bytes=size,
                        fingerprint=make_fingerprint(entry, size, mtime, rule="empty_home_lockfile", is_dir=False),
                    )
                )
            else:
                findings.append(
                    Finding(
                        path=entry,
                        tier=ActionTier.REVIEW,
                        action=ActionKind.REVIEW_ONLY,
                        suggested_action=ActionKind.MOVE,
                        suggested_destination=home / "Documents/Archive" / entry.name,
                        rule="loose_home_file",
                        reason=f"Loose file in home directory ({format_bytes(size)})",
                        size_bytes=size,
                        fingerprint=make_fingerprint(entry, size, mtime, rule="loose_home_file", is_dir=False),
                    )
                )
        elif entry.is_dir():
            findings.append(
                Finding(
                    path=entry,
                    tier=ActionTier.REVIEW,
                    action=ActionKind.REVIEW_ONLY,
                    suggested_action=ActionKind.REVIEW_ONLY,
                    rule="loose_home_folder",
                    reason=f"Non-standard folder in home directory ({format_bytes(size)})",
                    size_bytes=size,
                    fingerprint=make_fingerprint(entry, size, mtime, rule="loose_home_folder", is_dir=True),
                )
            )
    return findings


def run_full_scan(
    home: Path,
    app_dirs: Sequence[Path],
    guard: SafetyGuard,
    policy: Policy,
    now: float,
    confirmed_removed_apps: Sequence[AppRecord] = (),
    running_procs_fn: RunningProcsFn = list_running_package_tools,
) -> Tuple[ScanReport, Dict[str, AppRecord]]:
    """Run all read-only scanners and return a deduplicated ScanReport + current app inventory."""
    warnings: List[str] = []
    installed_apps = scan_installed_apps(app_dirs, now, warnings)

    raw_findings: List[Finding] = []
    raw_findings.extend(find_removed_app_leftovers(confirmed_removed_apps, home, guard, installed_apps))
    raw_findings.extend(scan_downloads(home, installed_apps, guard, policy, now, warnings))
    raw_findings.extend(scan_caches(home, guard, policy, now, warnings, running_procs_fn=running_procs_fn))
    raw_findings.extend(scan_dead_launch_agents(home, guard, warnings))
    raw_findings.extend(find_known_app_orphans(installed_apps, home, guard))
    raw_findings.extend(scan_loose_clutter(home, guard, policy, now, warnings, installed_apps))

    seen_mutating: Set[Path] = set()
    seen_review: Set[Path] = set()
    deduped: List[Finding] = []

    priority = {ActionTier.SAFE_JUNK: 0, ActionTier.ORGANIZE: 1, ActionTier.REVIEW: 2}
    for item in sorted(raw_findings, key=lambda f: (priority.get(f.tier, 9), -f.size_bytes, str(f.path))):
        if item.tier in (ActionTier.SAFE_JUNK, ActionTier.ORGANIZE):
            if item.path in seen_mutating:
                continue
            seen_mutating.add(item.path)
            deduped.append(item)
        else:
            if item.path in seen_review:
                continue
            if any(f.path == item.path and f.tier == ActionTier.SAFE_JUNK for f in deduped):
                continue
            seen_review.add(item.path)
            deduped.append(item)

    report = ScanReport(
        findings=deduped,
        warnings=warnings,
        newly_removed_apps=list(confirmed_removed_apps),
    )
    return report, installed_apps
