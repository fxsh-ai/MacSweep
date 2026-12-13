"""macOS application inventory, uninstall detection, unused-app recommendations, and orphan scanning."""

from __future__ import annotations

import datetime
import plistlib
import re
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple
from xml.parsers.expat import ExpatError

from macsweep.models import ActionKind, ActionTier, AppRecord, Finding, Policy, format_bytes
from macsweep.safety import SafetyGuard, measure_path_size, safe_iterdir, safe_mtime
from macsweep.state import make_fingerprint

GENERIC_APP_TOKENS: Set[str] = {
    "app",
    "apple",
    "audio",
    "cloud",
    "code",
    "desktop",
    "helper",
    "installer",
    "mac",
    "macos",
    "music",
    "setup",
    "studio",
    "system",
    "uninstaller",
    "updater",
}

STANDARD_HOME_DIRS: Set[str] = {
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

# Verified signatures for third-party apps whose leftovers can be matched without false positives.
# Format: (label, whole_word_app_tokens, app_support_names, home_rel_paths)
KNOWN_APP_SIGNATURES: Tuple[Tuple[str, Tuple[str, ...], Tuple[str, ...], Tuple[str, ...]], ...] = (
    ("Zoom", ("zoom",), ("zoom.us", "ZoomUpdater"), ()),
    ("Visual Studio Code", ("visual studio code", "vscode"), ("Code",), (".vscode",)),
    ("Windsurf", ("windsurf",), ("Windsurf",), (".windsurf", ".codeium/windsurf/ws-browser")),
    ("Arc Browser", ("arc",), ("Arc",), ()),
    ("Brave Browser", ("brave",), ("BraveSoftware",), ()),
    ("Chromium", ("chromium",), ("Chromium",), ()),
    ("Vivaldi", ("vivaldi",), ("Vivaldi", "Vivaldi Snapshot"), ()),
    (
        "Microsoft Edge",
        ("microsoft edge",),
        ("Microsoft Edge", "Microsoft Edge Beta", "Microsoft Edge Canary", "Microsoft Edge Dev"),
        (),
    ),
    ("Firefox / Mozilla", ("firefox", "thunderbird"), ("Mozilla",), ()),
    ("GitHub Desktop", ("github desktop",), ("GitHub Desktop",), ()),
    ("Meta Quest Remote Desktop", ("meta quest",), ("Meta Quest Remote Desktop",), ()),
    ("Remio", ("remio",), ("Remio",), ()),
    ("Splashtop", ("splashtop",), ("Splashtop",), ()),
    ("Deskreen", ("deskreen",), ("deskreen-ce",), ()),
)

# Background/utility apps that run silently or via hotkeys so Spotlight LastUsedDate is unreliable.
BACKGROUND_UTILITY_KEYWORDS: Tuple[str, ...] = (
    "url handler",
    "cloudagent",
    "fan control",
    "mouse fix",
    "1password",
    "ollama",
    "macsweep",
    "fluidvoice",
    "superwhisper",
    "wispr",
    "mos",
    "gaze",
    "glance",
    "uninstaller",
)

DMG_NOISE_RE = re.compile(
    r"(?i)(?:[-_.\s]+(?:arm64|x86_64|x64|universal|darwin|macos|mac|osx|oss|setup|installer|desktop|nightly|beta))"
    r"|(?:[-_.\s]+v?\d+(?:\.\d+)*)"
    r"|(?:\s*\(\d+\))$"
)


def normalize_token(text: str) -> str:
    """Lowercase alphanumeric stem for installer-to-app comparison."""
    return re.sub(r"[^a-z0-9]+", "", text.lower())


def clean_installer_stem(filename: str) -> str:
    """Strip extension, version numbers, arch tags, and duplicate counters from an installer name."""
    stem = Path(filename).stem
    prev = None
    while prev != stem:
        prev = stem
        stem = DMG_NOISE_RE.sub("", stem).strip(" -_.")
    return stem


def read_app_bundle_info(app_path: Path, warnings: List[str]) -> Tuple[str, Optional[str]]:
    """Read display name and CFBundleIdentifier from a .app bundle without crashing on bad plists."""
    default_name = app_path.stem
    candidates = [
        app_path / "Contents" / "Info.plist",
        app_path / "WrappedBundle" / "Info.plist",
    ]
    plist_path = next((p for p in candidates if p.exists()), None)
    if plist_path is None:
        return default_name, None
    try:
        with open(plist_path, "rb") as handle:
            data = plistlib.load(handle)
    except (OSError, plistlib.InvalidFileException, ExpatError, ValueError, TypeError) as exc:
        warnings.append(f"Skipped unreadable Info.plist for {app_path.name}: {exc}")
        return default_name, None

    bundle_id = data.get("CFBundleIdentifier")
    name = data.get("CFBundleDisplayName") or data.get("CFBundleName") or default_name
    return str(name), str(bundle_id) if isinstance(bundle_id, str) and bundle_id else None


def scan_installed_apps(
    app_dirs: Sequence[Path],
    now: float,
    warnings: List[str],
) -> Dict[str, AppRecord]:
    """Scan standard application folders (depth 1 and 2) for installed .app bundles."""
    records: Dict[str, AppRecord] = {}
    for root in app_dirs:
        if not root.is_dir():
            continue
        for entry in safe_iterdir(root, warnings):
            if entry.suffix == ".app" and entry.is_dir():
                _add_app_record(entry, now, warnings, records)
            elif entry.is_dir() and not entry.is_symlink() and not entry.name.startswith("."):
                _scan_nested_apps(entry, now, warnings, records)
    return records


def _scan_nested_apps(
    folder: Path,
    now: float,
    warnings: List[str],
    records: Dict[str, AppRecord],
) -> None:
    try:
        children = sorted(folder.iterdir())
    except OSError:
        return
    for child in children:
        if child.suffix == ".app" and child.is_dir():
            _add_app_record(child, now, warnings, records)


def _add_app_record(
    app_path: Path,
    now: float,
    warnings: List[str],
    records: Dict[str, AppRecord],
) -> None:
    name, bundle_id = read_app_bundle_info(app_path, warnings)
    key = str(app_path.resolve())
    records[key] = AppRecord(name=name, path=key, bundle_id=bundle_id, last_seen=now)


def match_installer_to_app(
    filename: str,
    installed_apps: Dict[str, AppRecord],
) -> Optional[AppRecord]:
    """Return the matching installed AppRecord for an installer filename, or None."""
    cleaned = clean_installer_stem(filename)
    installer_norm = normalize_token(cleaned)
    if len(installer_norm) < 3:
        return None

    for record in installed_apps.values():
        path_stem_norm = normalize_token(Path(record.path).stem)
        name_norm = normalize_token(record.name)
        for app_norm in (path_stem_norm, name_norm):
            if not app_norm or len(app_norm) < 3:
                continue
            if installer_norm == app_norm:
                return record
            if len(installer_norm) >= 5 and app_norm.startswith(installer_norm):
                return record
            if len(app_norm) >= 5 and installer_norm.startswith(app_norm):
                tail = installer_norm[len(app_norm) :]
                if tail.isdigit() or tail == "app":
                    return record
    return None


def _matches_app_entry(
    entry_name: str,
    record: AppRecord,
    active_bundle_ids: Set[str],
    allow_group_container: bool = False,
) -> bool:
    """Match a Library entry against an app's bundle ID or exact normalized name."""
    lower = entry_name.lower()
    if record.bundle_id:
        bid = record.bundle_id.lower()
        if lower == bid:
            return True
        if allow_group_container and lower.endswith("." + bid):
            return True
        if lower.startswith(bid + ".") or lower.startswith(bid + "-"):
            for active_bid in active_bundle_ids:
                if active_bid == lower or lower.startswith(active_bid + ".") or active_bid.startswith(bid + "."):
                    return False
            return True

    app_norm = normalize_token(record.name)
    stem_norm = normalize_token(Path(record.path).stem)
    entry_norm = normalize_token(Path(entry_name).stem if entry_name.endswith(".plist") else entry_name)
    for token in (app_norm, stem_norm):
        if len(token) >= 4 and token not in GENERIC_APP_TOKENS and entry_norm == token:
            return True
    return False


def find_app_library_paths(
    record: AppRecord,
    home: Path,
    guard: SafetyGuard,
    active_bundle_ids: Optional[Set[str]] = None,
    active_app_tokens: Optional[Set[str]] = None,
) -> List[Tuple[Path, ActionKind, str]]:
    """Return user Library and matching non-standard home entries belonging to an app."""
    active = active_bundle_ids or set()
    active_tokens = active_app_tokens or set()
    scan_targets = (
        (home / "Library/Caches", ActionKind.TRASH, "cache", False),
        (home / "Library/Saved Application State", ActionKind.TRASH, "saved state", False),
        (home / "Library/Logs", ActionKind.TRASH, "logs", False),
        (home / "Library/Containers", ActionKind.TRASH, "sandbox container", False),
        (home / "Library/Group Containers", ActionKind.TRASH, "group container", True),
        (home / "Library/Application Support", ActionKind.TRASH, "app support", False),
        (home / "Library/Preferences", ActionKind.TRASH, "preferences", False),
        (home / "Library/LaunchAgents", ActionKind.UNLOAD_AND_TRASH, "launch agent", False),
    )
    matches: List[Tuple[Path, ActionKind, str]] = []
    seen: Set[Path] = set()
    for base_dir, action_kind, kind_label, is_group in scan_targets:
        if not base_dir.is_dir():
            continue
        try:
            children = sorted(base_dir.iterdir())
        except OSError:
            continue
        for entry in children:
            if not _matches_app_entry(entry.name, record, active, allow_group_container=is_group):
                continue
            # macOS containermanagerd locks top-level ~/Library/Containers/<bundle>; clean its Data/Library subdirs.
            if base_dir == home / "Library/Containers" and entry.is_dir():
                data_lib = entry / "Data/Library"
                if data_lib.is_dir():
                    for sub_name in ("Caches", "Application Support", "Logs", "WebKit", "HTTPStorages"):
                        sub = data_lib / sub_name
                        if sub.is_dir() and sub not in seen and guard.block_reason(sub) is None and measure_path_size(sub) > 0:
                            seen.add(sub)
                            matches.append((sub, ActionKind.TRASH, f"sandbox {sub_name.lower()}"))
                    continue
            if entry in seen or guard.block_reason(entry) is not None:
                continue
            seen.add(entry)
            matches.append((entry, action_kind, kind_label))

    # Also match non-standard top-level app data folders in ~ (e.g. ~/superwhisper).
    app_tokens = {
        tok
        for tok in (normalize_token(record.name), normalize_token(Path(record.path).stem))
        if len(tok) >= 4 and tok not in GENERIC_APP_TOKENS and tok not in active_tokens
    }
    if app_tokens and home.is_dir():
        try:
            home_children = sorted(home.iterdir())
        except OSError:
            home_children = []
        for entry in home_children:
            if (
                entry.name.startswith(".")
                or entry.name in STANDARD_HOME_DIRS
                or not entry.is_dir()
                or entry.is_symlink()
            ):
                continue
            if normalize_token(entry.name) not in app_tokens:
                continue
            if entry in seen or guard.block_reason(entry) is not None:
                continue
            seen.add(entry)
            matches.append((entry, ActionKind.TRASH, "home folder"))
    return matches


def find_removed_app_leftovers(
    removed_apps: Sequence[AppRecord],
    home: Path,
    guard: SafetyGuard,
    installed_apps: Optional[Dict[str, AppRecord]] = None,
) -> List[Finding]:
    """Locate Library and home leftovers for uninstalled apps and mark them SAFE_JUNK for auto-cleanup."""
    if not removed_apps:
        return []

    active_bundle_ids: Set[str] = {
        rec.bundle_id.lower() for rec in (installed_apps or {}).values() if rec.bundle_id
    }
    active_app_tokens: Set[str] = {
        normalize_token(rec.name) for rec in (installed_apps or {}).values() if rec.name
    } | {normalize_token(Path(rec.path).stem) for rec in (installed_apps or {}).values()}
    findings: List[Finding] = []
    seen_paths: Set[Path] = set()

    for record in removed_apps:
        if record.path.startswith("/System/") or (
            record.bundle_id and record.bundle_id.lower().startswith("com.apple.")
        ):
            continue
        for entry, action_kind, kind_label in find_app_library_paths(
            record, home, guard, active_bundle_ids, active_app_tokens
        ):
            if entry in seen_paths:
                continue
            seen_paths.add(entry)
            size = measure_path_size(entry)
            mtime = safe_mtime(entry)
            label = _read_launchd_label(entry) if action_kind == ActionKind.UNLOAD_AND_TRASH else None
            findings.append(
                Finding(
                    path=entry,
                    tier=ActionTier.SAFE_JUNK,
                    action=action_kind,
                    rule="removed_app_leftover",
                    reason=f"Leftover {kind_label} from deleted app {record.name}",
                    size_bytes=size,
                    launchd_label=label,
                    fingerprint=make_fingerprint(entry, size, mtime, rule="removed_app_leftover"),
                    urgent=True,
                )
            )
    return findings


def list_running_app_paths() -> Set[str]:
    """Return resolved .app bundle paths that currently have a running process."""
    try:
        proc = subprocess.run(["/bin/ps", "-axo", "comm"], capture_output=True, text=True, check=False, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return set()
    if proc.returncode != 0:
        return set()
    running: Set[str] = set()
    for line in proc.stdout.splitlines():
        idx = line.find(".app/")
        if idx != -1:
            running.add(str(Path(line[: idx + 4]).resolve()))
    return running


def _query_single_mdls_attr(app_paths: Sequence[Path], attr: str) -> List[Optional[float]]:
    """Batch-query one Spotlight date attribute via `mdls -raw` (1:1 positional match)."""
    if not app_paths:
        return []
    try:
        proc = subprocess.run(
            ["/usr/bin/mdls", "-raw", "-nullMarker", "NULL", "-name", attr] + [str(p) for p in app_paths],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return [None] * len(app_paths)
    if proc.returncode != 0:
        return [None] * len(app_paths)

    parts = proc.stdout.split("\x00")
    if len(parts) != len(app_paths):
        return [None] * len(app_paths)
    return [_parse_mdls_date(val.strip()) for val in parts]


def _parse_mdls_date(text: str) -> Optional[float]:
    if not text or text == "NULL":
        return None
    try:
        return datetime.datetime.strptime(text, "%Y-%m-%d %H:%M:%S %z").timestamp()
    except ValueError:
        return None


def _query_spotlight_dates(app_paths: Sequence[Path]) -> Dict[str, Tuple[Optional[float], Optional[float]]]:
    """Batch-query Spotlight LastUsedDate and DateAdded for app bundles."""
    if not app_paths:
        return {}
    last_used_list = _query_single_mdls_attr(app_paths, "kMDItemLastUsedDate")
    date_added_list = _query_single_mdls_attr(app_paths, "kMDItemDateAdded")
    return {
        str(path.resolve()): (lu, da)
        for path, lu, da in zip(app_paths, last_used_list, date_added_list)
    }


def _bundle_birth_time(path: Path) -> float:
    try:
        st = path.lstat()
        return float(getattr(st, "st_birthtime", st.st_mtime))
    except OSError:
        return 0.0


def scan_unused_apps(
    installed_apps: Dict[str, AppRecord],
    home: Path,
    guard: SafetyGuard,
    policy: Policy,
    now: float,
    running_apps: Optional[Set[str]] = None,
    spotlight_dates: Optional[Dict[str, Tuple[Optional[float], Optional[float]]]] = None,
) -> List[Finding]:
    """Recommend reviewing apps untouched for 90+ days, skipping system/running/utility apps."""
    running = running_apps if running_apps is not None else list_running_app_paths()
    candidates: List[AppRecord] = []
    for rec in installed_apps.values():
        if rec.path.startswith("/System/") or (rec.bundle_id and rec.bundle_id.lower().startswith("com.apple.")):
            continue
        if _is_web_app_shortcut(rec):
            continue
        if rec.path in running:
            continue
        lower_name = f"{rec.name} {Path(rec.path).stem}".lower()
        if any(kw in lower_name for kw in BACKGROUND_UTILITY_KEYWORDS):
            continue
        # Respect user's permanent keep list even for /Applications apps.
        if Path(rec.path).resolve() in guard.keep_paths:
            continue
        candidates.append(rec)

    if not candidates:
        return []

    dates = (
        spotlight_dates
        if spotlight_dates is not None
        else _query_spotlight_dates([Path(r.path) for r in candidates])
    )
    cutoff_days = policy.unused_app_min_days
    cutoff_sec = cutoff_days * 86400
    findings: List[Finding] = []

    for rec in candidates:
        app_path = Path(rec.path)
        last_used, date_added = dates.get(rec.path, (None, None))
        installed_ts = date_added or _bundle_birth_time(app_path)

        if last_used is not None:
            idle_sec = max(0.0, now - last_used)
            if idle_sec < cutoff_sec:
                continue
            idle_days = int(idle_sec // 86400)
            months = max(1, round(idle_days / 30))
            reason = f"Haven't opened {rec.name} in {months} month{'s' if months != 1 else ''} ({idle_days} days)"
        else:
            installed_age = max(0.0, now - installed_ts)
            if installed_age < cutoff_sec:
                continue
            age_days = int(installed_age // 86400)
            months = max(1, round(age_days / 30))
            reason = f"Never opened since installing {months} month{'s' if months != 1 else ''} ago"

        total_size = measure_path_size(app_path)
        for lib_path, _act, _lbl in find_app_library_paths(rec, home, guard):
            total_size += measure_path_size(lib_path)

        findings.append(
            Finding(
                path=app_path,
                tier=ActionTier.REVIEW,
                action=ActionKind.REVIEW_ONLY,
                suggested_action=ActionKind.TRASH,
                rule="unused_app",
                reason=f"{reason} ({format_bytes(total_size)} total)",
                size_bytes=total_size,
                fingerprint=make_fingerprint(app_path, total_size, 0.0, rule="unused_app", is_dir=True),
            )
        )
    return findings


def _is_web_app_shortcut(record: AppRecord) -> bool:
    """Return True for Chrome/Safari PWA shortcuts that do not own native desktop app data."""
    if not record.bundle_id:
        return False
    return record.bundle_id.startswith("com.google.Chrome.app.") or record.bundle_id.startswith(
        "com.apple.Safari.WebApp."
    )


def _whole_word_match(token: str, candidate: str) -> bool:
    return re.search(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", candidate) is not None


def _is_native_messaging_stub_only(candidate: Path) -> bool:
    """Return True if a browser App Support folder only holds NativeMessagingHosts extension manifests."""
    if not candidate.is_dir() or candidate.is_symlink():
        return False
    saw_nmh = False
    try:
        for entry in candidate.rglob("*"):
            rel_parts = entry.relative_to(candidate).parts
            if any(part.startswith(".") for part in rel_parts):
                continue
            if "NativeMessagingHosts" in rel_parts:
                saw_nmh = True
                continue
            if entry.is_file() or entry.is_symlink():
                return False
            # Allow intermediate container dir like "User Data" only if it only leads to NativeMessagingHosts.
            if entry.name not in ("User Data",):
                return False
    except OSError:
        return False
    return saw_nmh


def find_known_app_orphans(
    installed_apps: Dict[str, AppRecord],
    home: Path,
    guard: SafetyGuard,
) -> List[Finding]:
    """Flag verified App Support folders and dotfiles of uninstalled third-party apps as SAFE_JUNK."""
    native_apps = [rec for rec in installed_apps.values() if not _is_web_app_shortcut(rec)]
    installed_names = {record.name.lower() for record in native_apps} | {
        Path(record.path).stem.lower() for record in native_apps
    }
    findings: List[Finding] = []
    app_support_dir = home / "Library/Application Support"

    for label, app_tokens, support_names, home_rel_paths in KNOWN_APP_SIGNATURES:
        if any(
            _whole_word_match(tok, inst)
            for tok in app_tokens
            for inst in installed_names
        ):
            continue

        candidates: List[Path] = [app_support_dir / name for name in support_names]
        candidates.extend(home / rel for rel in home_rel_paths)

        for candidate in candidates:
            if not candidate.exists() or guard.block_reason(candidate) is not None:
                continue
            if _is_native_messaging_stub_only(candidate):
                continue
            size = measure_path_size(candidate)
            mtime = safe_mtime(candidate)
            findings.append(
                Finding(
                    path=candidate,
                    tier=ActionTier.SAFE_JUNK,
                    action=ActionKind.TRASH,
                    rule="orphaned_app_data",
                    reason=f"Leftover data from uninstalled app ({label})",
                    size_bytes=size,
                    fingerprint=make_fingerprint(candidate, size, mtime, rule="orphaned_app_data"),
                )
            )
    return findings


def find_newly_installed_apps(
    known_apps_raw: Dict[str, object],
    current_apps: Dict[str, AppRecord],
    now: float,
    recent_window_seconds: float = 120.0,
) -> List[AppRecord]:
    """Return non-system apps newly added (or just overwritten) compared to the saved snapshot."""
    if not known_apps_raw:
        return []

    known_bundle_ids: Set[str] = set()
    for info in known_apps_raw.values():
        if isinstance(info, dict) and info.get("bundle_id"):
            known_bundle_ids.add(str(info["bundle_id"]).lower())

    newly_installed: List[AppRecord] = []
    for path_str, rec in current_apps.items():
        if path_str.startswith("/System/") or (
            rec.bundle_id and rec.bundle_id.lower().startswith("com.apple.")
        ):
            continue

        known_info = known_apps_raw.get(path_str)
        if known_info is None:
            if rec.bundle_id and rec.bundle_id.lower() in known_bundle_ids:
                continue
            newly_installed.append(rec)
            continue

        if isinstance(known_info, dict):
            last_seen = float(known_info.get("last_seen", now))
            try:
                ctime = Path(path_str).lstat().st_ctime
            except OSError:
                continue
            if ctime > last_seen and 0.0 <= (now - ctime) <= recent_window_seconds:
                newly_installed.append(rec)

    return newly_installed


def _read_launchd_label(plist_path: Path) -> Optional[str]:
    try:
        with open(plist_path, "rb") as handle:
            data = plistlib.load(handle)
        label = data.get("Label")
        return str(label) if isinstance(label, str) and label else None
    except (OSError, plistlib.InvalidFileException, ExpatError, ValueError, TypeError):
        return None
