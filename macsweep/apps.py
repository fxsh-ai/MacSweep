"""macOS application inventory, uninstall detection, and orphan scanning."""

from __future__ import annotations

import plistlib
import re
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple
from xml.parsers.expat import ExpatError

from macsweep.models import ActionKind, ActionTier, AppRecord, Finding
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
            # Allow installer stem prefixing app name (e.g., "Fluid" -> "FluidVoice", "Stacher" -> "Stacher7")
            if len(installer_norm) >= 5 and app_norm.startswith(installer_norm):
                return record
            # Allow trailing digits/app suffix on installer (e.g., "MacMouseFixApp" -> "MacMouseFix"),
            # but reject distinct sibling products like "Notion Calendar" vs "Notion".
            if len(app_norm) >= 5 and installer_norm.startswith(app_norm):
                tail = installer_norm[len(app_norm) :]
                if tail.isdigit() or tail == "app":
                    return record
    return None


def _matches_removed_app(
    entry_name: str,
    record: AppRecord,
    active_bundle_ids: Set[str],
) -> bool:
    """Match a Library entry against a confirmed-removed app while avoiding sibling bundle IDs."""
    lower = entry_name.lower()
    if record.bundle_id:
        bid = record.bundle_id.lower()
        if lower == bid:
            return True
        if lower.startswith(bid + ".") or lower.startswith(bid + "-"):
            # Do not match if a currently installed sibling app owns this prefix or entry.
            for active_bid in active_bundle_ids:
                if active_bid == lower or lower.startswith(active_bid + ".") or active_bid.startswith(bid + "."):
                    return False
            return True

    app_norm = normalize_token(record.name)
    entry_norm = normalize_token(Path(entry_name).stem if entry_name.endswith(".plist") else entry_name)
    if len(app_norm) >= 4 and app_norm not in GENERIC_APP_TOKENS and entry_norm == app_norm:
        return True
    return False


def find_removed_app_leftovers(
    removed_apps: Sequence[AppRecord],
    home: Path,
    guard: SafetyGuard,
    installed_apps: Optional[Dict[str, AppRecord]] = None,
) -> List[Finding]:
    """Locate Library leftovers for non-system apps recently confirmed uninstalled."""
    if not removed_apps:
        return []

    active_bundle_ids: Set[str] = {
        rec.bundle_id.lower() for rec in (installed_apps or {}).values() if rec.bundle_id
    }
    findings: List[Finding] = []
    seen_paths: Set[Path] = set()
    scan_targets = (
        (home / "Library/Caches", ActionTier.SAFE_JUNK, ActionKind.TRASH, "cache"),
        (home / "Library/Saved Application State", ActionTier.SAFE_JUNK, ActionKind.TRASH, "saved state"),
        (home / "Library/Logs", ActionTier.SAFE_JUNK, ActionKind.TRASH, "logs"),
        (home / "Library/Application Support", ActionTier.REVIEW, ActionKind.TRASH, "app support"),
        (home / "Library/Preferences", ActionTier.REVIEW, ActionKind.TRASH, "preferences"),
        (home / "Library/LaunchAgents", ActionTier.REVIEW, ActionKind.UNLOAD_AND_TRASH, "launch agent"),
    )

    for record in removed_apps:
        if record.path.startswith("/System/") or (
            record.bundle_id and record.bundle_id.lower().startswith("com.apple.")
        ):
            continue
        for base_dir, tier, action_kind, kind_label in scan_targets:
            if not base_dir.is_dir():
                continue
            try:
                children = sorted(base_dir.iterdir())
            except OSError:
                continue
            for entry in children:
                if entry in seen_paths or not _matches_removed_app(entry.name, record, active_bundle_ids):
                    continue
                if guard.block_reason(entry) is not None:
                    continue
                seen_paths.add(entry)
                size = measure_path_size(entry)
                mtime = safe_mtime(entry)
                label = _read_launchd_label(entry) if action_kind == ActionKind.UNLOAD_AND_TRASH else None
                findings.append(
                    Finding(
                        path=entry,
                        tier=tier,
                        action=action_kind if tier == ActionTier.SAFE_JUNK else ActionKind.REVIEW_ONLY,
                        suggested_action=action_kind if tier == ActionTier.REVIEW else None,
                        rule="removed_app_leftover",
                        reason=f"Leftover {kind_label} from uninstalled app {record.name}",
                        size_bytes=size,
                        launchd_label=label,
                        fingerprint=make_fingerprint(entry, size, mtime, rule="removed_app_leftover"),
                        urgent=True,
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


def find_known_app_orphans(
    installed_apps: Dict[str, AppRecord],
    home: Path,
    guard: SafetyGuard,
) -> List[Finding]:
    """Flag verified App Support folders and dotfiles belonging to uninstalled third-party apps."""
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
            size = measure_path_size(candidate)
            mtime = safe_mtime(candidate)
            findings.append(
                Finding(
                    path=candidate,
                    tier=ActionTier.REVIEW,
                    action=ActionKind.REVIEW_ONLY,
                    suggested_action=ActionKind.TRASH,
                    rule="orphaned_app_data",
                    reason=f"App data for uninstalled app ({label})",
                    size_bytes=size,
                    fingerprint=make_fingerprint(candidate, size, mtime, rule="orphaned_app_data"),
                )
            )
    return findings


def _read_launchd_label(plist_path: Path) -> Optional[str]:
    try:
        with open(plist_path, "rb") as handle:
            data = plistlib.load(handle)
        label = data.get("Label")
        return str(label) if isinstance(label, str) and label else None
    except (OSError, plistlib.InvalidFileException, ExpatError, ValueError, TypeError):
        return None
