"""Downloads scanner: installers, duplicates, extracted archives, organization, and clutter."""

from __future__ import annotations

import re
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from macsweep.apps import match_installer_to_app
from macsweep.models import ActionKind, ActionTier, AppRecord, Finding, Policy, format_bytes
from macsweep.safety import SafetyGuard, is_empty_dir, measure_path_size, safe_iterdir, safe_mtime
from macsweep.state import make_fingerprint

DUP_PAREN_RE = re.compile(r"^(?P<base>.+?)\s+\(\d+\)(?P<ext>\.[^.]+)$")
DUP_SPACE_BEFORE_EXT_RE = re.compile(r"^(?P<base>.+?)\s+\d+(?P<ext>\.[^.]+)$")
DUP_TRAILING_NUM_RE = re.compile(r"^(?P<base>.+\.[^.\s]+)\s+\d+$")

IN_PROGRESS_EXTS: Set[str] = {".download", ".crdownload", ".part", ".tmp"}
INSTALLER_EXTS: Set[str] = {".dmg", ".pkg", ".vsix"}
MEDIA_EXTS: Set[str] = {".mp4", ".mov", ".mkv", ".webm", ".avi", ".m4v"}

ORGANIZE_CATEGORY_BY_EXT: Dict[str, str] = {
    ".mp4": "Videos",
    ".mov": "Videos",
    ".mkv": "Videos",
    ".webm": "Videos",
    ".avi": "Videos",
    ".m4v": "Videos",
    ".png": "Images",
    ".jpg": "Images",
    ".jpeg": "Images",
    ".heic": "Images",
    ".webp": "Images",
    ".gif": "Images",
    ".svg": "Images",
    ".pdf": "Documents",
    ".doc": "Documents",
    ".docx": "Documents",
    ".txt": "Documents",
    ".md": "Documents",
    ".rtf": "Documents",
    ".csv": "Documents",
    ".xlsx": "Documents",
    ".pptx": "Documents",
    ".pages": "Documents",
    ".mp3": "Audio",
    ".wav": "Audio",
    ".m4a": "Audio",
    ".flac": "Audio",
    ".aac": "Audio",
    ".zip": "Archives",
    ".tar": "Archives",
    ".gz": "Archives",
    ".tgz": "Archives",
    ".7z": "Archives",
    ".rar": "Archives",
    ".py": "Code",
    ".js": "Code",
    ".ts": "Code",
    ".json": "Code",
    ".sh": "Code",
}


def _effective_ext(name: str) -> str:
    """Return lowercase file extension, handling Finder trailing copy numbers like 'foo.vsix 2'."""
    trailing = DUP_TRAILING_NUM_RE.match(name)
    base = trailing.group("base") if trailing else name
    return Path(base).suffix.lower()


def _find_duplicate_base(name: str, sibling_sizes: Dict[str, int], size: int) -> Optional[str]:
    """Return matching sibling filename if this looks like a Finder/browser duplicate of equal size."""
    candidates: List[str] = []
    for pattern in (DUP_PAREN_RE, DUP_SPACE_BEFORE_EXT_RE):
        match = pattern.match(name)
        if match:
            candidates.append(match.group("base") + match.group("ext"))
    trailing = DUP_TRAILING_NUM_RE.match(name)
    if trailing:
        candidates.append(trailing.group("base"))

    for base_name in candidates:
        if base_name != name and base_name in sibling_sizes and sibling_sizes[base_name] == size:
            return base_name
    return None


def _inspect_zip_app_bundle(zip_path: Path) -> Optional[str]:
    """Read-only inspection: return inner .app name if zip top level contains a single .app bundle."""
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            top_levels = {
                parts[0]
                for name in zf.namelist()
                for parts in [name.split("/")]
                if parts[0] and parts[0] != "__MACOSX"
            }
    except (OSError, zipfile.BadZipFile, RuntimeError):
        return None
    app_entries = [name for name in top_levels if name.endswith(".app")]
    if len(top_levels) == 1 and len(app_entries) == 1:
        return app_entries[0]
    return None


def _classify_installer(
    entry: Path,
    sibling_sizes: Dict[str, int],
    installed_apps: Dict[str, AppRecord],
    policy: Policy,
    age_seconds: float,
    size: int,
    fp: str,
    inner_app_name: Optional[str] = None,
) -> Optional[Finding]:
    min_installed_age = policy.dmg_installed_min_age_hours * 3600
    dup_base = _find_duplicate_base(entry.name, sibling_sizes, size)
    if dup_base is not None and age_seconds >= min_installed_age:
        return Finding(
            path=entry,
            tier=ActionTier.SAFE_JUNK,
            action=ActionKind.TRASH,
            rule="duplicate_installer",
            reason=f"Duplicate installer copy of {dup_base}",
            size_bytes=size,
            fingerprint=fp,
        )

    matched_app = match_installer_to_app(entry.name, installed_apps)
    if matched_app is None and inner_app_name:
        matched_app = match_installer_to_app(inner_app_name, installed_apps)

    if matched_app is not None and age_seconds >= min_installed_age:
        return Finding(
            path=entry,
            tier=ActionTier.SAFE_JUNK,
            action=ActionKind.TRASH,
            rule="installed_app_installer",
            reason=f"Installer for already-installed app ({matched_app.name})",
            size_bytes=size,
            fingerprint=fp,
        )

    if age_seconds >= policy.dmg_stale_min_age_days * 86400:
        return Finding(
            path=entry,
            tier=ActionTier.SAFE_JUNK,
            action=ActionKind.TRASH,
            rule="stale_installer",
            reason=f"Unused installer older than {policy.dmg_stale_min_age_days}d",
            size_bytes=size,
            fingerprint=fp,
        )
    return None


def _scan_organized_subfolders(
    downloads: Path,
    guard: SafetyGuard,
    policy: Policy,
    now: float,
    warnings: List[str],
) -> List[Finding]:
    findings: List[Finding] = []
    videos_dir = downloads / "Videos"
    if videos_dir.is_dir() and not videos_dir.is_symlink():
        for entry in safe_iterdir(videos_dir, warnings):
            if not entry.is_file() or entry.suffix.lower() not in MEDIA_EXTS:
                continue
            if guard.block_reason(entry) is not None:
                continue
            mtime = safe_mtime(entry)
            size = measure_path_size(entry)
            if size >= policy.large_media_min_bytes and (now - mtime) >= policy.large_media_min_age_days * 86400:
                findings.append(
                    Finding(
                        path=entry,
                        tier=ActionTier.REVIEW,
                        action=ActionKind.REVIEW_ONLY,
                        suggested_action=ActionKind.TRASH,
                        rule="large_downloads_media",
                        reason=f"Large video in Downloads/Videos ({format_bytes(size)}, >{policy.large_media_min_age_days}d old)",
                        size_bytes=size,
                        fingerprint=make_fingerprint(entry, size, mtime, rule="large_downloads_media"),
                    )
                )

    images_dir = downloads / "Images"
    if images_dir.is_dir() and not images_dir.is_symlink():
        findings.extend(_scan_heic_jpeg_pairs(images_dir, guard, warnings))
    return findings


def _scan_heic_jpeg_pairs(directory: Path, guard: SafetyGuard, warnings: List[str]) -> List[Finding]:
    entries = safe_iterdir(directory, warnings)
    heic_stems = {e.stem.lower() for e in entries if e.is_file() and e.suffix.lower() == ".heic"}
    findings: List[Finding] = []
    for entry in entries:
        if not entry.is_file() or entry.suffix.lower() not in (".jpg", ".jpeg"):
            continue
        if entry.stem.lower() not in heic_stems or guard.block_reason(entry) is not None:
            continue
        size = measure_path_size(entry)
        mtime = safe_mtime(entry)
        findings.append(
            Finding(
                path=entry,
                tier=ActionTier.REVIEW,
                action=ActionKind.REVIEW_ONLY,
                suggested_action=ActionKind.TRASH,
                rule="duplicate_heic_jpeg",
                reason=f"JPEG copy alongside matching {entry.stem}.HEIC",
                size_bytes=size,
                fingerprint=make_fingerprint(entry, size, mtime, rule="duplicate_heic_jpeg"),
            )
        )
    return findings


def _classify_downloads_dir_entry(
    entry: Path,
    entry_names: Set[str],
    policy: Policy,
    age_seconds: float,
    mtime: float,
) -> Optional[Finding]:
    if entry.suffix == ".app":
        if age_seconds >= policy.loose_downloads_app_min_age_days * 86400:
            size = measure_path_size(entry)
            return Finding(
                path=entry,
                tier=ActionTier.REVIEW,
                action=ActionKind.REVIEW_ONLY,
                suggested_action=ActionKind.TRASH,
                rule="loose_downloads_app",
                reason=f"App bundle sitting in Downloads for >{policy.loose_downloads_app_min_age_days}d ({format_bytes(size)})",
                size_bytes=size,
                fingerprint=make_fingerprint(entry, size, mtime, rule="loose_downloads_app", is_dir=True),
            )
        return None

    if is_empty_dir(entry) and age_seconds >= policy.empty_dir_min_age_days * 86400:
        return Finding(
            path=entry,
            tier=ActionTier.SAFE_JUNK,
            action=ActionKind.TRASH,
            rule="empty_downloads_dir",
            reason=f"Empty folder in Downloads untouched for >{policy.empty_dir_min_age_days}d",
            size_bytes=0,
            fingerprint=make_fingerprint(entry, 0, mtime, rule="empty_downloads_dir", is_dir=True),
        )

    if entry.name.endswith("_files") and age_seconds >= policy.orphan_web_files_min_age_days * 86400:
        stem = entry.name[: -len("_files")]
        if f"{stem}.html" not in entry_names and f"{stem}.htm" not in entry_names:
            size = measure_path_size(entry)
            return Finding(
                path=entry,
                tier=ActionTier.REVIEW,
                action=ActionKind.REVIEW_ONLY,
                suggested_action=ActionKind.TRASH,
                rule="orphan_saved_webpage_files",
                reason=f"Saved webpage assets folder with no matching .html ({format_bytes(size)})",
                size_bytes=size,
                fingerprint=make_fingerprint(
                    entry, size, mtime, rule="orphan_saved_webpage_files", is_dir=True
                ),
            )
    return None


def scan_downloads(
    home: Path,
    installed_apps: Dict[str, AppRecord],
    guard: SafetyGuard,
    policy: Policy,
    now: float,
    warnings: List[str],
) -> List[Finding]:
    """Classify Downloads installers, duplicates, extracted archives, and organize targets."""
    downloads = home / "Downloads"
    if not downloads.is_dir():
        return []

    findings: List[Finding] = []
    entries = safe_iterdir(downloads, warnings)
    entry_names = {entry.name for entry in entries}
    sibling_sizes = {
        entry.name: measure_path_size(entry)
        for entry in entries
        if entry.is_file() and not entry.is_symlink()
    }
    category_dirs = set(ORGANIZE_CATEGORY_BY_EXT.values())

    for entry in entries:
        if entry.name.startswith(".") or entry.name in category_dirs:
            continue
        if guard.block_reason(entry) is not None:
            continue

        mtime = safe_mtime(entry)
        age_seconds = max(0.0, now - mtime)

        if entry.is_symlink() and not entry.exists():
            findings.append(
                Finding(
                    path=entry,
                    tier=ActionTier.SAFE_JUNK,
                    action=ActionKind.TRASH,
                    rule="broken_symlink",
                    reason="Broken symlink in Downloads",
                    size_bytes=0,
                    fingerprint=make_fingerprint(entry, 0, mtime, rule="broken_symlink", is_dir=False),
                )
            )
            continue

        if entry.is_dir():
            dir_finding = _classify_downloads_dir_entry(entry, entry_names, policy, age_seconds, mtime)
            if dir_finding is not None:
                findings.append(dir_finding)
            continue

        ext = _effective_ext(entry.name)
        if ext in IN_PROGRESS_EXTS:
            continue

        size = sibling_sizes.get(entry.name, 0)
        fp = make_fingerprint(entry, size, mtime, rule="downloads_file", is_dir=False)

        # Check equal-size duplicate file copies (including Finder-style "foo.vsix 2") before ext checks.
        dup_base = _find_duplicate_base(entry.name, sibling_sizes, size)
        if dup_base is not None and age_seconds >= policy.dmg_installed_min_age_hours * 3600:
            findings.append(
                Finding(
                    path=entry,
                    tier=ActionTier.SAFE_JUNK,
                    action=ActionKind.TRASH,
                    rule="duplicate_download",
                    reason=f"Equal-size duplicate copy of {dup_base}",
                    size_bytes=size,
                    fingerprint=fp,
                )
            )
            continue

        if ext in INSTALLER_EXTS:
            inst_finding = _classify_installer(
                entry, sibling_sizes, installed_apps, policy, age_seconds, size, fp
            )
            if inst_finding is not None:
                findings.append(inst_finding)
            continue

        if ext == ".zip":
            extracted_dir = downloads / entry.stem
            if (
                extracted_dir.is_dir()
                and not is_empty_dir(extracted_dir)
                and age_seconds >= policy.extracted_zip_min_age_days * 86400
            ):
                findings.append(
                    Finding(
                        path=entry,
                        tier=ActionTier.SAFE_JUNK,
                        action=ActionKind.TRASH,
                        rule="extracted_zip",
                        reason=f"Already extracted into {extracted_dir.name}/ (>{policy.extracted_zip_min_age_days}d old)",
                        size_bytes=size,
                        fingerprint=fp,
                    )
                )
                continue

            inner_app = _inspect_zip_app_bundle(entry)
            if inner_app is not None:
                zip_inst = _classify_installer(
                    entry,
                    sibling_sizes,
                    installed_apps,
                    policy,
                    age_seconds,
                    size,
                    fp,
                    inner_app_name=inner_app,
                )
                if zip_inst is not None:
                    findings.append(zip_inst)
                continue

        category = ORGANIZE_CATEGORY_BY_EXT.get(ext)
        will_organize = bool(category and age_seconds >= policy.organize_min_age_days * 86400)
        if will_organize and category:
            findings.append(
                Finding(
                    path=entry,
                    tier=ActionTier.ORGANIZE,
                    action=ActionKind.MOVE,
                    destination=downloads / category / entry.name,
                    rule="organize_downloads",
                    reason=f"Sort {category.lower()} file older than {policy.organize_min_age_days}d into Downloads/{category}",
                    size_bytes=size,
                    fingerprint=fp,
                )
            )

        # Avoid emitting a pre-move REVIEW item when ORGANIZE will relocate the file in this run.
        if (
            not will_organize
            and ext in MEDIA_EXTS
            and size >= policy.large_media_min_bytes
            and age_seconds >= policy.large_media_min_age_days * 86400
        ):
            findings.append(
                Finding(
                    path=entry,
                    tier=ActionTier.REVIEW,
                    action=ActionKind.REVIEW_ONLY,
                    suggested_action=ActionKind.TRASH,
                    rule="large_downloads_media",
                    reason=f"Large downloaded video ({format_bytes(size)}, >{policy.large_media_min_age_days}d old)",
                    size_bytes=size,
                    fingerprint=fp,
                )
            )

    findings.extend(_scan_organized_subfolders(downloads, guard, policy, now, warnings))
    return findings
