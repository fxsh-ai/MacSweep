"""Smart Scan modules: SHA-256 duplicate finder, large/old files, stale logs, and startup agents."""

from __future__ import annotations

import hashlib
import os
import plistlib
from pathlib import Path
from typing import Dict, List, Set, Tuple
from xml.parsers.expat import ExpatError

from macsweep.models import ActionKind, ActionTier, Finding, Policy, format_bytes
from macsweep.safety import SafetyGuard, measure_path_size, safe_iterdir, safe_mtime
from macsweep.state import make_fingerprint

SKIP_WALK_DIRS: Set[str] = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".Trash",
    "Code",
    "Library",
}

SKIP_BUNDLE_SUFFIXES: Tuple[str, ...] = (".app", ".imovielibrary", ".photoslibrary", ".bundle", ".framework")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _iter_user_content_files(
    roots: Tuple[Path, ...],
    guard: SafetyGuard,
    warnings: List[str],
    max_depth: int = 4,
) -> List[Tuple[Path, int, float]]:
    """Walk user document folders safely, skipping git repos, bundles, and protected paths."""
    collected: List[Tuple[Path, int, float]] = []
    for root in roots:
        if not root.is_dir() or root.is_symlink():
            continue
        base_depth = len(root.parts)
        try:
            # Check top-level readability first so TCC PermissionError becomes one clean warning.
            _ = list(root.iterdir())
        except PermissionError:
            warnings.append(
                f"Permission denied scanning {root} (grant macOS privacy access if running in background)"
            )
            continue
        except OSError as exc:
            warnings.append(f"Could not read {root}: {exc}")
            continue

        for current_str, dirs, files in os.walk(root, followlinks=False):
            current = Path(current_str)
            depth = len(current.parts) - base_depth
            if depth >= max_depth:
                dirs[:] = []
            else:
                dirs[:] = [
                    d
                    for d in sorted(dirs)
                    if not d.startswith(".")
                    and d not in SKIP_WALK_DIRS
                    and not d.lower().endswith(SKIP_BUNDLE_SUFFIXES)
                    and not (current / d / ".git").exists()
                ]
            for fname in sorted(files):
                if fname.startswith("."):
                    continue
                fpath = current / fname
                if fpath.is_symlink() or guard.block_reason(fpath) is not None:
                    continue
                try:
                    st = fpath.lstat()
                except OSError:
                    continue
                collected.append((fpath, st.st_size, st.st_mtime))
    return collected


def scan_exact_duplicates(
    home: Path,
    guard: SafetyGuard,
    policy: Policy,
    warnings: List[str],
) -> List[Finding]:
    """Find byte-for-byte identical files (>=1 MB) across Downloads, Documents, and Desktop."""
    roots = (home / "Downloads", home / "Documents", home / "Desktop")
    files = _iter_user_content_files(roots, guard, warnings)

    by_size: Dict[int, List[Tuple[Path, float]]] = {}
    for path, size, mtime in files:
        if size >= policy.duplicate_min_bytes:
            by_size.setdefault(size, []).append((path, mtime))

    findings: List[Finding] = []
    for size, candidates in by_size.items():
        if len(candidates) < 2:
            continue
        by_hash: Dict[str, List[Tuple[Path, float]]] = {}
        for path, mtime in candidates:
            try:
                digest = _sha256_file(path)
            except OSError:
                continue
            by_hash.setdefault(digest, []).append((path, mtime))

        for group in by_hash.values():
            if len(group) < 2:
                continue
            # Keep the oldest copy (or shortest path on tie) and flag extra identical copies.
            group.sort(key=lambda item: (item[1], len(str(item[0])), str(item[0])))
            original_path = group[0][0]
            for dup_path, dup_mtime in group[1:]:
                findings.append(
                    Finding(
                        path=dup_path,
                        tier=ActionTier.REVIEW,
                        action=ActionKind.REVIEW_ONLY,
                        suggested_action=ActionKind.TRASH,
                        rule="exact_duplicate_file",
                        reason=f"Exact byte-for-byte duplicate of {original_path.name} ({format_bytes(size)})",
                        size_bytes=size,
                        fingerprint=make_fingerprint(
                            dup_path, size, dup_mtime, rule="exact_duplicate_file", is_dir=False
                        ),
                    )
                )
    return findings


def scan_large_old_files(
    home: Path,
    guard: SafetyGuard,
    policy: Policy,
    now: float,
    warnings: List[str],
) -> List[Finding]:
    """Surface large neglected files (>=100 MB, >=30d old) in Downloads, Documents, and Desktop."""
    roots = (home / "Downloads", home / "Documents", home / "Desktop")
    files = _iter_user_content_files(roots, guard, warnings)
    min_age = policy.large_old_min_age_days * 86400
    findings: List[Finding] = []

    for path, size, mtime in files:
        if size < policy.large_old_min_bytes:
            continue
        age_seconds = max(0.0, now - mtime)
        if age_seconds < min_age:
            continue
        age_days = int(age_seconds // 86400)
        findings.append(
            Finding(
                path=path,
                tier=ActionTier.REVIEW,
                action=ActionKind.REVIEW_ONLY,
                suggested_action=ActionKind.TRASH,
                rule="large_old_file",
                reason=f"Large file ({format_bytes(size)}) untouched for {age_days} days",
                size_bytes=size,
                fingerprint=make_fingerprint(path, size, mtime, rule="large_old_file", is_dir=False),
            )
        )
    return findings


def scan_stale_logs(
    home: Path,
    guard: SafetyGuard,
    policy: Policy,
    now: float,
    warnings: List[str],
) -> List[Finding]:
    """Identify stale user crash reports and diagnostic logs (>30d old) as SAFE_JUNK."""
    logs_dir = home / "Library/Logs"
    if not logs_dir.is_dir():
        return []
    cutoff = policy.stale_diagnostic_min_age_days * 86400
    findings: List[Finding] = []

    diag_dir = logs_dir / "DiagnosticReports"
    if diag_dir.is_dir():
        for entry in safe_iterdir(diag_dir, warnings):
            if not entry.is_file() or entry.name.startswith(".") or guard.block_reason(entry) is not None:
                continue
            mtime = safe_mtime(entry)
            if now - mtime >= cutoff:
                size = measure_path_size(entry)
                if size > 0:
                    findings.append(
                        Finding(
                            path=entry,
                            tier=ActionTier.SAFE_JUNK,
                            action=ActionKind.TRASH,
                            rule="stale_crash_report",
                            reason=f"Old crash report untouched for >{policy.stale_diagnostic_min_age_days}d",
                            size_bytes=size,
                            fingerprint=make_fingerprint(entry, size, mtime, rule="stale_crash_report", is_dir=False),
                        )
                    )
    return findings


def list_startup_agents(home: Path) -> List[Dict[str, object]]:
    """List user LaunchAgents (excluding Apple and MacSweep) with live/dead target status."""
    launch_dir = home / "Library/LaunchAgents"
    if not launch_dir.is_dir():
        return []
    agents: List[Dict[str, object]] = []
    try:
        entries = sorted(launch_dir.glob("*.plist"))
    except OSError:
        return []

    for plist_path in entries:
        if plist_path.name.startswith("com.apple.") or plist_path.name.startswith("com.macsweep."):
            continue
        label = plist_path.stem
        program = ""
        target_exists = True
        try:
            with open(plist_path, "rb") as handle:
                data = plistlib.load(handle)
            if isinstance(data.get("Label"), str) and data["Label"]:
                label = data["Label"]
            prog = data.get("Program")
            if not prog:
                args = data.get("ProgramArguments")
                if isinstance(args, list) and args and isinstance(args[0], str):
                    prog = args[0]
            if isinstance(prog, str) and prog.startswith("/"):
                program = prog
                target_exists = Path(prog).exists()
        except (OSError, plistlib.InvalidFileException, ExpatError, ValueError, TypeError):
            program = "(unreadable plist)"
            target_exists = False

        agents.append(
            {
                "path": str(plist_path),
                "name": plist_path.name,
                "label": label,
                "program": program,
                "target_exists": target_exists,
            }
        )
    return agents
