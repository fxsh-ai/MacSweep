"""Reversible execution engine: quarantine-first removals, Trash graduation, moves, and undo."""

from __future__ import annotations

import os
import shutil
import subprocess
import time
import uuid
from pathlib import Path
from typing import Callable, List, Optional, Sequence, Tuple

from macsweep.models import ActionKind, Finding, JournalEntry
from macsweep.safety import SafetyGuard, safe_mtime
from macsweep.state import StateStore

CODE_ROOT_LOOSE_RULES = frozenset({"stale_code_log", "stray_node_modules"})

TrashFn = Callable[[Path], Tuple[bool, Optional[str]]]
BootoutFn = Callable[[Path, Optional[str]], None]


def macos_trash_strict(path: Path) -> Tuple[bool, Optional[str]]:
    """Move path to macOS Trash via /usr/bin/trash -s and verify it actually disappeared."""
    try:
        proc = subprocess.run(
            ["/usr/bin/trash", "-s", str(path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"trash exited {proc.returncode}").strip()
        return False, err

    if path.exists() or path.is_symlink():
        return False, "source still exists after /usr/bin/trash -s"
    return True, None


def macos_bootout_launch_agent(plist_path: Path, _label: Optional[str]) -> None:
    """Unload a user LaunchAgent via launchctl before moving it (best-effort)."""
    domain = f"gui/{os.getuid()}"
    try:
        subprocess.run(
            ["/bin/launchctl", "bootout", domain, str(plist_path)],
            capture_output=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def resolve_non_colliding_dest(dest: Path) -> Path:
    """Append ' (1)', ' (2)', etc. if destination already exists so nothing is overwritten."""
    if not dest.exists() and not dest.is_symlink():
        return dest
    stem = dest.stem
    suffix = dest.suffix
    parent = dest.parent
    counter = 1
    while True:
        candidate = parent / f"{stem} ({counter}){suffix}"
        if not candidate.exists() and not candidate.is_symlink():
            return candidate
        counter += 1


def _make_entry(
    run_id: str,
    ts: float,
    finding: Finding,
    status: str,
    dest: Optional[Path] = None,
    error: Optional[str] = None,
) -> JournalEntry:
    return JournalEntry(
        run_id=run_id,
        timestamp=ts,
        action=finding.action.value,
        src=str(finding.path),
        dest=str(dest) if dest is not None else None,
        rule=finding.rule,
        reason=finding.reason,
        size_bytes=finding.size_bytes,
        status=status,
        error=error,
    )


def _quarantine_move(path: Path, quarantine_run_dir: Path) -> Tuple[bool, Optional[Path], Optional[str]]:
    """Move path into macsweep's readable quarantine folder so undo never depends on ~/.Trash."""
    try:
        quarantine_run_dir.mkdir(parents=True, exist_ok=True)
        dest = resolve_non_colliding_dest(quarantine_run_dir / path.name)
        shutil.move(str(path), str(dest))
        return True, dest, None
    except OSError as exc:
        return False, None, str(exc)


def apply_findings(
    findings: Sequence[Finding],
    guard: SafetyGuard,
    store: StateStore,
    home: Path,
    dry_run: bool = True,
    now: Optional[float] = None,
    run_id: Optional[str] = None,
    bootout_fn: BootoutFn = macos_bootout_launch_agent,
) -> List[JournalEntry]:
    """Execute reversible quarantine or move actions for findings with defense-in-depth guards."""
    ts = now if now is not None else time.time()
    effective_run_id = run_id or uuid.uuid4().hex[:12]
    quarantine_run_dir = store.quarantine_dir / effective_run_id
    entries: List[JournalEntry] = []

    for finding in findings:
        if finding.action == ActionKind.REVIEW_ONLY:
            continue

        allow_code_loose = finding.rule in CODE_ROOT_LOOSE_RULES
        blocked = guard.block_reason(finding.path, allow_code_root_loose=allow_code_loose)
        if blocked is not None:
            entries.append(_make_entry(effective_run_id, ts, finding, "blocked", finding.destination, blocked))
            continue

        if not finding.path.exists() and not finding.path.is_symlink():
            entries.append(
                _make_entry(
                    effective_run_id, ts, finding, "skipped", finding.destination, "source no longer exists"
                )
            )
            continue

        if dry_run:
            preview_dest = (
                quarantine_run_dir / finding.path.name
                if finding.action in (ActionKind.TRASH, ActionKind.UNLOAD_AND_TRASH)
                else finding.destination
            )
            entries.append(_make_entry(effective_run_id, ts, finding, "dry_run", preview_dest))
            continue

        if finding.action in (ActionKind.TRASH, ActionKind.UNLOAD_AND_TRASH):
            if finding.action == ActionKind.UNLOAD_AND_TRASH:
                bootout_fn(finding.path, finding.launchd_label)
            ok, q_dest, err = _quarantine_move(finding.path, quarantine_run_dir)
            entries.append(
                _make_entry(effective_run_id, ts, finding, "applied" if ok else "failed", q_dest, err)
            )
        elif finding.action == ActionKind.MOVE:
            entries.append(_apply_move(effective_run_id, ts, finding, guard))

    if not dry_run:
        store.append_journal(entries)
    return entries


def _apply_move(run_id: str, ts: float, finding: Finding, guard: SafetyGuard) -> JournalEntry:
    if finding.destination is None:
        return _make_entry(run_id, ts, finding, "failed", None, "missing destination path")
    if not guard.is_safe_destination(finding.destination):
        return _make_entry(run_id, ts, finding, "blocked", finding.destination, "unsafe destination path")
    try:
        finding.destination.parent.mkdir(parents=True, exist_ok=True)
        final_dest = resolve_non_colliding_dest(finding.destination)
        shutil.move(str(finding.path), str(final_dest))
        return _make_entry(run_id, ts, finding, "applied", final_dest)
    except OSError as exc:
        return _make_entry(run_id, ts, finding, "failed", finding.destination, str(exc))


def purge_quarantine(
    store: StateStore,
    max_age_days: int,
    dry_run: bool = True,
    purge_all: bool = False,
    now: Optional[float] = None,
    trash_fn: TrashFn = macos_trash_strict,
) -> List[Tuple[Path, str, Optional[str]]]:
    """Graduate expired quarantine run folders to macOS Trash via /usr/bin/trash -s."""
    qdir = store.quarantine_dir
    if not qdir.is_dir():
        return []
    ts = now if now is not None else time.time()
    cutoff = max_age_days * 86400
    results: List[Tuple[Path, str, Optional[str]]] = []

    for run_folder in sorted(qdir.iterdir()):
        if not run_folder.is_dir() or run_folder.is_symlink():
            continue
        age = max(0.0, ts - safe_mtime(run_folder))
        if not purge_all and age < cutoff:
            continue
        if dry_run:
            results.append((run_folder, "dry_run", None))
            continue
        ok, err = trash_fn(run_folder)
        results.append((run_folder, "trashed" if ok else "failed", err))
    return results


def undo_last_run(
    store: StateStore,
    guard: SafetyGuard,
    dry_run: bool = False,
    now: Optional[float] = None,
) -> List[JournalEntry]:
    """Reverse the most recent applied run without overwriting existing files."""
    last_entries = store.last_run_entries()
    if not last_entries:
        return []

    ts = now if now is not None else time.time()
    target_run_id = last_entries[0].run_id
    undo_run_id = uuid.uuid4().hex[:12]
    results: List[JournalEntry] = []

    for entry in reversed(last_entries):
        src = Path(entry.src)
        dest = Path(entry.dest) if entry.dest else None

        def _undo_record(status: str, reason: str, error: Optional[str] = None) -> JournalEntry:
            return JournalEntry(
                run_id=undo_run_id,
                timestamp=ts,
                action="undo",
                src=str(dest) if dest else "",
                dest=str(src),
                rule=entry.rule,
                reason=reason,
                size_bytes=entry.size_bytes,
                status=status,
                error=error,
            )

        if dest is None or (not dest.exists() and not dest.is_symlink()):
            results.append(
                _undo_record(
                    "skipped",
                    f"Cannot restore {src.name}: missing from quarantine or destination",
                    "moved item no longer exists at recorded location",
                )
            )
            continue

        if src.exists() or src.is_symlink():
            results.append(
                _undo_record("blocked", f"Refused to overwrite existing {src}", "original path already exists")
            )
            continue

        if not guard.is_safe_destination(src):
            results.append(
                _undo_record("blocked", f"Unsafe restore target {src}", "restore path outside home")
            )
            continue

        if dry_run:
            results.append(_undo_record("dry_run", f"Restore {src.name}"))
            continue

        try:
            src.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(dest), str(src))
            results.append(_undo_record("restored", f"Restored {src.name}"))
        except OSError as exc:
            results.append(_undo_record("failed", f"Failed to restore {src.name}", str(exc)))

    if not dry_run:
        marker = JournalEntry(
            run_id=undo_run_id,
            timestamp=ts,
            action="undo_marker",
            src="",
            dest=None,
            rule="undo",
            reason=f"undo:{target_run_id}",
            size_bytes=0,
            status="done",
        )
        store.append_journal(results + [marker])

    return results
