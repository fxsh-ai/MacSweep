"""Command-line interface for macsweep."""

from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, TextIO

from macsweep import __version__
from macsweep.executor import apply_findings, list_history, purge_quarantine, undo_last_run
from macsweep.models import ActionKind, ActionTier, AppRecord, Finding, Policy, ScanReport, format_bytes
from macsweep.ollama import advise_review_items, list_local_models
from macsweep.rules import run_full_scan
from macsweep.safety import SafetyGuard, measure_path_size
from macsweep.scheduler import (
    decide_and_notify,
    install_launch_agent,
    launch_agent_plist_path,
    uninstall_launch_agent,
)
from macsweep.state import LockBusyError, StateStore

REPO_ROOT = Path(__file__).resolve().parent.parent


def default_app_dirs(home: Path) -> List[Path]:
    return [Path("/Applications"), home / "Applications", Path("/System/Applications")]


def default_state_dir(home: Path) -> Path:
    return home / ".local/state/macsweep"


def _confirmed_records_from_state(state: Dict[str, object]) -> List[AppRecord]:
    raw = state.get("confirmed_removed_apps", {})
    if not isinstance(raw, dict):
        return []
    records: List[AppRecord] = []
    for info in raw.values():
        if not isinstance(info, dict):
            continue
        records.append(
            AppRecord(
                name=str(info.get("name", "")),
                path=str(info.get("path", "")),
                bundle_id=str(info["bundle_id"]) if info.get("bundle_id") else None,
                last_seen=float(info.get("confirmed_at", 0.0)),
            )
        )
    return records


def _filter_active_review(
    findings: Sequence[Finding],
    store: StateStore,
    state: Dict[str, object],
    now: float,
) -> List[Finding]:
    return [
        item
        for item in findings
        if item.tier == ActionTier.REVIEW and not store.is_snoozed(state, item.fingerprint, now)
    ]


def _print_scan_report(
    report: ScanReport,
    store: StateStore,
    state: Dict[str, object],
    now: float,
    out: TextIO,
) -> None:
    safe_junk = report.by_tier(ActionTier.SAFE_JUNK)
    organize = report.by_tier(ActionTier.ORGANIZE)
    review = _filter_active_review(report.findings, store, state, now)

    out.write(f"macsweep {__version__} scan (read-only)\n")
    out.write(
        f"Summary: {len(safe_junk)} safe junk ({format_bytes(sum(f.size_bytes for f in safe_junk))}), "
        f"{len(organize)} organize move(s), "
        f"{len(review)} waiting for review ({format_bytes(sum(f.size_bytes for f in review))})\n"
    )

    if safe_junk:
        out.write("\n[Safe Junk -> Quarantine (undoable 14d, then Trash)]\n")
        for item in safe_junk:
            out.write(f"  {format_bytes(item.size_bytes):>9}  {item.path}  ({item.reason})\n")

    if organize:
        out.write("\n[Organize -> Reversible Move]\n")
        for item in organize:
            out.write(f"  {format_bytes(item.size_bytes):>9}  {item.path} -> {item.destination}\n")

    if review:
        out.write("\n[Needs Review -> Never Auto-Deleted]\n")
        for item in review:
            hint = item.suggested_action.value if item.suggested_action else "review"
            out.write(f"  {format_bytes(item.size_bytes):>9}  {item.path}  ({item.reason}; suggested: {hint})\n")

    if report.warnings:
        out.write("\n[Warnings]\n")
        for warn in report.warnings:
            out.write(f"  ! {warn}\n")


def _report_to_json(report: ScanReport, active_review: Sequence[Finding]) -> str:
    active_fps = {f.fingerprint for f in active_review}
    payload = {
        "safe_junk": [_finding_dict(f) for f in report.by_tier(ActionTier.SAFE_JUNK)],
        "organize": [_finding_dict(f) for f in report.by_tier(ActionTier.ORGANIZE)],
        "review": [
            _finding_dict(f)
            for f in report.by_tier(ActionTier.REVIEW)
            if f.fingerprint in active_fps
        ],
        "warnings": report.warnings,
    }
    return json.dumps(payload, indent=2)


def _finding_dict(f: Finding) -> Dict[str, object]:
    return {
        "path": str(f.path),
        "tier": f.tier.value,
        "action": f.action.value,
        "destination": str(f.destination) if f.destination else None,
        "suggested_action": f.suggested_action.value if f.suggested_action else None,
        "suggested_destination": str(f.suggested_destination) if f.suggested_destination else None,
        "launchd_label": f.launchd_label,
        "fingerprint": f.fingerprint,
        "rule": f.rule,
        "reason": f.reason,
        "size_bytes": f.size_bytes,
    }


def _run_review_loop(
    items: Sequence[Finding],
    guard: SafetyGuard,
    store: StateStore,
    home: Path,
    policy: Policy,
    now: float,
    input_fn: Callable[[str], str],
    out: TextIO,
) -> int:
    if not items:
        out.write("Nothing waiting for review.\n")
        return 0

    session_run_id = uuid.uuid4().hex[:12]
    out.write(f"{len(items)} item(s) waiting for review.\n")
    for idx, item in enumerate(items, start=1):
        out.write(f"\n[{idx}/{len(items)}] {item.path} ({format_bytes(item.size_bytes)})\n")
        out.write(f"  Reason: {item.reason}\n")
        if item.suggested_destination:
            out.write(f"  Suggested move: {item.suggested_destination}\n")
        choice = (
            input_fn(
                "  Action: [a]pply suggested, [t]rash, [k]eep forever, [s]nooze 30d, [n]ext, [q]uit > "
            )
            .strip()
            .lower()
        )

        if choice == "q":
            break
        if choice in ("", "n"):
            continue
        if choice == "k":
            store.add_keep(item.path)
            out.write("  Added to permanent keep list.\n")
            continue
        if choice == "s":
            store.snooze(item.fingerprint, policy.snooze_days, now=now)
            out.write(f"  Snoozed for {policy.snooze_days} days.\n")
            continue

        chosen_action: Optional[ActionKind] = None
        chosen_dest: Optional[Path] = None
        if choice == "t":
            chosen_action = ActionKind.UNLOAD_AND_TRASH if item.launchd_label else ActionKind.TRASH
        elif choice == "a":
            if item.suggested_action is None or item.suggested_action == ActionKind.REVIEW_ONLY:
                out.write("  No default action for this item; choose [t]rash, [k]eep, or [s]nooze.\n")
                continue
            chosen_action = item.suggested_action
            chosen_dest = item.suggested_destination
        else:
            out.write("  Unknown choice, skipped.\n")
            continue

        executable = Finding(
            path=item.path,
            tier=ActionTier.SAFE_JUNK if chosen_action != ActionKind.MOVE else ActionTier.ORGANIZE,
            action=chosen_action,
            destination=chosen_dest,
            rule=item.rule,
            reason=f"User approved: {item.reason}",
            size_bytes=item.size_bytes,
            launchd_label=item.launchd_label,
            fingerprint=item.fingerprint,
        )
        results = apply_findings(
            [executable],
            guard,
            store,
            home,
            dry_run=False,
            now=now,
            run_id=session_run_id,
        )
        status = results[0].status if results else "skipped"
        err = f" ({results[0].error})" if results and results[0].error else ""
        out.write(f"  Result: {status}{err}\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="macsweep",
        description="Safe, reversible macOS upkeep and cleanup engine.",
    )
    parser.add_argument("--version", action="version", version=f"macsweep {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Read-only scan of junk, organization moves, and review items.")
    scan_p.add_argument("--json", action="store_true", help="Output JSON.")

    clean_p = sub.add_parser("clean", help="Preview or apply safe junk quarantine and Downloads organization.")
    clean_p.add_argument("--apply", action="store_true", help="Execute changes (default is dry-run).")
    clean_p.add_argument("--no-organize", action="store_true", help="Only process safe junk; skip organizing.")
    clean_p.add_argument("--json", action="store_true", help="Output JSON.")

    sub.add_parser("auto", help="Automated upkeep run used by the macOS LaunchAgent.")
    sub.add_parser("review", help="Interactive triage for ambiguous items.")

    hist_p = sub.add_parser("history", help="List past runs and restorable items.")
    hist_p.add_argument("--json", action="store_true", help="Output JSON.")

    act_p = sub.add_parser("act", help="Execute a single review action on one path.")
    act_p.add_argument("--path", required=True, help="Target path.")
    act_p.add_argument(
        "--action",
        required=True,
        choices=("trash", "move", "unload_and_trash", "keep", "snooze"),
    )
    act_p.add_argument("--dest", default=None, help="Destination path for move action.")
    act_p.add_argument("--label", default=None, help="launchd label for unload_and_trash.")
    act_p.add_argument("--rule", default="manual_review", help="Originating rule name.")
    act_p.add_argument("--fingerprint", default="", help="Item fingerprint for snooze.")
    act_p.add_argument("--json", action="store_true", help="Output JSON.")

    adv_p = sub.add_parser("advise", help="Ask local Ollama for conservative advice on Needs Review items.")
    adv_p.add_argument("--model", default=None, help="Local Ollama model name.")
    adv_p.add_argument("--json", action="store_true", help="Output JSON.")

    undo_p = sub.add_parser("undo", help="Reverse the most recent run, a specific run, or a single item.")
    undo_p.add_argument("--dry-run", action="store_true", help="Preview what undo would restore.")
    undo_p.add_argument("--run-id", default=None, help="Specific run ID to restore.")
    undo_p.add_argument("--src", default=None, help="Restore only one original path from the run.")
    undo_p.add_argument("--json", action="store_true", help="Output JSON.")

    purge_p = sub.add_parser("purge", help="Move expired quarantine folders to macOS Trash.")
    purge_p.add_argument("--apply", action="store_true", help="Move folders to macOS Trash (default is dry-run).")
    purge_p.add_argument("--all", action="store_true", dest="purge_all", help="Include non-expired quarantine folders.")
    purge_p.add_argument("--json", action="store_true", help="Output JSON.")

    keep_p = sub.add_parser("keep", help="Manage permanently protected paths.")
    keep_sub = keep_p.add_subparsers(dest="keep_cmd", required=True)
    keep_sub.add_parser("list", help="List protected paths.")
    keep_add = keep_sub.add_parser("add", help="Protect a path permanently.")
    keep_add.add_argument("target", help="File or folder path to protect.")
    keep_rm = keep_sub.add_parser("remove", help="Remove a path from the keep list.")
    keep_rm.add_argument("target", help="File or folder path to unprotect.")

    status_p = sub.add_parser("status", help="Show tracked apps, keep list, quarantine, and LaunchAgent status.")
    status_p.add_argument("--json", action="store_true", help="Output JSON.")

    sched_p = sub.add_parser("schedule", help="Manage the macOS LaunchAgent (WatchPaths + hourly/weekly).")
    sched_p.add_argument("action", choices=("status", "install", "uninstall"))
    sched_p.add_argument("--no-kickstart", action="store_true", help="Install without triggering an immediate run.")

    return parser


def main(
    argv: Optional[Sequence[str]] = None,
    home: Optional[Path] = None,
    app_dirs: Optional[Sequence[Path]] = None,
    state_dir: Optional[Path] = None,
    now: Optional[float] = None,
    out: TextIO = sys.stdout,
    input_fn: Callable[[str], str] = input,
    policy: Optional[Policy] = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    resolved_home = (home or Path.home()).resolve()
    resolved_apps = list(app_dirs) if app_dirs is not None else default_app_dirs(resolved_home)
    resolved_state = state_dir or default_state_dir(resolved_home)
    ts = now if now is not None else time.time()
    cfg = policy or Policy()
    store = StateStore(resolved_state)

    if args.command == "schedule":
        return _handle_schedule(args.action, resolved_home, resolved_state, not args.no_kickstart, out)
    if args.command == "status":
        return _handle_status(store, resolved_home, out, as_json=args.json)
    if args.command == "keep":
        return _handle_keep(args, store, out)
    if args.command == "purge":
        return _handle_purge(args, store, cfg, ts, out)
    if args.command == "history":
        return _handle_history(store, out, as_json=args.json)
    if args.command == "act":
        return _handle_act(args, resolved_home, store, cfg, ts, out)
    if args.command == "advise":
        return _handle_advise(args, resolved_home, resolved_apps, store, cfg, ts, out)

    if args.command == "scan":
        state = store.load()
        store.prune_expired_snoozes(state, ts)
        guard = SafetyGuard(resolved_home, keep_paths=state.get("keep_paths", []))
        confirmed = _confirmed_records_from_state(state)
        report, _apps = run_full_scan(resolved_home, resolved_apps, guard, cfg, ts, confirmed)
        if args.json:
            active_review = _filter_active_review(report.findings, store, state, ts)
            out.write(_report_to_json(report, active_review) + "\n")
        else:
            _print_scan_report(report, store, state, ts, out)
        return 0

    if args.command == "clean":
        return _handle_clean(args, resolved_home, resolved_apps, store, cfg, ts, out)
    if args.command == "undo":
        return _handle_undo(
            args.dry_run,
            resolved_home,
            store,
            ts,
            out,
            run_id=args.run_id,
            only_src=args.src,
            as_json=args.json,
        )
    if args.command == "review":
        return _handle_review(resolved_home, resolved_apps, store, cfg, ts, input_fn, out)
    if args.command == "auto":
        return _handle_auto(resolved_home, resolved_apps, store, cfg, ts, out)
    return 1


def _handle_clean(
    args: argparse.Namespace,
    home: Path,
    app_dirs: Sequence[Path],
    store: StateStore,
    policy: Policy,
    now: float,
    out: TextIO,
) -> int:
    def _run() -> int:
        state = store.load()
        store.prune_expired_snoozes(state, now)
        guard = SafetyGuard(home, keep_paths=state.get("keep_paths", []))
        confirmed = _confirmed_records_from_state(state)
        report, _apps = run_full_scan(home, app_dirs, guard, policy, now, confirmed)
        targets = report.by_tier(ActionTier.SAFE_JUNK)
        if not args.no_organize:
            targets = targets + report.by_tier(ActionTier.ORGANIZE)
        dry_run = not args.apply
        entries = apply_findings(targets, guard, store, home, dry_run=dry_run, now=now)
        if args.json:
            out.write(json.dumps({"dry_run": dry_run, "entries": [e.to_dict() for e in entries]}, indent=2) + "\n")
            return 0
        mode = "DRY-RUN" if dry_run else "APPLIED"
        out.write(f"macsweep clean ({mode}): {len(entries)} action(s)\n")
        for entry in entries:
            dest_part = f" -> {entry.dest}" if entry.dest else ""
            err_part = f" [{entry.error}]" if entry.error else ""
            out.write(f"  [{entry.status}] {entry.action} {entry.src}{dest_part}{err_part}\n")
        if dry_run and entries:
            out.write("\nRun 'macsweep clean --apply' to execute these reversible changes.\n")
        return 0

    if not args.apply:
        return _run()
    try:
        with store.acquire_lock():
            return _run()
    except LockBusyError:
        out.write("Another macsweep run is already active; try again shortly.\n")
        return 1


def _handle_undo(
    dry_run: bool,
    home: Path,
    store: StateStore,
    now: float,
    out: TextIO,
    run_id: Optional[str] = None,
    only_src: Optional[str] = None,
    as_json: bool = False,
) -> int:
    def _run() -> int:
        state = store.load()
        guard = SafetyGuard(home, keep_paths=state.get("keep_paths", []))
        results = undo_last_run(
            store, guard, dry_run=dry_run, now=now, run_id=run_id, only_src=only_src
        )
        if as_json:
            out.write(json.dumps({"results": [e.to_dict() for e in results]}, indent=2) + "\n")
            return 0
        if not results:
            out.write("No reversible run found in journal.\n")
            return 0
        for entry in results:
            err = f" ({entry.error})" if entry.error else ""
            out.write(f"  [{entry.status}] {entry.src} -> {entry.dest}{err}\n")
        return 0

    if dry_run:
        return _run()
    try:
        with store.acquire_lock():
            return _run()
    except LockBusyError:
        if as_json:
            out.write(json.dumps({"error": "Another macsweep run is already active."}) + "\n")
        else:
            out.write("Another macsweep run is already active; try again shortly.\n")
        return 1


def _handle_review(
    home: Path,
    app_dirs: Sequence[Path],
    store: StateStore,
    policy: Policy,
    now: float,
    input_fn: Callable[[str], str],
    out: TextIO,
) -> int:
    try:
        with store.acquire_lock():
            state = store.load()
            store.prune_expired_snoozes(state, now)
            guard = SafetyGuard(home, keep_paths=state.get("keep_paths", []))
            confirmed = _confirmed_records_from_state(state)
            report, _apps = run_full_scan(home, app_dirs, guard, policy, now, confirmed)
            active = _filter_active_review(report.findings, store, state, now)
            return _run_review_loop(active, guard, store, home, policy, now, input_fn, out)
    except LockBusyError:
        out.write("Another macsweep run is already active; try again shortly.\n")
        return 1


def _handle_purge(
    args: argparse.Namespace,
    store: StateStore,
    policy: Policy,
    now: float,
    out: TextIO,
) -> int:
    def _run() -> int:
        dry_run = not args.apply
        results = purge_quarantine(
            store,
            max_age_days=policy.quarantine_purge_days,
            dry_run=dry_run,
            purge_all=args.purge_all,
            now=now,
        )
        if args.json:
            payload = [
                {"folder": str(folder), "status": status, "error": err}
                for folder, status, err in results
            ]
            out.write(json.dumps({"results": payload}, indent=2) + "\n")
            return 0
        if not results:
            out.write("No quarantine folders eligible to move to Trash.\n")
            return 0
        for folder, status, err in results:
            err_part = f" [{err}]" if err else ""
            out.write(f"  [{status}] {folder}{err_part}\n")
        if dry_run:
            out.write("\nRun 'macsweep purge --apply' to move these folders to macOS Trash (empty Trash to reclaim space).\n")
        return 0

    if not args.apply:
        return _run()
    try:
        with store.acquire_lock():
            return _run()
    except LockBusyError:
        out.write("Another macsweep run is already active; try again shortly.\n")
        return 1


def _handle_auto(
    home: Path,
    app_dirs: Sequence[Path],
    store: StateStore,
    policy: Policy,
    now: float,
    out: TextIO,
) -> int:
    try:
        with store.acquire_lock():
            state = store.load()
            store.prune_expired_snoozes(state, now)
            guard = SafetyGuard(home, keep_paths=state.get("keep_paths", []))
            confirmed = _confirmed_records_from_state(state)
            report, current_apps = run_full_scan(home, app_dirs, guard, policy, now, confirmed)
            newly_confirmed = store.update_app_snapshot(
                state, current_apps, now, policy.app_removal_grace_seconds
            )
            if newly_confirmed:
                confirmed = _confirmed_records_from_state(state)
                report, _ = run_full_scan(home, app_dirs, guard, policy, now, confirmed)

            targets = report.by_tier(ActionTier.SAFE_JUNK) + report.by_tier(ActionTier.ORGANIZE)
            entries = apply_findings(targets, guard, store, home, dry_run=False, now=now)
            quarantined = sum(
                e.size_bytes for e in entries if e.status == "applied" and e.action != ActionKind.MOVE.value
            )
            organized = sum(
                1 for e in entries if e.status == "applied" and e.action == ActionKind.MOVE.value
            )
            purged = purge_quarantine(
                store, max_age_days=policy.quarantine_purge_days, dry_run=False, now=now
            )
            active_review = _filter_active_review(report.findings, store, state, now)
            note = decide_and_notify(state, active_review, quarantined, organized, policy, now)
            store.merge_and_save(
                {
                    "known_apps": state["known_apps"],
                    "pending_removed_apps": state["pending_removed_apps"],
                    "confirmed_removed_apps": state["confirmed_removed_apps"],
                    "notified_fingerprints": state["notified_fingerprints"],
                    "last_digest_notified_at": state["last_digest_notified_at"],
                    "snoozed": state["snoozed"],
                    "last_auto_run_at": now,
                }
            )
            out.write(
                f"auto complete: quarantined {format_bytes(quarantined)} (empty Trash after purge to reclaim), "
                f"organized {organized}, purged_runs {len(purged)}, "
                f"review={len(active_review)}, notified={bool(note)}\n"
            )
            return 0
    except LockBusyError:
        out.write("Skipped: another macsweep run is already active.\n")
        return 0


def _handle_keep(args: argparse.Namespace, store: StateStore, out: TextIO) -> int:
    if args.keep_cmd == "list":
        keeps = store.load().get("keep_paths", [])
        if not keeps:
            out.write("No custom keep paths configured.\n")
            return 0
        for p in keeps:
            out.write(f"  {p}\n")
        return 0

    try:
        with store.acquire_lock():
            if args.keep_cmd == "add":
                target = Path(args.target).expanduser().resolve()
                store.add_keep(target)
                out.write(f"Protected permanently: {target}\n")
                return 0
            if args.keep_cmd == "remove":
                target = Path(args.target).expanduser().resolve()
                removed = store.remove_keep(target)
                out.write(f"Removed from keep list: {target}\n" if removed else f"Not in keep list: {target}\n")
                return 0
    except LockBusyError:
        out.write("Another macsweep run is already active; try again shortly.\n")
        return 1
    return 1


def _handle_schedule(
    action: str,
    home: Path,
    state_dir: Path,
    kickstart: bool,
    out: TextIO,
) -> int:
    plist_path = launch_agent_plist_path(home)
    if action == "status":
        status = "installed" if plist_path.exists() else "not installed"
        out.write(f"LaunchAgent ({plist_path}): {status}\n")
        return 0
    if action == "install":
        path, err = install_launch_agent(REPO_ROOT, home, state_dir, load=True, kickstart=kickstart)
        if err:
            out.write(f"Wrote {path}, but launchctl reported: {err}\n")
            return 1
        out.write(f"Installed and loaded LaunchAgent: {path}\n")
        return 0
    if action == "uninstall":
        removed = uninstall_launch_agent(home, unload=True)
        out.write("Removed LaunchAgent.\n" if removed else "LaunchAgent was not installed.\n")
        return 0
    return 1


def _handle_history(store: StateStore, out: TextIO, as_json: bool = False) -> int:
    runs = list_history(store)
    q_bytes = measure_path_size(store.quarantine_dir) if store.quarantine_dir.is_dir() else 0
    if as_json:
        out.write(json.dumps({"quarantine_bytes": q_bytes, "runs": runs}, indent=2) + "\n")
        return 0
    if not runs:
        out.write("No history recorded yet.\n")
        return 0
    out.write(f"Quarantine total: {format_bytes(q_bytes)}\n")
    for run in runs:
        out.write(
            f"  Run {run['run_id']}: {run['item_count']} item(s), "
            f"{format_bytes(int(run['total_bytes']))}, restorable={run['restorable_count']}\n"
        )
    return 0


def _handle_act(
    args: argparse.Namespace,
    home: Path,
    store: StateStore,
    policy: Policy,
    now: float,
    out: TextIO,
) -> int:
    target = Path(args.path).expanduser()
    try:
        with store.acquire_lock():
            if args.action == "keep":
                store.add_keep(target)
                result = {"status": "kept", "path": str(target.resolve())}
            elif args.action == "snooze":
                if not args.fingerprint:
                    result = {"status": "failed", "error": "missing fingerprint for snooze"}
                else:
                    store.snooze(args.fingerprint, policy.snooze_days, now=now)
                    result = {"status": "snoozed", "days": policy.snooze_days}
            else:
                state = store.load()
                guard = SafetyGuard(home, keep_paths=state.get("keep_paths", []))
                kind = ActionKind(args.action)
                dest = Path(args.dest).expanduser() if args.dest else None
                size = measure_path_size(target) if target.exists() else 0
                finding = Finding(
                    path=target,
                    tier=ActionTier.ORGANIZE if kind == ActionKind.MOVE else ActionTier.SAFE_JUNK,
                    action=kind,
                    destination=dest,
                    rule=args.rule,
                    reason=f"User approved via UI ({args.action})",
                    size_bytes=size,
                    launchd_label=args.label,
                    fingerprint=args.fingerprint,
                )
                entries = apply_findings([finding], guard, store, home, dry_run=False, now=now)
                result = entries[0].to_dict() if entries else {"status": "skipped"}
    except LockBusyError:
        result = {"status": "failed", "error": "Another macsweep run is already active."}

    if args.json:
        out.write(json.dumps(result, indent=2) + "\n")
    else:
        out.write(f"{result.get('status')}: {args.path}\n")
    return 0 if result.get("status") in ("applied", "kept", "snoozed") else 1


def _handle_advise(
    args: argparse.Namespace,
    home: Path,
    app_dirs: Sequence[Path],
    store: StateStore,
    policy: Policy,
    now: float,
    out: TextIO,
) -> int:
    state = store.load()
    store.prune_expired_snoozes(state, now)
    guard = SafetyGuard(home, keep_paths=state.get("keep_paths", []))
    confirmed = _confirmed_records_from_state(state)
    report, _ = run_full_scan(home, app_dirs, guard, policy, now, confirmed)
    active = _filter_active_review(report.findings, store, state, now)
    models = list_local_models()
    chosen = args.model or (models[0] if models else None)
    try:
        advice_map = advise_review_items(active, home, model=chosen)
    except RuntimeError as exc:
        if args.json:
            out.write(json.dumps({"error": str(exc), "models": models, "advice": {}}) + "\n")
        else:
            out.write(f"Ollama advisor error: {exc}\n")
        return 1

    payload = {
        "model": chosen,
        "models": models,
        "advice": {path: item.to_dict() for path, item in advice_map.items()},
    }
    if args.json:
        out.write(json.dumps(payload, indent=2) + "\n")
    else:
        out.write(f"Ollama ({chosen}) reviewed {len(advice_map)} item(s):\n")
        for path, adv in advice_map.items():
            out.write(f"  [{adv.verdict.upper()} / {adv.confidence}] {path}: {adv.summary}\n")
    return 0


def _handle_status(store: StateStore, home: Path, out: TextIO, as_json: bool = False) -> int:
    state = store.load()
    plist_path = launch_agent_plist_path(home)
    q_runs = (
        len([p for p in store.quarantine_dir.iterdir() if p.is_dir()])
        if store.quarantine_dir.is_dir()
        else 0
    )
    q_bytes = measure_path_size(store.quarantine_dir) if store.quarantine_dir.is_dir() else 0
    log_path = store.state_dir / "launchd.log"
    log_tail: List[str] = []
    if log_path.exists():
        try:
            log_tail = log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-30:]
        except OSError:
            log_tail = []

    if as_json:
        payload = {
            "version": __version__,
            "tracked_apps": len(state.get("known_apps", {})),
            "pending_removed_apps": len(state.get("pending_removed_apps", {})),
            "confirmed_removed_apps": len(state.get("confirmed_removed_apps", {})),
            "quarantined_runs": q_runs,
            "quarantine_bytes": q_bytes,
            "keep_paths": list(state.get("keep_paths", [])),
            "snoozed_count": len(state.get("snoozed", {})),
            "last_auto_run_at": float(state.get("last_auto_run_at", 0.0)),
            "launch_agent_installed": plist_path.exists(),
            "ollama_models": list_local_models(),
            "log_tail": log_tail,
        }
        out.write(json.dumps(payload, indent=2) + "\n")
        return 0

    out.write(f"macsweep {__version__}\n")
    out.write(f"  Tracked apps: {len(state.get('known_apps', {}))}\n")
    out.write(f"  Pending removed apps: {len(state.get('pending_removed_apps', {}))}\n")
    out.write(f"  Confirmed removed apps: {len(state.get('confirmed_removed_apps', {}))}\n")
    out.write(f"  Quarantined runs (undoable): {q_runs} ({format_bytes(q_bytes)})\n")
    out.write(f"  Permanent keep paths: {len(state.get('keep_paths', []))}\n")
    out.write(f"  Snoozed review items: {len(state.get('snoozed', {}))}\n")
    out.write(f"  LaunchAgent: {'installed' if plist_path.exists() else 'not installed'}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
