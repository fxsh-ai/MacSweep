"""Persistent state, keep/snooze memory, single-instance lock, and undo journal."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Set, TextIO

from macsweep.models import AppRecord, JournalEntry


class LockBusyError(RuntimeError):
    """Raised when another macsweep process holds the run lock."""


def _norm_app_token(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", text.lower())


def make_fingerprint(
    path: Path,
    size_bytes: int,
    mtime: float,
    rule: str = "",
    is_dir: Optional[bool] = None,
) -> str:
    """Stable short fingerprint. Directories ignore size/mtime so snoozes do not reset."""
    treat_as_dir = is_dir if is_dir is not None else (path.is_dir() and not path.is_symlink())
    if treat_as_dir:
        raw = f"dir|{path}|{rule}".encode("utf-8", errors="replace")
    else:
        raw = f"file|{path}|{size_bytes}|{int(mtime)}".encode("utf-8", errors="replace")
    return hashlib.sha256(raw).hexdigest()[:16]


class StateStore:
    """Manages state.json, journal.jsonl, quarantine, and run locking under a state directory."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = state_dir
        self.state_path = state_dir / "state.json"
        self.journal_path = state_dir / "journal.jsonl"
        self.advice_cache_path = state_dir / "advice_cache.json"
        self.chats_path = state_dir / "chats.json"
        self.quarantine_dir = state_dir / "quarantine"
        self.lock_path = state_dir / "run.lock"

    def ensure_dir(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def acquire_lock(self) -> Iterator[None]:
        """Acquire a non-blocking exclusive file lock to prevent overlapping runs."""
        self.ensure_dir()
        lock_file: TextIO = open(self.lock_path, "a+", encoding="utf-8")
        try:
            try:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise LockBusyError("Another macsweep run is already active.") from exc
            yield
        finally:
            try:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
            finally:
                lock_file.close()

    def load(self) -> Dict[str, object]:
        """Load persistent JSON state, returning a clean default if absent."""
        if not self.state_path.exists():
            return self._default_state()
        raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Corrupt state file: {self.state_path}")
        state = self._default_state()
        state.update(raw)
        return state

    def save(self, state: Dict[str, object]) -> None:
        """Atomically persist state.json."""
        self._atomic_write_json(self.state_path, state)

    def load_advice_cache(self) -> Dict[str, Dict[str, object]]:
        if not self.advice_cache_path.exists():
            return {}
        try:
            data = json.loads(self.advice_cache_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError, TypeError):
            return {}

    def save_advice_cache(self, cache: Dict[str, Dict[str, object]]) -> None:
        self._atomic_write_json(self.advice_cache_path, cache)

    def load_chats(self) -> List[Dict[str, object]]:
        if not self.chats_path.exists():
            return []
        try:
            data = json.loads(self.chats_path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, ValueError, TypeError):
            return []

    def save_chats(self, chats: List[Dict[str, object]]) -> None:
        self._atomic_write_json(self.chats_path, chats)

    def _atomic_write_json(self, target_path: Path, payload: object) -> None:
        self.ensure_dir()
        fd, tmp_name = tempfile.mkstemp(prefix=f"{target_path.stem}-", suffix=".tmp", dir=str(self.state_dir))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, sort_keys=True)
                handle.write("\n")
            os.replace(tmp_path, target_path)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink()
            raise

    def merge_and_save(self, updates: Dict[str, object]) -> Dict[str, object]:
        """Reload current state from disk and merge specific keys to avoid clobbering concurrent edits."""
        fresh = self.load()
        fresh.update(updates)
        self.save(fresh)
        return fresh

    def _default_state(self) -> Dict[str, object]:
        return {
            "version": 1,
            "known_apps": {},
            "pending_removed_apps": {},
            "confirmed_removed_apps": {},
            "keep_paths": [],
            "snoozed": {},
            "notified_fingerprints": [],
            "last_digest_notified_at": 0.0,
            "last_auto_run_at": 0.0,
        }

    def add_keep(self, path: Path) -> None:
        state = self.load()
        keeps = set(state.get("keep_paths", []))
        keeps.add(str(path.expanduser().resolve()))
        state["keep_paths"] = sorted(keeps)
        self.save(state)

    def remove_keep(self, path: Path) -> bool:
        state = self.load()
        target = str(path.expanduser().resolve())
        keeps = set(state.get("keep_paths", []))
        if target not in keeps:
            return False
        keeps.remove(target)
        state["keep_paths"] = sorted(keeps)
        self.save(state)
        return True

    def snooze(
        self,
        fingerprint: str,
        days: int,
        now: Optional[float] = None,
        path: str = "",
        title: str = "",
        rule: str = "",
    ) -> None:
        ts = now if now is not None else time.time()
        state = self.load()
        snoozed: Dict[str, object] = dict(state.get("snoozed", {}))
        snoozed[fingerprint] = {
            "until": ts + days * 86400,
            "path": path,
            "title": title,
            "rule": rule,
        }
        state["snoozed"] = snoozed
        self.save(state)

    def unsnooze(self, fingerprint: str) -> bool:
        state = self.load()
        snoozed: Dict[str, object] = dict(state.get("snoozed", {}))
        if fingerprint not in snoozed:
            return False
        snoozed.pop(fingerprint, None)
        state["snoozed"] = snoozed
        self.save(state)
        return True

    def _snooze_until(self, entry: object) -> float:
        if isinstance(entry, (int, float)):
            return float(entry)
        if isinstance(entry, dict) and isinstance(entry.get("until"), (int, float)):
            return float(entry["until"])
        return 0.0

    def is_snoozed(self, state: Dict[str, object], fingerprint: str, now: float) -> bool:
        snoozed = state.get("snoozed", {})
        if not isinstance(snoozed, dict):
            return False
        return self._snooze_until(snoozed.get(fingerprint)) > now

    def prune_expired_snoozes(self, state: Dict[str, object], now: float) -> None:
        snoozed = state.get("snoozed", {})
        if isinstance(snoozed, dict):
            state["snoozed"] = {
                fp: entry
                for fp, entry in snoozed.items()
                if self._snooze_until(entry) > now
            }

    def list_snoozed_items(self, state: Dict[str, object], now: float) -> List[Dict[str, object]]:
        snoozed = state.get("snoozed", {})
        if not isinstance(snoozed, dict):
            return []
        items: List[Dict[str, object]] = []
        for fp, entry in snoozed.items():
            until = self._snooze_until(entry)
            if until <= now:
                continue
            if isinstance(entry, dict):
                path = str(entry.get("path", ""))
                title = str(entry.get("title", "")) or (Path(path).name if path else fp)
                rule = str(entry.get("rule", ""))
            else:
                path, title, rule = "", fp, ""
            items.append({"fingerprint": fp, "path": path, "title": title, "rule": rule, "until": until})
        return sorted(items, key=lambda item: float(item["until"]))

    def update_app_snapshot(
        self,
        state: Dict[str, object],
        current_apps: Dict[str, AppRecord],
        now: float,
        grace_seconds: int,
    ) -> List[AppRecord]:
        """Diff installed apps against snapshot, ignoring system apps and path-only renames."""
        known_raw: Dict[str, Dict[str, object]] = dict(state.get("known_apps", {}))
        pending_raw: Dict[str, Dict[str, object]] = dict(state.get("pending_removed_apps", {}))
        confirmed_raw: Dict[str, Dict[str, object]] = dict(state.get("confirmed_removed_apps", {}))

        active_bundle_ids: Set[str] = {
            rec.bundle_id.lower() for rec in current_apps.values() if rec.bundle_id
        }
        active_names: Set[str] = {_norm_app_token(rec.name) for rec in current_apps.values() if rec.name}

        newly_confirmed: List[AppRecord] = []

        # Track non-system installed apps; re-installed apps clear pending/confirmed status.
        for path_str, rec in current_apps.items():
            if _is_system_app(path_str, rec.bundle_id):
                continue
            known_raw[path_str] = {
                "name": rec.name,
                "path": rec.path,
                "bundle_id": rec.bundle_id,
                "last_seen": now,
            }
            pending_raw.pop(path_str, None)
            confirmed_raw.pop(path_str, None)

        # Clear confirmed entries if the app returned under a new path with the same bundle ID.
        for path_str in list(confirmed_raw.keys()):
            info = confirmed_raw[path_str]
            bid = str(info.get("bundle_id") or "").lower()
            if bid and bid in active_bundle_ids:
                confirmed_raw.pop(path_str, None)

        for path_str in list(known_raw.keys()):
            if path_str in current_apps:
                continue
            info = known_raw[path_str]
            bid = str(info.get("bundle_id") or "")
            name = str(info.get("name") or "")

            # Never treat Apple/system apps or renamed/moved bundles as uninstalled.
            if _is_system_app(path_str, bid):
                known_raw.pop(path_str, None)
                pending_raw.pop(path_str, None)
                continue
            if (bid and bid.lower() in active_bundle_ids) or (
                not bid and _norm_app_token(name) in active_names
            ):
                known_raw.pop(path_str, None)
                pending_raw.pop(path_str, None)
                continue

            pending = pending_raw.get(path_str)
            if pending is None:
                pending_raw[path_str] = {
                    "name": name,
                    "path": path_str,
                    "bundle_id": bid or None,
                    "first_missing_at": now,
                }
            elif now - float(pending["first_missing_at"]) >= grace_seconds:
                record = AppRecord(
                    name=name,
                    path=path_str,
                    bundle_id=bid or None,
                    last_seen=float(info.get("last_seen", now)),
                )
                confirmed_raw[path_str] = {
                    "name": record.name,
                    "path": record.path,
                    "bundle_id": record.bundle_id,
                    "confirmed_at": now,
                }
                newly_confirmed.append(record)
                pending_raw.pop(path_str, None)
                known_raw.pop(path_str, None)

        state["known_apps"] = known_raw
        state["pending_removed_apps"] = pending_raw
        state["confirmed_removed_apps"] = confirmed_raw
        return newly_confirmed

    def append_journal(self, entries: List[JournalEntry]) -> None:
        if not entries:
            return
        self.ensure_dir()
        with open(self.journal_path, "a", encoding="utf-8") as handle:
            for entry in entries:
                handle.write(json.dumps(entry.to_dict()) + "\n")

    def read_journal(self) -> List[JournalEntry]:
        if not self.journal_path.exists():
            return []
        entries: List[JournalEntry] = []
        with open(self.journal_path, "r", encoding="utf-8") as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                entries.append(JournalEntry.from_dict(json.loads(stripped)))
        return entries

    def run_entries(self, run_id: str) -> List[JournalEntry]:
        """Return applied entries for a specific run_id."""
        return [e for e in self.read_journal() if e.run_id == run_id and e.status == "applied"]

    def undone_run_ids(self) -> Set[str]:
        return {
            e.reason.replace("undo:", "")
            for e in self.read_journal()
            if e.action == "undo_marker" and e.status == "done"
        }

    def restored_sources(self) -> Set[str]:
        """Return original paths restored by individual or full undo operations."""
        restored: Set[str] = set()
        for e in self.read_journal():
            if e.action == "undo" and e.status == "restored" and e.dest:
                restored.add(f"{e.src}|{e.dest}")
        return restored

    def last_run_entries(self) -> List[JournalEntry]:
        """Return applied entries from the most recent non-undo run."""
        entries = self.read_journal()
        undone_runs = self.undone_run_ids()
        for entry in reversed(entries):
            if entry.action == "undo_marker" or entry.status != "applied":
                continue
            if entry.run_id in undone_runs:
                continue
            target_run = entry.run_id
            return [e for e in entries if e.run_id == target_run and e.status == "applied"]
        return []


def _is_system_app(path_str: str, bundle_id: Optional[str]) -> bool:
    if path_str.startswith("/System/"):
        return True
    if bundle_id and bundle_id.lower().startswith("com.apple."):
        return True
    return False
