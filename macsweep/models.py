"""Core data models and default policy for macsweep."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional


class ActionTier(str, Enum):
    """How macsweep handles a classified filesystem item."""

    SAFE_JUNK = "safe_junk"
    ORGANIZE = "organize"
    REVIEW = "review"
    PROTECTED = "protected"


class ActionKind(str, Enum):
    """Concrete reversible operation for a finding."""

    TRASH = "trash"
    MOVE = "move"
    UNLOAD_AND_TRASH = "unload_and_trash"
    REVIEW_ONLY = "review_only"


@dataclass(frozen=True)
class Policy:
    """Thresholds and intervals governing classification and notifications."""

    dmg_installed_min_age_hours: int = 24
    dmg_stale_min_age_days: int = 30
    extracted_zip_min_age_days: int = 7
    organize_min_age_days: int = 7
    updater_cache_min_age_days: int = 7
    dev_cache_min_age_days: int = 14
    npm_cache_min_bytes: int = 500 * 1024 * 1024
    pip_cache_min_bytes: int = 200 * 1024 * 1024
    pip_legacy_http_min_bytes: int = 50 * 1024 * 1024
    brew_cache_min_bytes: int = 100 * 1024 * 1024
    dev_extra_cache_min_bytes: int = 50 * 1024 * 1024
    browser_tool_review_min_bytes: int = 200 * 1024 * 1024
    oversized_app_cache_min_bytes: int = 2 * 1024 * 1024 * 1024
    large_media_min_bytes: int = 500 * 1024 * 1024
    large_media_min_age_days: int = 14
    large_old_min_bytes: int = 250 * 1024 * 1024
    large_old_min_age_days: int = 30
    unused_app_min_days: int = 90
    duplicate_min_bytes: int = 1 * 1024 * 1024
    stale_diagnostic_min_age_days: int = 30
    stale_log_min_age_days: int = 7
    empty_dir_min_age_days: int = 14
    orphan_web_files_min_age_days: int = 14
    loose_downloads_app_min_age_days: int = 30
    app_removal_grace_seconds: int = 30
    quarantine_purge_days: int = 14
    snooze_days: int = 30
    digest_cooldown_days: int = 1
    digest_min_items: int = 1
    digest_min_bytes: int = 100 * 1024 * 1024
    auto_quarantined_notify_min_bytes: int = 250 * 1024 * 1024


@dataclass(frozen=True)
class AppRecord:
    """Snapshot record for an installed macOS application bundle."""

    name: str
    path: str
    bundle_id: Optional[str]
    last_seen: float


@dataclass(frozen=True)
class Finding:
    """Single classified item produced by a scanner rule."""

    path: Path
    tier: ActionTier
    action: ActionKind
    rule: str
    reason: str
    size_bytes: int
    destination: Optional[Path] = None
    suggested_action: Optional[ActionKind] = None
    suggested_destination: Optional[Path] = None
    launchd_label: Optional[str] = None
    fingerprint: str = ""
    urgent: bool = False


@dataclass
class ScanReport:
    """Aggregated output of a full read-only scan."""

    findings: List[Finding] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    newly_removed_apps: List[AppRecord] = field(default_factory=list)

    def by_tier(self, tier: ActionTier) -> List[Finding]:
        return [item for item in self.findings if item.tier == tier]

    def total_bytes(self, tier: Optional[ActionTier] = None) -> int:
        items = self.by_tier(tier) if tier is not None else self.findings
        return sum(item.size_bytes for item in items)


@dataclass(frozen=True)
class JournalEntry:
    """Reversible execution record written to the undo journal."""

    run_id: str
    timestamp: float
    action: str
    src: str
    dest: Optional[str]
    rule: str
    reason: str
    size_bytes: int
    status: str
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "run_id": self.run_id,
            "timestamp": self.timestamp,
            "action": self.action,
            "src": self.src,
            "dest": self.dest,
            "rule": self.rule,
            "reason": self.reason,
            "size_bytes": self.size_bytes,
            "status": self.status,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, object]) -> "JournalEntry":
        return cls(
            run_id=str(data["run_id"]),
            timestamp=float(data["timestamp"]),
            action=str(data["action"]),
            src=str(data["src"]),
            dest=str(data["dest"]) if data.get("dest") is not None else None,
            rule=str(data["rule"]),
            reason=str(data["reason"]),
            size_bytes=int(data.get("size_bytes", 0)),
            status=str(data["status"]),
            error=str(data["error"]) if data.get("error") is not None else None,
        )


def format_bytes(num_bytes: int) -> str:
    """Format a byte count as a compact human-readable string."""
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{num_bytes} B"
