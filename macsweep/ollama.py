"""Local Ollama advisory helper with persistent fingerprint caching (strictly read-only)."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from macsweep.models import Finding, format_bytes

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
PREFERRED_FAST_MODELS = ("gemma3:4b", "llama3.2:3b", "qwen2.5:7b")


@dataclass(frozen=True)
class OllamaAdvice:
    """Read-only advisory explanation and verdict from a local Ollama model."""

    path: str
    verdict: str  # "trash" | "archive" | "keep"
    confidence: str  # "high" | "medium" | "low"
    what_it_is: str
    risk_if_deleted: str
    summary: str
    model: str = ""

    def to_dict(self) -> Dict[str, str]:
        return {
            "path": self.path,
            "verdict": self.verdict,
            "confidence": self.confidence,
            "what_it_is": self.what_it_is,
            "risk_if_deleted": self.risk_if_deleted,
            "summary": self.summary,
            "model": self.model,
        }

    @classmethod
    def from_cached(cls, path: str, data: Dict[str, object]) -> "OllamaAdvice":
        return cls(
            path=path,
            verdict=str(data.get("verdict", "keep")),
            confidence=str(data.get("confidence", "low")),
            what_it_is=str(data.get("what_it_is", "")),
            risk_if_deleted=str(data.get("risk_if_deleted", "")),
            summary=str(data.get("summary", "")),
            model=str(data.get("model", "")),
        )


def list_local_models(base_url: str = DEFAULT_OLLAMA_URL, timeout: float = 2.5) -> List[str]:
    """Return installed local Ollama model names, ordered with fastest models first."""
    url = f"{base_url.rstrip('/')}/api/tags"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (OSError, urllib.error.URLError, ValueError, TypeError):
        return []

    raw_models = payload.get("models", [])
    if not isinstance(raw_models, list):
        return []
    entries = [
        (str(m["name"]), int(m.get("size", 0) or 0))
        for m in raw_models
        if isinstance(m, dict) and m.get("name")
    ]

    def _rank(item: tuple) -> tuple:
        name, size = item
        if name in PREFERRED_FAST_MODELS:
            return (0, PREFERRED_FAST_MODELS.index(name), size, name)
        return (1, 0, size if size > 0 else 10**18, name)

    return [name for name, _size in sorted(entries, key=_rank)]


def choose_default_model(models: Sequence[str]) -> Optional[str]:
    return models[0] if models else None


def choose_smart_model(base_url: str = DEFAULT_OLLAMA_URL, timeout: float = 2.5) -> Optional[str]:
    """Pick the largest/most capable local Ollama model (e.g. qwen3-coder:30b) for command execution."""
    url = f"{base_url.rstrip('/')}/api/tags"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (OSError, urllib.error.URLError, ValueError, TypeError):
        return None
    raw_models = payload.get("models", [])
    if not isinstance(raw_models, list) or not raw_models:
        return None
    entries = [
        (str(m["name"]), int(m.get("size", 0) or 0))
        for m in raw_models
        if isinstance(m, dict) and m.get("name")
    ]
    if not entries:
        return None
    entries.sort(key=lambda item: (-item[1], item[0]))
    return entries[0][0]


def _display_rel_path(path: Path, home: Path) -> str:
    try:
        return "~/" + str(path.relative_to(home))
    except ValueError:
        return str(path)


def advise_review_items(
    items: Sequence[Finding],
    home: Path,
    model: Optional[str] = None,
    base_url: str = DEFAULT_OLLAMA_URL,
    timeout: float = 60.0,
    cache: Optional[Dict[str, Dict[str, object]]] = None,
    force_refresh: bool = False,
) -> Dict[str, OllamaAdvice]:
    """Ask a local Ollama model for plain-English explanations and risk advice, using an optional cache."""
    if not items:
        return {}

    chosen_model = model or choose_default_model(list_local_models(base_url=base_url))
    if not chosen_model:
        raise RuntimeError("No local Ollama model is available on http://127.0.0.1:11434.")

    active_cache: Dict[str, Dict[str, object]] = cache if (cache is not None and not force_refresh) else {}
    results: Dict[str, OllamaAdvice] = {}
    missing_items: List[Finding] = []

    for item in items:
        cache_key = f"{chosen_model}|{item.fingerprint or item.path}"
        cached = active_cache.get(cache_key)
        if isinstance(cached, dict) and cached.get("what_it_is") and cached.get("risk_if_deleted"):
            results[str(item.path)] = OllamaAdvice.from_cached(str(item.path), cached)
        else:
            missing_items.append(item)

    if not missing_items:
        return results

    item_rows = [
        {
            "id": idx,
            "path": _display_rel_path(item.path, home),
            "size": format_bytes(item.size_bytes),
            "rule": item.rule,
            "reason": item.reason,
            "suggested_action": item.suggested_action.value if item.suggested_action else "review_only",
        }
        for idx, item in enumerate(missing_items)
    ]

    prompt = (
        "You are a helpful, conservative macOS cleanup advisor writing for a regular Mac user who does not know macOS internal folder names like 'com.spotify.client'. "
        "Review the JSON list of flagged files/folders (metadata only). "
        "For EACH item, explain in plain everyday English: "
        "1) what_it_is: what app or feature created it and what it actually stores, "
        "2) risk_if_deleted: what happens or what could break if deleted (be honest if it is safe vs risky), "
        "3) verdict: 'trash' ONLY if clearly safe rebuildable cache/duplicate/junk; 'archive' or 'keep' for personal files, videos, projects, backups, browser profiles, or active app caches like Spotify/Chrome. "
        "Return ONLY valid JSON of the form: "
        "{\"items\": [{\"id\": 0, \"verdict\": \"trash\"|\"archive\"|\"keep\", "
        "\"confidence\": \"high\"|\"medium\"|\"low\", "
        "\"what_it_is\": \"One clear sentence.\", "
        "\"risk_if_deleted\": \"One clear sentence explaining impact or safety.\", "
        "\"summary\": \"Short action tip.\"}]}.\n\n"
        f"Items:\n{json.dumps(item_rows, indent=2)}"
    )

    body = json.dumps(
        {
            "model": chosen_model,
            "prompt": prompt,
            "format": "json",
            "stream": False,
            "options": {"temperature": 0.1},
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/generate",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            envelope = json.loads(resp.read().decode("utf-8"))
    except (OSError, urllib.error.URLError, ValueError, TypeError) as exc:
        raise RuntimeError(f"Ollama request failed: {exc}") from exc

    raw_response = envelope.get("response", "")
    try:
        parsed = json.loads(raw_response)
    except (ValueError, TypeError) as exc:
        raise RuntimeError(f"Ollama returned invalid JSON: {exc}") from exc

    raw_list = parsed.get("items", []) if isinstance(parsed, dict) else []
    valid_verdicts = {"trash", "archive", "keep"}
    valid_conf = {"high", "medium", "low"}

    for entry in raw_list:
        if not isinstance(entry, dict):
            continue
        idx = entry.get("id")
        if not isinstance(idx, int) or idx < 0 or idx >= len(missing_items):
            continue
        verdict = str(entry.get("verdict", "keep")).lower()
        if verdict not in valid_verdicts:
            verdict = "keep"
        conf = str(entry.get("confidence", "low")).lower()
        if conf not in valid_conf:
            conf = "low"
        what = str(entry.get("what_it_is", "")).strip() or "Unfamiliar macOS file or folder."
        risk = str(entry.get("risk_if_deleted", "")).strip() or "Check in Finder before removing."
        summary = str(entry.get("summary", "")).strip() or risk
        finding = missing_items[idx]
        # Never let a small local model override hard conservative guidance on active caches or personal media.
        if finding.rule == "oversized_app_cache":
            verdict = "keep"
        elif finding.rule in ("large_downloads_media", "large_old_file", "loose_home_file", "loose_home_folder") and verdict == "trash":
            conf = "low"
        advice = OllamaAdvice(
            path=str(finding.path),
            verdict=verdict,
            confidence=conf,
            what_it_is=what,
            risk_if_deleted=risk,
            summary=summary,
            model=chosen_model,
        )
        results[str(finding.path)] = advice
        if cache is not None:
            cache_key = f"{chosen_model}|{finding.fingerprint or finding.path}"
            cache[cache_key] = advice.to_dict()

    return results


def _collect_command_context(home: Path, guard: object, max_items: int = 180) -> List[str]:
    """Build a compact list of real, non-protected paths in Downloads/Desktop/Documents/Home."""
    paths: List[str] = []
    roots = (home / "Downloads", home / "Desktop", home / "Documents", home)
    for root in roots:
        if not root.is_dir():
            continue
        try:
            entries = sorted(root.iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.name.startswith("."):
                continue
            if root == home and entry.name in ("Library", "Applications", "Movies", "Music", "Pictures", "Public", "Downloaded Movies"):
                continue
            if guard.block_reason(entry) is not None:  # type: ignore[attr-defined]
                continue
            paths.append(_display_rel_path(entry, home) + ("/" if entry.is_dir() else ""))
            if entry.is_dir() and root != home and entry.suffix != ".app":
                try:
                    for sub in sorted(entry.iterdir())[:40]:
                        if sub.name.startswith(".") or guard.block_reason(sub) is not None:  # type: ignore[attr-defined]
                            continue
                        paths.append(_display_rel_path(sub, home) + ("/" if sub.is_dir() else ""))
                        if len(paths) >= max_items:
                            return paths
                except OSError:
                    pass
            if len(paths) >= max_items:
                return paths
    return paths


def plan_command_actions(
    instruction: str,
    home: Path,
    guard: object,
    model: Optional[str] = None,
    base_url: str = DEFAULT_OLLAMA_URL,
    timeout: float = 90.0,
) -> tuple:
    """Translate a natural-language cleanup/reorganize instruction into SafetyGuard-validated Findings."""
    from macsweep.models import ActionKind, ActionTier
    from macsweep.safety import measure_path_size

    chosen = model or choose_smart_model(base_url=base_url) or choose_default_model(list_local_models(base_url=base_url))
    if not chosen:
        raise RuntimeError("No local Ollama model is running on http://127.0.0.1:11434.")

    visible_paths = _collect_command_context(home, guard)
    prompt = (
        "You are a macOS file organizer. Convert the user's instruction into concrete file moves or removals "
        "using ONLY paths from the Visible Paths list below. "
        "Rules:\n"
        "- Only use 'move' (with a destination inside ~/) or 'trash' (reversible removal).\n"
        "- Never invent source paths that are not in Visible Paths.\n"
        "- Never touch git repos, credentials, or system folders.\n"
        "- Return ONLY valid JSON: {\"actions\": [{\"op\": \"move\"|\"trash\", \"src\": \"~/...\", \"dest\": \"~/...\" or null, \"reason\": \"short reason\"}]}.\n\n"
        f"User instruction: {instruction}\n\n"
        f"Visible Paths:\n{json.dumps(visible_paths, indent=2)}"
    )

    body = json.dumps(
        {
            "model": chosen,
            "prompt": prompt,
            "format": "json",
            "stream": False,
            "options": {"temperature": 0.0},
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/generate",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            envelope = json.loads(resp.read().decode("utf-8"))
    except (OSError, urllib.error.URLError, ValueError, TypeError) as exc:
        raise RuntimeError(f"Ollama command request failed: {exc}") from exc

    try:
        parsed = json.loads(envelope.get("response", ""))
    except (ValueError, TypeError) as exc:
        raise RuntimeError(f"Ollama returned invalid JSON: {exc}") from exc

    raw_actions = parsed.get("actions", []) if isinstance(parsed, dict) else []
    findings: List[Finding] = []
    skipped: List[str] = []

    for item in raw_actions:
        if not isinstance(item, dict):
            continue
        op = str(item.get("op", "")).lower()
        src_str = str(item.get("src", "")).strip().rstrip("/")
        dest_str = str(item.get("dest", "") or "").strip().rstrip("/")
        reason = str(item.get("reason", "")).strip() or f"Requested: {instruction}"
        if not src_str or op not in ("move", "trash"):
            continue
        src_path = Path(src_str.replace("~", str(home), 1)) if src_str.startswith("~") else Path(src_str)
        if not src_path.exists():
            skipped.append(f"Skipped missing path: {src_str}")
            continue
        blocked = guard.block_reason(src_path)  # type: ignore[attr-defined]
        if blocked is not None:
            skipped.append(f"Protected ({blocked}): {src_str}")
            continue

        size = measure_path_size(src_path)
        if op == "move":
            if not dest_str:
                skipped.append(f"Missing destination for {src_str}")
                continue
            dest_path = Path(dest_str.replace("~", str(home), 1)) if dest_str.startswith("~") else Path(dest_str)
            if dest_path.is_dir():
                dest_path = dest_path / src_path.name
            if not guard.is_safe_destination(dest_path):  # type: ignore[attr-defined]
                skipped.append(f"Unsafe destination: {dest_str}")
                continue
            findings.append(
                Finding(
                    path=src_path,
                    tier=ActionTier.ORGANIZE,
                    action=ActionKind.MOVE,
                    destination=dest_path,
                    rule="ai_command",
                    reason=reason,
                    size_bytes=size,
                )
            )
        else:
            findings.append(
                Finding(
                    path=src_path,
                    tier=ActionTier.SAFE_JUNK,
                    action=ActionKind.TRASH,
                    rule="ai_command",
                    reason=reason,
                    size_bytes=size,
                )
            )

    return chosen, findings, skipped


@dataclass
class AgentChatResult:
    """Result from a multi-step local mini-agent chat turn."""

    model: str
    reply: str
    title: Optional[str] = None
    findings: List[Finding] = field(default_factory=list)
    mkdir_paths: List[Path] = field(default_factory=list)
    uninstall_apps: List[Path] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)
    agent_steps: List[Dict[str, str]] = field(default_factory=list)


_SENSITIVE_DIR_NAMES = frozenset(
    {".ssh", ".aws", ".gnupg", ".kube", "Keychains", ".Trash", ".git", "node_modules", ".venv", "venv"}
)


def _expand_agent_path(raw: str, home: Path) -> Path:
    text = raw.strip()
    if text == "~":
        return home
    if text.startswith("~/"):
        return home / text[2:]
    return Path(text)


def _is_readable_agent_path(path: Path, home: Path, app_dirs: Sequence[Path]) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        return False
    for part in resolved.parts:
        if part in (".ssh", ".aws", ".gnupg", ".kube", "Keychains"):
            return False
    allowed_roots = [home.resolve()] + [d.resolve() for d in app_dirs if d.exists()]
    for root in allowed_roots:
        if resolved == root or root in resolved.parents:
            return True
    return False


def _run_agent_tool(
    tool_call: Dict[str, object],
    home: Path,
    app_dirs: Sequence[Path],
    guard: object,
) -> tuple:
    """Execute one read-only exploration tool. Returns (step_summary_dict, tool_output_obj)."""
    from macsweep.apps import find_app_library_paths, read_app_bundle_info, scan_installed_apps
    from macsweep.models import AppRecord
    from macsweep.safety import measure_path_size

    tool = str(tool_call.get("tool", "")).strip().lower()
    now = time.time()

    if tool == "list_apps":
        query = str(tool_call.get("query", "")).strip().lower()
        warnings: List[str] = []
        installed = scan_installed_apps(app_dirs, now, warnings)
        rows = []
        for rec in sorted(installed.values(), key=lambda r: r.name.lower()):
            if query and query not in rec.name.lower() and query not in (rec.bundle_id or "").lower():
                continue
            p = Path(rec.path)
            is_sys = str(p).startswith("/System/") or (rec.bundle_id or "").lower().startswith("com.apple.")
            rows.append(
                {
                    "name": rec.name,
                    "path": rec.path,
                    "bundle_id": rec.bundle_id or "",
                    "system": is_sys,
                }
            )
            if len(rows) >= 60:
                break
        label = f"Searched apps for '{query}'" if query else "Listed installed apps"
        detail = f"Found {len(rows)} app(s)" + (f": {', '.join(r['name'] for r in rows[:4])}" if rows else "")
        return {"tool": tool, "summary": label, "detail": detail}, {"apps": rows}

    if tool == "list_dir":
        raw_path = str(tool_call.get("path", "~")).strip() or "~"
        target = _expand_agent_path(raw_path, home)
        if not _is_readable_agent_path(target, home, app_dirs) or not target.is_dir():
            return (
                {"tool": tool, "summary": f"Checked {raw_path}", "detail": "Folder not accessible or missing"},
                {"error": f"Cannot list directory: {raw_path}"},
            )
        entries = []
        try:
            items = sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
        except OSError as exc:
            return (
                {"tool": tool, "summary": f"Checked {raw_path}", "detail": str(exc)},
                {"error": str(exc)},
            )
        for entry in items:
            if entry.name.startswith("."):
                continue
            kind = "app" if entry.suffix == ".app" else ("folder" if entry.is_dir() else "file")
            try:
                size_bytes = entry.stat().st_size if entry.is_file() else 0
            except OSError:
                size_bytes = 0
            entries.append(
                {
                    "name": entry.name,
                    "path": _display_rel_path(entry, home) if str(entry).startswith(str(home)) else str(entry),
                    "kind": kind,
                    "size": format_bytes(size_bytes) if size_bytes else "",
                }
            )
            if len(entries) >= 80:
                break
        return (
            {"tool": tool, "summary": f"Listed {raw_path}", "detail": f"{len(entries)} item(s)"},
            {"path": raw_path, "entries": entries},
        )

    if tool == "search_files":
        query = str(tool_call.get("query", "")).strip().lower()
        raw_root = str(tool_call.get("root", "")).strip()
        if not query:
            return (
                {"tool": tool, "summary": "Search skipped", "detail": "Empty query"},
                {"matches": []},
            )
        matches = []
        seen: set = set()

        # Always check app_dirs when no narrow root was forced.
        if not raw_root or raw_root in ("~", "/Applications", "~/Applications"):
            for app_dir in app_dirs:
                if not app_dir.is_dir():
                    continue
                try:
                    for entry in app_dir.iterdir():
                        if query in entry.name.lower():
                            key = str(entry)
                            if key not in seen:
                                seen.add(key)
                                matches.append(
                                    {
                                        "name": entry.name,
                                        "path": key,
                                        "kind": "app" if entry.suffix == ".app" else ("folder" if entry.is_dir() else "file"),
                                    }
                                )
                except OSError:
                    pass

        if raw_root:
            r = _expand_agent_path(raw_root, home)
            roots = [r] if _is_readable_agent_path(r, home, app_dirs) and r.is_dir() else []
        else:
            roots = [
                d
                for d in (
                    home / "Desktop",
                    home / "Downloads",
                    home / "Documents",
                    home / "Movies",
                    home / "Pictures",
                    home / "Music",
                    home,
                )
                if d.is_dir()
            ]

        for root in roots:
            max_depth = 1 if root == home else 4
            root_parts = len(root.parts)
            for dirpath, dirnames, filenames in os.walk(root):
                cur = Path(dirpath)
                depth = len(cur.parts) - root_parts
                dirnames[:] = [
                    d
                    for d in dirnames
                    if not d.startswith(".")
                    and d not in _SENSITIVE_DIR_NAMES
                    and not (cur == home and d == "Library")
                    and not d.endswith(".app")
                ]
                for dname in list(dirnames):
                    if query in dname.lower():
                        full = cur / dname
                        key = str(full)
                        if key not in seen:
                            seen.add(key)
                            matches.append(
                                {
                                    "name": dname,
                                    "path": _display_rel_path(full, home) if key.startswith(str(home)) else key,
                                    "kind": "folder",
                                }
                            )
                for fname in filenames:
                    if fname.startswith("."):
                        continue
                    if query in fname.lower():
                        full = cur / fname
                        key = str(full)
                        if key not in seen:
                            seen.add(key)
                            matches.append(
                                {
                                    "name": fname,
                                    "path": _display_rel_path(full, home) if key.startswith(str(home)) else key,
                                    "kind": "file",
                                }
                            )
                if depth >= max_depth or len(matches) >= 30:
                    dirnames[:] = []
                if len(matches) >= 30:
                    break
            if len(matches) >= 30:
                break

        return (
            {"tool": tool, "summary": f"Searched for '{query}'", "detail": f"Found {len(matches)} match(es)"},
            {"matches": matches[:30]},
        )

    if tool == "inspect_app":
        target_q = str(tool_call.get("name_or_path", "") or tool_call.get("path", "") or tool_call.get("name", "")).strip()
        warnings = []
        installed = scan_installed_apps(app_dirs, now, warnings)
        rec = None
        q_low = target_q.lower()
        for candidate in installed.values():
            if candidate.path.lower() == q_low or candidate.name.lower() == q_low or q_low in candidate.name.lower():
                rec = candidate
                break
        if rec is None:
            p = _expand_agent_path(target_q, home)
            if p.exists() and p.suffix == ".app":
                aname, bid = read_app_bundle_info(p, warnings)
                rec = AppRecord(name=aname, path=str(p), bundle_id=bid, last_seen=now)
        if rec is None:
            return (
                {"tool": tool, "summary": f"Inspected app '{target_q}'", "detail": "Not found"},
                {"error": f"App not found: {target_q}"},
            )
        active_bids = {r.bundle_id.lower() for r in installed.values() if r.bundle_id and r.path != rec.path}
        leftovers = find_app_library_paths(rec, home, guard, active_bids)
        leftover_rows = [
            {"path": _display_rel_path(p, home), "label": lbl, "size": format_bytes(measure_path_size(p))}
            for p, _kind, lbl in leftovers
        ]
        return (
            {
                "tool": tool,
                "summary": f"Inspected {rec.name}",
                "detail": f"{rec.path} + {len(leftover_rows)} Library leftover(s)",
            },
            {
                "name": rec.name,
                "path": rec.path,
                "bundle_id": rec.bundle_id or "",
                "leftovers": leftover_rows,
            },
        )

    return (
        {"tool": tool, "summary": f"Unknown tool '{tool}'", "detail": "Ignored"},
        {"error": f"Unknown tool: {tool}"},
    )


def _is_safe_uninstall_app_path(app_path: Path, home: Path, app_dirs: Sequence[Path]) -> Optional[str]:
    """Return an error reason if app_path is not a safe user-removable .app, else None."""
    from macsweep.apps import read_app_bundle_info

    if not app_path.exists() or app_path.suffix != ".app":
        return "Not an existing .app bundle"
    try:
        resolved = app_path.resolve()
    except OSError:
        return "Unresolvable path"
    if str(resolved).startswith("/System/"):
        return "System application"
    if resolved.name.lower() == "macsweep.app":
        return "Cannot uninstall MacSweep itself"
    allowed_parents = [d.resolve() for d in app_dirs if d.exists()]
    if not any(parent in resolved.parents for parent in allowed_parents):
        return "App is outside Applications folders"
    warnings: List[str] = []
    _name, bundle_id = read_app_bundle_info(resolved, warnings)
    if bundle_id and (bundle_id.lower().startswith("com.apple.") or bundle_id.lower() == "com.macsweep.app"):
        return f"Protected bundle id ({bundle_id})"
    return None


def chat_with_local_ai(
    history: Sequence[Dict[str, str]],
    user_message: str,
    home: Path,
    guard: object,
    app_dirs: Optional[Sequence[Path]] = None,
    model: Optional[str] = None,
    base_url: str = DEFAULT_OLLAMA_URL,
    timeout: float = 120.0,
    max_steps: int = 5,
) -> AgentChatResult:
    """Multi-step local mini-agent via Ollama /api/chat with read-only tools and validated actions."""
    from macsweep.models import ActionKind, ActionTier
    from macsweep.safety import measure_path_size

    chosen = model or choose_smart_model(base_url=base_url) or choose_default_model(list_local_models(base_url=base_url))
    if not chosen:
        raise RuntimeError("No local Ollama model is running on http://127.0.0.1:11434.")

    resolved_app_dirs = list(app_dirs) if app_dirs is not None else [Path("/Applications"), home / "Applications"]
    top_folders = [
        _display_rel_path(d, home)
        for d in (home / "Desktop", home / "Downloads", home / "Documents", home / "Movies", home / "Pictures", home / "Music")
        if d.is_dir()
    ]

    system_prompt = (
        "You are MacSweep, a local macOS mini-agent that can inspect the user's Mac and safely organize, move, "
        "create folders, remove clutter, or uninstall non-system apps.\n\n"
        "AVAILABLE READ-ONLY TOOLS (call these FIRST whenever you need to find an app, check a folder, or verify paths):\n"
        "- list_apps: {\"tool\": \"list_apps\", \"query\": \"optional substring\"}\n"
        "- list_dir: {\"tool\": \"list_dir\", \"path\": \"~/Downloads or /Applications\"}\n"
        "- search_files: {\"tool\": \"search_files\", \"query\": \"filename or app name\", \"root\": \"optional folder\"}\n"
        "- inspect_app: {\"tool\": \"inspect_app\", \"name_or_path\": \"app name or /Applications/Foo.app\"}\n\n"
        "HOW TO RESPOND (ALWAYS return ONLY valid JSON):\n"
        "1) If you need to look up apps or files first, return:\n"
        "   {\"tool_calls\": [{\"tool\": \"...\", ...}]}\n"
        "2) Once you have the real paths (or if no lookup is needed), return:\n"
        "   {\n"
        "     \"title\": \"Short 2-5 word chat title\",\n"
        "     \"reply\": \"Clear, friendly plain-English reply describing what you found or changed.\",\n"
        "     \"actions\": [\n"
        "       {\"op\": \"mkdir\", \"dest\": \"~/Documents/NewFolder\", \"reason\": \"Create folder\"},\n"
        "       {\"op\": \"move\", \"src\": \"~/Downloads/file.pdf\", \"dest\": \"~/Documents/NewFolder/file.pdf\", \"reason\": \"Move file\"},\n"
        "       {\"op\": \"trash\", \"src\": \"~/Downloads/old.dmg\", \"reason\": \"Remove file reversibly\"},\n"
        "       {\"op\": \"uninstall_app\", \"src\": \"/Applications/Example.app\", \"reason\": \"Uninstall app and clean leftovers\"}\n"
        "     ]\n"
        "   }\n\n"
        "RULES:\n"
        "- NEVER say you cannot see an app or folder without calling list_apps, search_files, or list_dir first.\n"
        "- Always provide a concise 2-5 word \"title\" (e.g. \"Uninstall Mos App\", \"Organize Downloads\").\n"
        "- Only use real paths confirmed by tool results or the user. Never invent paths.\n"
        "- Never touch /System, com.apple.* apps, git repos, or credentials (~/.ssh, ~/.aws, Keychains).\n"
        "- If the user is only asking a question, set \"actions\" to [].\n"
        f"- User home folders: {', '.join(top_folders)}. App folders: /Applications, ~/Applications."
    )

    chat_messages: List[Dict[str, str]] = [{"role": "system", "content": system_prompt}]
    for msg in history[-12:]:
        role = msg.get("role", "")
        content = msg.get("content", "")
        if role in ("user", "assistant") and content:
            chat_messages.append({"role": role, "content": content})
    chat_messages.append({"role": "user", "content": user_message})

    agent_steps: List[Dict[str, str]] = []
    parsed: Dict[str, object] = {}
    last_raw_content = ""

    for step in range(max_steps):
        body = json.dumps(
            {
                "model": chosen,
                "messages": chat_messages,
                "format": "json",
                "stream": False,
                "options": {"temperature": 0.1},
            }
        ).encode("utf-8")

        req = urllib.request.Request(
            f"{base_url.rstrip('/')}/api/chat",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                envelope = json.loads(resp.read().decode("utf-8"))
        except (OSError, urllib.error.URLError, ValueError, TypeError) as exc:
            raise RuntimeError(f"Ollama chat request failed: {exc}") from exc

        raw_content = ""
        if isinstance(envelope.get("message"), dict):
            raw_content = str(envelope["message"].get("content", ""))
        elif isinstance(envelope.get("response"), str):
            raw_content = envelope["response"]
        last_raw_content = raw_content

        try:
            candidate = json.loads(raw_content)
        except (ValueError, TypeError):
            return AgentChatResult(
                model=chosen,
                reply=raw_content.strip() or "Done.",
                agent_steps=agent_steps,
            )

        if not isinstance(candidate, dict):
            return AgentChatResult(model=chosen, reply=str(candidate), agent_steps=agent_steps)

        tool_calls = candidate.get("tool_calls")
        if isinstance(tool_calls, list) and tool_calls and step < max_steps - 1:
            results_payload = []
            for tc in tool_calls[:4]:
                if not isinstance(tc, dict):
                    continue
                step_info, tool_out = _run_agent_tool(tc, home, resolved_app_dirs, guard)
                agent_steps.append(step_info)
                results_payload.append({"call": tc, "result": tool_out})
            chat_messages.append({"role": "assistant", "content": raw_content})
            chat_messages.append(
                {
                    "role": "user",
                    "content": (
                        "Tool results:\n"
                        + json.dumps(results_payload, indent=2)
                        + "\nNow either call another tool if needed, or return your final JSON with title, reply, and actions."
                    ),
                }
            )
            continue

        parsed = candidate
        break

    raw_title = str(parsed.get("title", "") or "").strip().strip('"').strip("'")
    ai_title = raw_title[:60] if raw_title else None
    reply = str(parsed.get("reply", "") or "").strip()
    raw_actions = parsed.get("actions", []) if isinstance(parsed.get("actions"), list) else []

    findings: List[Finding] = []
    mkdir_paths: List[Path] = []
    uninstall_apps: List[Path] = []
    skipped: List[str] = []

    for item in raw_actions:
        if not isinstance(item, dict):
            continue
        op = str(item.get("op", "")).strip().lower()
        src_str = str(item.get("src", "") or "").strip().rstrip("/")
        dest_str = str(item.get("dest", "") or "").strip().rstrip("/")
        reason = str(item.get("reason", "") or "").strip() or "Requested in Ask AI chat"

        if op == "mkdir":
            target_str = dest_str or src_str
            if not target_str:
                continue
            dest_path = _expand_agent_path(target_str, home)
            if not guard.is_safe_destination(dest_path):  # type: ignore[attr-defined]
                skipped.append(f"Unsafe folder destination: {target_str}")
                continue
            mkdir_paths.append(dest_path)
            continue

        if op == "uninstall_app":
            if not src_str:
                continue
            app_path = _expand_agent_path(src_str, home)
            err = _is_safe_uninstall_app_path(app_path, home, resolved_app_dirs)
            if err is not None:
                skipped.append(f"Protected app ({err}): {src_str}")
                continue
            uninstall_apps.append(app_path)
            continue

        if not src_str or op not in ("move", "trash"):
            continue
        src_path = _expand_agent_path(src_str, home)
        if not src_path.exists():
            skipped.append(f"Missing: {src_str}")
            continue
        blocked = guard.block_reason(src_path)  # type: ignore[attr-defined]
        if blocked is not None:
            skipped.append(f"Protected ({blocked}): {src_str}")
            continue

        size = measure_path_size(src_path)
        if op == "move":
            if not dest_str:
                skipped.append(f"Missing destination for {src_str}")
                continue
            dest_path = _expand_agent_path(dest_str, home)
            if dest_path.is_dir():
                dest_path = dest_path / src_path.name
            if not guard.is_safe_destination(dest_path):  # type: ignore[attr-defined]
                skipped.append(f"Unsafe destination: {dest_str}")
                continue
            findings.append(
                Finding(
                    path=src_path,
                    tier=ActionTier.ORGANIZE,
                    action=ActionKind.MOVE,
                    destination=dest_path,
                    rule="ai_chat",
                    reason=reason,
                    size_bytes=size,
                )
            )
        else:
            findings.append(
                Finding(
                    path=src_path,
                    tier=ActionTier.SAFE_JUNK,
                    action=ActionKind.TRASH,
                    rule="ai_chat",
                    reason=reason,
                    size_bytes=size,
                )
            )

    if not reply:
        total_ops = len(findings) + len(mkdir_paths) + len(uninstall_apps)
        reply = f"Applied {total_ops} change(s)." if total_ops else (last_raw_content.strip() or "Done.")

    return AgentChatResult(
        model=chosen,
        reply=reply,
        title=ai_title,
        findings=findings,
        mkdir_paths=mkdir_paths,
        uninstall_apps=uninstall_apps,
        skipped=skipped,
        agent_steps=agent_steps,
    )
