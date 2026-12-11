"""Local Ollama advisory helper for ambiguous Needs Review items (strictly read-only)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from macsweep.models import Finding, format_bytes

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
PREFERRED_FAST_MODELS = ("gemma3:4b", "llama3.2:3b", "qwen2.5:7b")


@dataclass(frozen=True)
class OllamaAdvice:
    """Read-only advisory verdict from a local Ollama model."""

    path: str
    verdict: str  # "trash" | "archive" | "keep"
    confidence: str  # "high" | "medium" | "low"
    summary: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "path": self.path,
            "verdict": self.verdict,
            "confidence": self.confidence,
            "summary": self.summary,
        }


def list_local_models(base_url: str = DEFAULT_OLLAMA_URL, timeout: float = 2.5) -> List[str]:
    """Return installed local Ollama model names, ordered with fast models first."""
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
) -> Dict[str, OllamaAdvice]:
    """Ask a local Ollama model for conservative advice on Needs Review metadata only."""
    if not items:
        return {}

    chosen_model = model
    if not chosen_model:
        chosen_model = choose_default_model(list_local_models(base_url=base_url))
    if not chosen_model:
        raise RuntimeError("No local Ollama model is available on http://127.0.0.1:11434.")

    item_rows = [
        {
            "id": idx,
            "path": _display_rel_path(item.path, home),
            "size": format_bytes(item.size_bytes),
            "rule": item.rule,
            "reason": item.reason,
            "suggested_action": item.suggested_action.value if item.suggested_action else "review_only",
        }
        for idx, item in enumerate(items)
    ]

    prompt = (
        "You are a conservative macOS cleanup advisor. "
        "Review the JSON list of flagged files and folders (metadata only). "
        "When unsure or if a file looks personal (videos, projects, backups, code, browser profiles), "
        "recommend 'keep' or 'archive', NEVER 'trash'. "
        "For oversized active app caches (Spotify, Chrome), recommend 'keep' and tell the user to clear inside app settings. "
        "Return ONLY valid JSON of the form: "
        "{\"items\": [{\"id\": 0, \"verdict\": \"trash\"|\"archive\"|\"keep\", "
        "\"confidence\": \"high\"|\"medium\"|\"low\", \"summary\": \"One short plain sentence.\"}]}.\n\n"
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
    results: Dict[str, OllamaAdvice] = {}
    valid_verdicts = {"trash", "archive", "keep"}
    valid_conf = {"high", "medium", "low"}

    for entry in raw_list:
        if not isinstance(entry, dict):
            continue
        idx = entry.get("id")
        if not isinstance(idx, int) or idx < 0 or idx >= len(items):
            continue
        verdict = str(entry.get("verdict", "keep")).lower()
        if verdict not in valid_verdicts:
            verdict = "keep"
        conf = str(entry.get("confidence", "low")).lower()
        if conf not in valid_conf:
            conf = "low"
        summary = str(entry.get("summary", "")).strip() or "Review manually before removing."
        finding = items[idx]
        results[str(finding.path)] = OllamaAdvice(
            path=str(finding.path),
            verdict=verdict,
            confidence=conf,
            summary=summary,
        )
    return results
