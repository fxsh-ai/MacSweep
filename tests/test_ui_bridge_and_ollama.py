"""Tests for per-item/per-run undo history, UI act bridge, desktop duplicate app, and Ollama advisor."""

from __future__ import annotations

import io
import json
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from macsweep.cli import main
from macsweep.models import ActionKind, ActionTier, Finding
from macsweep.ollama import advise_review_items, list_local_models
from macsweep.safety import SafetyGuard


class _FakeResponse:
    def __init__(self, payload: dict) -> None:
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *args: object) -> None:
        pass


class UiBridgeAndOllamaTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.home = self.root / "home"
        self.apps_dir = self.root / "Applications"
        self.state_dir = self.home / ".local/state/macsweep"
        self.home.mkdir()
        self.apps_dir.mkdir()
        self.now = 1_800_000_000.0

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_per_item_undo_and_specific_run_history(self) -> None:
        f1 = self.home / "one.txt"
        f2 = self.home / "two.txt"
        f1.write_text("first", encoding="utf-8")
        f2.write_text("second", encoding="utf-8")

        # Quarantine both via `act` (creates two runs).
        for f in (f1, f2):
            out = io.StringIO()
            rc = main(
                ["act", "--path", str(f), "--action", "trash", "--json"],
                home=self.home,
                app_dirs=[self.apps_dir],
                state_dir=self.state_dir,
                now=self.now,
                out=out,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.getvalue())["status"], "applied")

        self.assertFalse(f1.exists())
        self.assertFalse(f2.exists())

        # History lists both runs newest-first with restorable=True.
        hist_out = io.StringIO()
        self.assertEqual(
            main(
                ["history", "--json"],
                home=self.home,
                app_dirs=[self.apps_dir],
                state_dir=self.state_dir,
                now=self.now,
                out=hist_out,
            ),
            0,
        )
        runs = json.loads(hist_out.getvalue())["runs"]
        self.assertEqual(len(runs), 2)
        older_run = runs[1]
        self.assertEqual(older_run["items"][0]["src"], str(f1))
        self.assertTrue(older_run["items"][0]["restorable"])

        # Restore ONLY f1 from the older run by run-id + src.
        undo_out = io.StringIO()
        rc_undo = main(
            ["undo", "--run-id", older_run["run_id"], "--src", str(f1), "--json"],
            home=self.home,
            app_dirs=[self.apps_dir],
            state_dir=self.state_dir,
            now=self.now + 5,
            out=undo_out,
        )
        self.assertEqual(rc_undo, 0)
        self.assertEqual(json.loads(undo_out.getvalue())["results"][0]["status"], "restored")
        self.assertEqual(f1.read_text(encoding="utf-8"), "first")
        self.assertFalse(f2.exists())

    def test_act_blocks_protected_path(self) -> None:
        secret = self.home / ".ssh/id_ed25519"
        secret.parent.mkdir(parents=True)
        secret.write_text("KEY", encoding="utf-8")

        out = io.StringIO()
        rc = main(
            ["act", "--path", str(secret), "--action", "trash", "--json"],
            home=self.home,
            app_dirs=[self.apps_dir],
            state_dir=self.state_dir,
            now=self.now,
            out=out,
        )
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out.getvalue())["status"], "blocked")
        self.assertTrue(secret.exists())

    def test_duplicate_desktop_app_flagged_for_review(self) -> None:
        installed = self.apps_dir / "Simulator.app/Contents/Info.plist"
        installed.parent.mkdir(parents=True)
        with open(installed, "wb") as handle:
            plistlib.dump({"CFBundleIdentifier": "com.example.sim", "CFBundleName": "Simulator"}, handle)

        desktop_copy = self.home / "Desktop/Simulator.app/Contents"
        desktop_copy.mkdir(parents=True)
        (desktop_copy / "stub").write_text("x", encoding="utf-8")

        out = io.StringIO()
        self.assertEqual(
            main(
                ["scan", "--json"],
                home=self.home,
                app_dirs=[self.apps_dir],
                state_dir=self.state_dir,
                now=self.now,
                out=out,
            ),
            0,
        )
        review = json.loads(out.getvalue())["review"]
        rules = {item["path"]: item["rule"] for item in review}
        self.assertEqual(rules.get(str(self.home / "Desktop/Simulator.app")), "duplicate_desktop_app")

    def test_ollama_lists_models_and_parses_conservative_advice(self) -> None:
        tags_resp = _FakeResponse({"models": [{"name": "qwen3-coder:30b"}, {"name": "gemma3:4b"}]})
        with mock.patch("macsweep.ollama.urllib.request.urlopen", return_value=tags_resp):
            models = list_local_models()
        self.assertEqual(models, ["gemma3:4b", "qwen3-coder:30b"])

        finding = Finding(
            path=self.home / "APCSP Exam Project.mov",
            tier=ActionTier.REVIEW,
            action=ActionKind.REVIEW_ONLY,
            suggested_action=ActionKind.MOVE,
            rule="loose_home_file",
            reason="Loose file in home directory",
            size_bytes=12_000_000,
        )
        gen_resp = _FakeResponse(
            {
                "response": json.dumps(
                    {
                        "items": [
                            {
                                "id": 0,
                                "verdict": "archive",
                                "confidence": "high",
                                "summary": "Personal school project video; archive instead of trashing.",
                            }
                        ]
                    }
                )
            }
        )
        with mock.patch("macsweep.ollama.urllib.request.urlopen", return_value=gen_resp):
            advice = advise_review_items([finding], self.home, model="gemma3:4b")
        self.assertIn(str(finding.path), advice)
        self.assertEqual(advice[str(finding.path)].verdict, "archive")
        self.assertEqual(advice[str(finding.path)].confidence, "high")

        # Unknown verdict defaults safely to "keep".
        bad_verdict = _FakeResponse(
            {"response": json.dumps({"items": [{"id": 0, "verdict": "nuke", "confidence": "high", "summary": "x"}]})}
        )
        with mock.patch("macsweep.ollama.urllib.request.urlopen", return_value=bad_verdict):
            advice2 = advise_review_items([finding], self.home, model="gemma3:4b")
        self.assertEqual(advice2[str(finding.path)].verdict, "keep")


if __name__ == "__main__":
    unittest.main()
