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

    def test_snooze_and_unsnooze_round_trip_with_status_listing(self) -> None:
        item = self.home / "loose.txt"
        item.write_text("hi", encoding="utf-8")

        out_s = io.StringIO()
        rc = main(
            [
                "act",
                "--path",
                str(item),
                "--action",
                "snooze",
                "--title",
                "loose.txt",
                "--fingerprint",
                "fp-loose",
                "--json",
            ],
            home=self.home,
            app_dirs=[self.apps_dir],
            state_dir=self.state_dir,
            now=self.now,
            out=out_s,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out_s.getvalue())["status"], "snoozed")

        status_out = io.StringIO()
        main(
            ["status", "--json"],
            home=self.home,
            app_dirs=[self.apps_dir],
            state_dir=self.state_dir,
            now=self.now,
            out=status_out,
        )
        snoozed_items = json.loads(status_out.getvalue())["snoozed_items"]
        self.assertEqual(len(snoozed_items), 1)
        self.assertEqual(snoozed_items[0]["title"], "loose.txt")

        out_u = io.StringIO()
        rc_u = main(
            ["act", "--path", str(item), "--action", "unsnooze", "--fingerprint", "fp-loose", "--json"],
            home=self.home,
            app_dirs=[self.apps_dir],
            state_dir=self.state_dir,
            now=self.now,
            out=out_u,
        )
        self.assertEqual(rc_u, 0)
        self.assertEqual(json.loads(out_u.getvalue())["status"], "unsnoozed")

    def test_ai_command_executes_valid_move_and_blocks_protected_paths(self) -> None:
        dl = self.home / "Downloads"
        dl.mkdir()
        video = dl / "trading.webm"
        video.write_bytes(b"v" * 100)
        secret = self.home / ".ssh/id_ed25519"
        secret.parent.mkdir(parents=True)
        secret.write_text("SECRET", encoding="utf-8")

        fake_plan = _FakeResponse(
            {
                "response": json.dumps(
                    {
                        "actions": [
                            {
                                "op": "move",
                                "src": "~/Downloads/trading.webm",
                                "dest": "~/Documents/Trading/trading.webm",
                                "reason": "Move trading video as requested",
                            },
                            {
                                "op": "trash",
                                "src": "~/.ssh/id_ed25519",
                                "dest": None,
                                "reason": "Should be blocked by SafetyGuard",
                            },
                        ]
                    }
                )
            }
        )
        out = io.StringIO()
        with mock.patch("macsweep.ollama.urllib.request.urlopen", return_value=fake_plan):
            rc = main(
                ["command", "Move trading videos into Documents/Trading", "--model", "qwen3-coder:30b", "--json"],
                home=self.home,
                app_dirs=[self.apps_dir],
                state_dir=self.state_dir,
                now=self.now,
                out=out,
            )
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["applied_count"], 1)
        self.assertTrue((self.home / "Documents/Trading/trading.webm").exists())
        self.assertFalse(video.exists())
        self.assertTrue(secret.exists())
        self.assertTrue(any("Protected" in s for s in payload["skipped"]))

    def test_chat_conversation_persists_history_modifies_files_and_deletes(self) -> None:
        dl = self.home / "Downloads"
        dl.mkdir()
        note = dl / "notes.pdf"
        note.write_bytes(b"p" * 128)
        secret = self.home / ".ssh/id_ed25519"
        secret.parent.mkdir(parents=True)
        secret.write_text("KEY", encoding="utf-8")

        # Turn 1: Ask to move notes.pdf and attempt a protected path (blocked by SafetyGuard).
        turn1_resp = _FakeResponse(
            {
                "message": {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "reply": "I moved notes.pdf into Documents/Notes.",
                            "actions": [
                                {
                                    "op": "move",
                                    "src": "~/Downloads/notes.pdf",
                                    "dest": "~/Documents/Notes/notes.pdf",
                                    "reason": "Organize PDF note",
                                },
                                {
                                    "op": "trash",
                                    "src": "~/.ssh/id_ed25519",
                                    "dest": None,
                                    "reason": "Must be blocked",
                                },
                            ],
                        }
                    ),
                }
            }
        )
        out1 = io.StringIO()
        with mock.patch("macsweep.ollama.urllib.request.urlopen", return_value=turn1_resp):
            rc1 = main(
                [
                    "chat",
                    "--message",
                    "Move notes.pdf to Documents/Notes",
                    "--model",
                    "qwen3-coder:30b",
                    "--json",
                ],
                home=self.home,
                app_dirs=[self.apps_dir],
                state_dir=self.state_dir,
                now=self.now,
                out=out1,
            )
        self.assertEqual(rc1, 0)
        p1 = json.loads(out1.getvalue())
        chat_id = p1["chat"]["id"]
        self.assertTrue(chat_id)
        self.assertEqual(p1["applied_count"], 1)
        self.assertTrue((self.home / "Documents/Notes/notes.pdf").exists())
        self.assertFalse(note.exists())
        self.assertTrue(secret.exists())
        assistant_msg = p1["chat"]["messages"][-1]
        self.assertTrue(any("Protected" in s for s in assistant_msg["skipped"]))
        self.assertEqual(assistant_msg["content"], "I moved notes.pdf into Documents/Notes.")
        self.assertEqual(len(assistant_msg["modified_files"]), 1)
        self.assertEqual(assistant_msg["modified_files"][0]["file_name"], "notes.pdf")
        self.assertEqual(assistant_msg["modified_files"][0]["dest"], str(self.home / "Documents/Notes/notes.pdf"))
        self.assertIsNotNone(assistant_msg["run_id"])

        # Turn 2: Follow-up question in the same conversation (no file actions).
        turn2_resp = _FakeResponse(
            {
                "message": {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "reply": "It is now in ~/Documents/Notes/notes.pdf.",
                            "actions": [],
                        }
                    ),
                }
            }
        )
        out2 = io.StringIO()
        with mock.patch("macsweep.ollama.urllib.request.urlopen", return_value=turn2_resp):
            rc2 = main(
                [
                    "chat",
                    "--chat-id",
                    chat_id,
                    "--message",
                    "Where did you put it?",
                    "--model",
                    "qwen3-coder:30b",
                    "--json",
                ],
                home=self.home,
                app_dirs=[self.apps_dir],
                state_dir=self.state_dir,
                now=self.now + 10,
                out=out2,
            )
        self.assertEqual(rc2, 0)
        p2 = json.loads(out2.getvalue())
        self.assertEqual(p2["chat"]["id"], chat_id)
        self.assertEqual(len(p2["chat"]["messages"]), 4)
        self.assertEqual(p2["applied_count"], 0)

        # List saved chats via `macsweep chats --json`.
        list_out = io.StringIO()
        self.assertEqual(
            main(
                ["chats", "--json"],
                home=self.home,
                app_dirs=[self.apps_dir],
                state_dir=self.state_dir,
                now=self.now + 15,
                out=list_out,
            ),
            0,
        )
        chats_list = json.loads(list_out.getvalue())["chats"]
        self.assertEqual(len(chats_list), 1)
        self.assertEqual(chats_list[0]["id"], chat_id)
        self.assertEqual(len(chats_list[0]["messages"]), 4)

        # Delete the chat via `macsweep chats --delete <id> --json`.
        del_out = io.StringIO()
        self.assertEqual(
            main(
                ["chats", "--delete", chat_id, "--json"],
                home=self.home,
                app_dirs=[self.apps_dir],
                state_dir=self.state_dir,
                now=self.now + 20,
                out=del_out,
            ),
            0,
        )
        self.assertEqual(json.loads(del_out.getvalue())["chats"], [])

    def test_chat_mini_agent_uses_tools_generates_title_creates_folder_and_uninstalls_app(self) -> None:
        # Install a fake Mos.app inside ~/Applications + a Library cache leftover.
        user_apps = self.home / "Applications"
        mos_app = user_apps / "Mos.app"
        (mos_app / "Contents").mkdir(parents=True)
        with open(mos_app / "Contents/Info.plist", "wb") as fh:
            plistlib.dump({"CFBundleIdentifier": "com.caldis.Mos", "CFBundleName": "Mos"}, fh)
        leftover = self.home / "Library/Caches/com.caldis.Mos"
        leftover.mkdir(parents=True)
        (leftover / "cache.bin").write_bytes(b"x" * 64)

        # Step 1: Agent calls `list_apps` tool to locate Mos.
        step1_resp = _FakeResponse(
            {
                "message": {
                    "role": "assistant",
                    "content": json.dumps({"tool_calls": [{"tool": "list_apps", "query": "mos"}]}),
                }
            }
        )
        # Step 2: Agent returns AI-generated title, reply, mkdir, and uninstall_app actions.
        step2_resp = _FakeResponse(
            {
                "message": {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "title": "Uninstall Mos App",
                            "reply": "I found Mos.app, moved it out along with its Library cache, and created ~/Documents/Clean.",
                            "actions": [
                                {"op": "mkdir", "dest": "~/Documents/Clean", "reason": "Create requested folder"},
                                {"op": "uninstall_app", "src": str(mos_app), "reason": "Uninstall Mos"},
                            ],
                        }
                    ),
                }
            }
        )

        out = io.StringIO()
        trashed_apps = []

        def _fake_finder_trash(p: Path) -> bool:
            trashed_apps.append(p)
            p.rename(self.root / f"trashed_{p.name}")
            return True

        with (
            mock.patch("macsweep.ollama.urllib.request.urlopen", side_effect=[step1_resp, step2_resp]),
            mock.patch("macsweep.cli._trash_app_via_finder", side_effect=_fake_finder_trash),
        ):
            rc = main(
                [
                    "chat",
                    "--message",
                    "Delete the mos app and make a Documents/Clean folder",
                    "--model",
                    "qwen3-coder:30b",
                    "--json",
                ],
                home=self.home,
                app_dirs=[self.apps_dir, user_apps],
                state_dir=self.state_dir,
                now=self.now,
                out=out,
            )
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["chat"]["title"], "Uninstall Mos App")
        assistant_msg = payload["chat"]["messages"][-1]
        self.assertEqual(len(assistant_msg["agent_steps"]), 1)
        self.assertIn("mos", assistant_msg["agent_steps"][0]["summary"].lower())
        self.assertTrue((self.home / "Documents/Clean").is_dir())
        self.assertEqual(trashed_apps, [mos_app])
        self.assertFalse(mos_app.exists())
        self.assertFalse(leftover.exists())
        actions_seen = {m["action"] for m in assistant_msg["modified_files"]}
        self.assertIn("mkdir", actions_seen)
        self.assertIn("uninstall_app", actions_seen)
        self.assertIn("trash", actions_seen)


if __name__ == "__main__":
    unittest.main()
