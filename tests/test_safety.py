"""Safety boundary and AST structural invariant tests."""

from __future__ import annotations

import ast
import tempfile
import unittest
from pathlib import Path

from macsweep.safety import SafetyGuard

PACKAGE_DIR = Path(__file__).resolve().parent.parent / "macsweep"


class SafetyStructuralTests(unittest.TestCase):
    """AST checks guaranteeing macsweep never calls rmtree, shell=True, or unsafe unlink."""

    def test_no_rmtree_or_shell_true_anywhere_in_package(self) -> None:
        violations = []
        for py_file in sorted(PACKAGE_DIR.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if isinstance(func, ast.Attribute) and func.attr == "rmtree":
                    violations.append(f"{py_file.name}:{node.lineno}: forbidden rmtree call")
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        violations.append(f"{py_file.name}:{node.lineno}: forbidden shell=True")
        self.assertEqual(violations, [])

    def test_no_direct_unlink_or_remove_in_executor_or_scanners(self) -> None:
        banned_attrs = {"unlink", "remove", "rmdir"}
        allowed_files = {"state.py", "scheduler.py"}
        violations = []
        for py_file in sorted(PACKAGE_DIR.glob("*.py")):
            if py_file.name in allowed_files:
                continue
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if node.func.attr in banned_attrs:
                        violations.append(
                            f"{py_file.name}:{node.lineno}: direct .{node.func.attr}() forbidden outside state/scheduler"
                        )
        self.assertEqual(violations, [])


class SafetyGuardBehaviorTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.home = self.root / "home"
        self.home.mkdir()
        self.outside = self.root / "outside"
        self.outside.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_blocks_outside_home_and_system_paths(self) -> None:
        guard = SafetyGuard(self.home, mounted_images=set())
        ext_file = self.outside / "file.txt"
        ext_file.write_text("x", encoding="utf-8")
        self.assertIsNotNone(guard.block_reason(ext_file))
        self.assertIsNotNone(guard.block_reason(Path("/Applications/Safari.app")))
        self.assertIsNotNone(guard.block_reason(Path("relative/path.txt")))

    def test_blocks_symlink_escaping_home_but_allows_broken_symlink_in_downloads(self) -> None:
        guard = SafetyGuard(self.home, mounted_images=set())
        downloads = self.home / "Downloads"
        downloads.mkdir()

        ext_target = self.outside / "secret.txt"
        ext_target.write_text("secret", encoding="utf-8")
        escape_link = downloads / "escape.link"
        escape_link.symlink_to(ext_target)
        self.assertIn("outside home", guard.block_reason(escape_link) or "")

        broken_link = downloads / "broken.link"
        broken_link.symlink_to(self.home / "Downloads/does-not-exist")
        self.assertIsNone(guard.block_reason(broken_link))

    def test_blocks_git_repo_and_files_inside_git_repo(self) -> None:
        guard = SafetyGuard(self.home, mounted_images=set())
        repo = self.home / "Downloads/my-repo"
        (repo / ".git").mkdir(parents=True)
        nested = repo / "sub/file.dmg"
        nested.parent.mkdir(parents=True)
        nested.write_text("x", encoding="utf-8")

        self.assertIn("git", guard.block_reason(repo) or "")
        self.assertIn("git", guard.block_reason(nested) or "")

    def test_blocks_credentials_mounted_dmgs_protected_trees_and_keep_list(self) -> None:
        downloads = self.home / "Downloads"
        downloads.mkdir()
        env_file = downloads / ".env.local"
        env_file.write_text("API=1", encoding="utf-8")
        key_file = downloads / "server.pem"
        key_file.write_text("KEY", encoding="utf-8")
        mounted_dmg = downloads / "App.dmg"
        mounted_dmg.write_text("dmg", encoding="utf-8")
        kept_file = downloads / "important.zip"
        kept_file.write_text("zip", encoding="utf-8")
        movie = self.home / "Downloaded Movies/film.mkv"
        movie.parent.mkdir(parents=True)
        movie.write_text("mkv", encoding="utf-8")

        guard = SafetyGuard(
            self.home,
            keep_paths=[str(kept_file)],
            mounted_images={mounted_dmg.resolve()},
        )
        self.assertIsNotNone(guard.block_reason(env_file))
        self.assertIsNotNone(guard.block_reason(key_file))
        self.assertIn("mounted", guard.block_reason(mounted_dmg) or "")
        self.assertIn("keep", guard.block_reason(kept_file) or "")
        self.assertIsNotNone(guard.block_reason(movie))

    def test_code_root_loose_exception_only_allows_direct_children_not_git_repos(self) -> None:
        code_dir = self.home / "Documents/Code"
        code_dir.mkdir(parents=True)
        loose_log = code_dir / "debug.log"
        loose_log.write_text("log", encoding="utf-8")
        repo = code_dir / "hairday"
        (repo / ".git").mkdir(parents=True)

        guard = SafetyGuard(self.home, mounted_images=set())
        self.assertIsNotNone(guard.block_reason(loose_log, allow_code_root_loose=False))
        self.assertIsNone(guard.block_reason(loose_log, allow_code_root_loose=True))
        self.assertIsNotNone(guard.block_reason(repo, allow_code_root_loose=True))


if __name__ == "__main__":
    unittest.main()
