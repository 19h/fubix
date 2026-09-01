#!/usr/bin/env python3
"""Regression tests for committed-source-only exports."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent


class SourceExportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.repo = self.base / "repo"
        (self.repo / "scripts").mkdir(parents=True)
        (self.repo / "crates").mkdir()
        shutil.copy2(ROOT / "scripts/export-source.sh", self.repo / "scripts/export-source.sh")
        (self.repo / ".gitignore").write_text("fubix-data/\n__pycache__/\n", encoding="ascii")
        (self.repo / "crates/tracked.txt").write_text("committed\n", encoding="ascii")
        subprocess.run(["git", "init", "-q"], cwd=self.repo, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=self.repo, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=self.repo, check=True)
        subprocess.run(["git", "add", "."], cwd=self.repo, check=True)
        subprocess.run(["git", "commit", "-qm", "fixture"], cwd=self.repo, check=True)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def run_export(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.repo / "scripts/export-source.sh", self.base / "export"],
            cwd=self.repo,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )

    def test_export_contains_only_the_commit_tree(self) -> None:
        (self.repo / "fubix-data").mkdir()
        (self.repo / "fubix-data/database.redb").write_bytes(b"secret operational state")
        (self.repo / "scripts/__pycache__").mkdir()
        (self.repo / "scripts/__pycache__/cache.pyc").write_bytes(b"cache")
        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stdout)
        exported = self.base / "export"
        self.assertTrue((exported / "crates/tracked.txt").is_file())
        self.assertFalse((exported / ".git").exists())
        self.assertFalse((exported / "fubix-data").exists())
        self.assertFalse(any(exported.rglob("__pycache__")))

    def test_committed_unlisted_top_level_content_is_excluded(self) -> None:
        (self.repo / "operator-secrets").mkdir()
        (self.repo / "operator-secrets/config.toml").write_text("token = 'no'\n", encoding="ascii")
        subprocess.run(["git", "add", "operator-secrets"], cwd=self.repo, check=True)
        subprocess.run(["git", "commit", "-qm", "operator fixture"], cwd=self.repo, check=True)
        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertFalse((self.base / "export/operator-secrets").exists())

    def test_committed_database_inside_an_allowed_root_is_rejected(self) -> None:
        (self.repo / "crates/database.redb").write_bytes(b"operational state")
        subprocess.run(["git", "add", "crates/database.redb"], cwd=self.repo, check=True)
        subprocess.run(["git", "commit", "-qm", "database fixture"], cwd=self.repo, check=True)
        result = self.run_export()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("prohibited generated or operational state", result.stdout)

    def test_uncommitted_source_is_rejected(self) -> None:
        (self.repo / "untracked-review.txt").write_text("dirty\n", encoding="ascii")
        result = self.run_export()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("clean, committed", result.stdout)


if __name__ == "__main__":
    unittest.main()
