#!/usr/bin/env python3
"""Regression tests for committed-source-only exports."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zipfile


ROOT = Path(__file__).resolve().parent.parent


class SourceExportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.repo = self.base / "repo"
        (self.repo / "scripts").mkdir(parents=True)
        (self.repo / "crates").mkdir()
        shutil.copy2(ROOT / "scripts/export-source.sh", self.repo / "scripts/export-source.sh")
        shutil.copy2(ROOT / ".gitignore", self.repo / ".gitignore")
        (self.repo / "crates/tracked.txt").write_text("committed\n", encoding="ascii")
        subprocess.run(["git", "init", "-q"], cwd=self.repo, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=self.repo, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=self.repo, check=True)
        subprocess.run(["git", "config", "core.precomposeunicode", "false"], cwd=self.repo, check=True)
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
        subprocess.run(["git", "add", "-f", "crates/database.redb"], cwd=self.repo, check=True)
        subprocess.run(["git", "commit", "-qm", "database fixture"], cwd=self.repo, check=True)
        result = self.run_export()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("prohibited generated or operational state", result.stdout)

    def test_uncommitted_source_is_rejected(self) -> None:
        (self.repo / "untracked-review.txt").write_text("dirty\n", encoding="ascii")
        result = self.run_export()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("clean, committed", result.stdout)

    def test_missing_tracked_source_is_rejected(self) -> None:
        (self.repo / "crates/tracked.txt").unlink()
        result = self.run_export()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("clean, committed", result.stdout)

    def test_staged_source_is_rejected(self) -> None:
        (self.repo / "crates/tracked.txt").write_text("changed\n", encoding="ascii")
        subprocess.run(["git", "add", "."], cwd=self.repo, check=True)
        result = self.run_export()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("clean, committed", result.stdout)

    def commit_blob(self, path: str) -> None:
        # Plumbing creates the exact Git tree even on a case-insensitive host.
        blob = subprocess.check_output(
            ["git", "hash-object", "-w", "--stdin"], input=b"fixture\n", cwd=self.repo
        ).decode().strip()
        subprocess.run(
            ["git", "update-index", "--add", "--cacheinfo", "100644", blob, path],
            cwd=self.repo, check=True,
        )
        subprocess.run(["git", "commit", "-qm", "path fixture"], cwd=self.repo, check=True)

    def test_case_colliding_committed_files_are_rejected(self) -> None:
        self.commit_blob("crates/TRACKED.txt")
        result = self.run_export()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("colliding paths", result.stdout)
        self.assertFalse((self.base / "export").exists())

    def test_case_colliding_directories_are_rejected(self) -> None:
        self.commit_blob("crates/Module/a.txt")
        self.commit_blob("crates/module/b.txt")
        result = self.run_export()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("colliding paths", result.stdout)

    def test_normalization_collisions_are_rejected(self) -> None:
        self.commit_blob("crates/caf\u00e9.txt")
        self.commit_blob("crates/cafe\u0301.txt")
        result = self.run_export()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("colliding paths", result.stdout)

    def test_committed_desktop_metadata_is_rejected(self) -> None:
        self.commit_blob("docs/.DS_Store")
        result = self.run_export()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("prohibited generated or operational state", result.stdout)

    def add_zip_metadata(self) -> None:
        # Minimal AppleDouble header bytes; source export never consumes them.
        metadata = b"\x00\x05\x16\x07\x00\x02\x00\x00" + bytes(18)
        for relative in ("__MACOSX/._README.md", "docs/__MACOSX/._review.md", "crates/._tracked.txt"):
            path = self.repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(metadata)

    def test_appledouble_does_not_dirty_or_enter_source_export(self) -> None:
        self.add_zip_metadata()
        self.assertEqual(subprocess.check_output(
            ["git", "status", "--porcelain=v1"], cwd=self.repo,
        ), b"")
        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stdout)
        exported = self.base / "export"
        self.assertFalse(any(p.name == "__MACOSX" or p.name.startswith("._")
                             for p in exported.rglob("*")))
        self.assertEqual((exported / "crates/tracked.txt").read_bytes(), b"committed\n")

    def test_zip_metadata_does_not_hide_untracked_source(self) -> None:
        self.add_zip_metadata()
        (self.repo / "crates/new.rs").write_text("fn new_source() {}\n", encoding="ascii")
        result = self.run_export()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("clean, committed", result.stdout)

    def test_zip_metadata_does_not_hide_modified_source(self) -> None:
        self.add_zip_metadata()
        (self.repo / "crates/tracked.txt").write_text("modified\n", encoding="ascii")
        result = self.run_export()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("clean, committed", result.stdout)

    def test_committed_appledouble_sidecar_is_rejected(self) -> None:
        self.commit_blob("docs/._review.md")
        result = self.run_export()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("prohibited generated or operational state", result.stdout)

    def test_committed_macos_metadata_directory_is_rejected(self) -> None:
        self.commit_blob("docs/__MACOSX/resource")
        result = self.run_export()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("prohibited generated or operational state", result.stdout)

    def run_zip_export(self, output: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.repo / "scripts/export-source.sh", "--zip", output], cwd=self.repo,
            text=True, capture_output=True, check=False,
        )

    def test_source_zip_matches_directory_export_and_repeats_exactly(self) -> None:
        self.add_zip_metadata()
        (self.repo / "fubix-data").mkdir()
        (self.repo / "fubix-data/shard-0.redb").write_bytes(b"runtime")
        self.assertEqual(self.run_export().returncode, 0)
        outputs = [self.base / "new parent/source.zip", self.base / "repeat.zip"]
        for output in outputs:
            result = self.run_zip_export(output)
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(outputs[0].read_bytes(), outputs[1].read_bytes())
        with zipfile.ZipFile(outputs[0]) as archive:
            self.assertIsNone(archive.testzip())
            self.assertEqual(archive.comment.decode(), subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=self.repo, text=True,
            ).strip())
            actual = {}
            for member in archive.infolist():
                self.assertTrue(member.filename.startswith("fubix/"))
                if not member.is_dir():
                    actual[member.filename.removeprefix("fubix/")] = archive.read(member)
            exported = self.base / "export"
            expected = {p.relative_to(exported).as_posix(): p.read_bytes()
                        for p in exported.rglob("*") if p.is_file()}
            self.assertEqual(actual, expected)
            mode = archive.getinfo("fubix/scripts/export-source.sh").external_attr >> 16
            self.assertTrue(mode & 0o111)

    def test_zip_extracted_checkout_with_appledouble_exports_unchanged_source(self) -> None:
        # Exercise an actual ZIP round trip, including disposable Git metadata,
        # then invoke the script from the untouched extraction.
        self.add_zip_metadata()
        package = self.base / "finder-fixture.zip"
        with zipfile.ZipFile(package, "w") as archive:
            for path in self.repo.rglob("*"):
                if path.is_file():
                    archive.write(path, path.relative_to(self.repo).as_posix())
        extracted = self.base / "extracted"
        with zipfile.ZipFile(package) as archive:
            archive.extractall(extracted)
        # zipfile extraction does not restore Unix execute bits. Restore the
        # committed mode so this fixture adds only packaging metadata.
        (extracted / "scripts/export-source.sh").chmod(0o755)
        output = self.base / "extracted-source.zip"
        result = subprocess.run(
            ["bash", extracted / "scripts/export-source.sh", "--zip", output],
            cwd=extracted, text=True, capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        with zipfile.ZipFile(output) as archive:
            self.assertEqual(archive.read("fubix/crates/tracked.txt"), b"committed\n")
            self.assertFalse(any("__MACOSX" in name or "/._" in name
                                 for name in archive.namelist()))

    def test_zip_does_not_hide_dirty_source_or_publish_partial_archive(self) -> None:
        self.add_zip_metadata()
        (self.repo / "crates/new.rs").write_text("dirty\n", encoding="ascii")
        output = self.base / "source.zip"
        result = self.run_zip_export(output)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("clean, committed", result.stderr)
        self.assertFalse(output.exists())

    def test_zip_rejects_committed_metadata_before_writing(self) -> None:
        self.commit_blob("docs/._review.md")
        output = self.base / "source.zip"
        result = self.run_zip_export(output)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("prohibited generated or operational state", result.stderr)
        self.assertFalse(output.exists())

    def test_zip_preserves_existing_empty_file_and_directory(self) -> None:
        for name, directory in (("existing.zip", False), ("existing-dir", True)):
            with self.subTest(directory=directory):
                output = self.base / name
                if directory:
                    output.mkdir()
                else:
                    output.touch()
                result = self.run_zip_export(output)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("refusing to overwrite", result.stderr)
                self.assertTrue(output.is_dir() if directory else output.read_bytes() == b"")

    def test_zip_preserves_dangling_symlink(self) -> None:
        output = self.base / "source.zip"
        target = self.base / "missing"
        output.symlink_to(target)
        result = self.run_zip_export(output)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing to overwrite", result.stderr)
        self.assertTrue(output.is_symlink())
        self.assertFalse(target.exists())

    def test_output_with_spaces_and_missing_parents(self) -> None:
        output = self.base / "new parent" / "source export"
        result = subprocess.run(
            [self.repo / "scripts/export-source.sh", output], cwd=self.repo,
            text=True, capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((output / "crates/tracked.txt").read_text(), "committed\n")

    def test_nonempty_destination_is_preserved(self) -> None:
        output = self.base / "export"
        output.mkdir()
        sentinel = output / "sentinel"
        sentinel.write_bytes(b"preserve")
        result = self.run_export()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing to overwrite", result.stdout)
        self.assertEqual(sentinel.read_bytes(), b"preserve")


if __name__ == "__main__":
    unittest.main()
