"""Source archive identity checks against Git's native tree implementation."""
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest

verify = runpy.run_path(str(Path(__file__).with_name("verify-release-source.py")))
unpack = verify["unpack"]
verify_source_tree = verify["verify_source_tree"]


class SourceTreeTest(unittest.TestCase):
    def fixture(self, base, algorithm):
        repo = base / "repo"
        repo.mkdir()

        def git(*args):
            return subprocess.check_output(["git", "-C", str(repo), *args],
                                           text=True).strip()

        git("init", "-q", "--object-format=" + algorithm)
        git("config", "core.filemode", "true")
        (repo / "LICENSE").write_text("synthetic license\n")
        (repo / "foo").mkdir()
        (repo / "foo" / "file").write_bytes(b"content\0")
        (repo / "foo.c").write_text("native Git directory ordering\n")
        (repo / "run").write_text("#!/bin/sh\n")
        (repo / "run").chmod(0o755)
        git("add", ".")
        expected = git("write-tree")
        archive = base / "source.tar.gz"
        git("archive", "--format=tar.gz", "--prefix=nodrix/",
            "--output=" + str(archive), expected)
        work = base / "unpacked"
        work.mkdir()
        files = unpack(archive, work)
        self.assertEqual(verify_source_tree(work, files, expected), 4)
        return work, files, expected

    def test_native_git_tree(self):
        for algorithm in ("sha1", "sha256"):
            with self.subTest(algorithm=algorithm), tempfile.TemporaryDirectory() as raw:
                self.fixture(Path(raw), algorithm)

    def test_missing_modified_added_and_mode_changed(self):
        for change in ("missing", "modified", "added", "mode"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as raw:
                work, files, expected = self.fixture(Path(raw), "sha1")
                src = work / "nodrix"
                if change == "missing":
                    (src / "LICENSE").unlink()
                    files.remove("nodrix/LICENSE")
                elif change == "modified":
                    (src / "foo.c").write_text("different source\n")
                elif change == "added":
                    (src / "extra").write_text("unexpected\n")
                    files.add("nodrix/extra")
                else:
                    (src / "run").chmod(0o644)
                with self.assertRaisesRegex(RuntimeError, "source archive Git tree mismatch"):
                    verify_source_tree(work, files, expected)

    def test_outside_source_and_invalid_identity(self):
        with tempfile.TemporaryDirectory() as raw:
            work, files, expected = self.fixture(Path(raw), "sha1")
            with self.assertRaisesRegex(RuntimeError, "unexpected source archive location"):
                verify_source_tree(work, files | {"outside"}, expected)
            with self.assertRaisesRegex(RuntimeError, "invalid expected Git tree identity"):
                verify_source_tree(work, files, "not-a-tree")


if __name__ == "__main__":
    unittest.main()
