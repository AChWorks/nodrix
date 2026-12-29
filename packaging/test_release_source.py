"""Source archive identity checks against Git's native tree implementation."""
from pathlib import Path
import os
import runpy
import tarfile
import hashlib
import subprocess
import tempfile
import unittest

verify = runpy.run_path(str(Path(__file__).with_name("verify-release-source.py")))
unpack = verify["unpack"]
verify_source_tree = verify["verify_source_tree"]
verify_installers = verify["verify_installers"]
from release_installer import installer_assets, release_installer


class SourceTreeTest(unittest.TestCase):
    def test_notice_archive_ignores_path_time_and_permissions(self):
        build = runpy.run_path(str(Path(__file__).with_name("build-release.py")))
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "LICENSE"
            src.write_bytes(b"fixture notice")
            archives = []
            for i, mode in enumerate((0o600, 0o644)):
                src.chmod(mode)
                os.utime(src, (i, i))
                path = Path(tmp) / f"notices-{i}.tar.gz"
                with build["source_archive"](path) as archive:
                    build["add_notice"](archive, src, "fixture/LICENSE")
                with tarfile.open(path) as archive:
                    self.assertEqual(archive.extractfile("fixture/LICENSE").read(), src.read_bytes())
                    self.assertEqual(archive.getmember("fixture/LICENSE").mode, 0o644)
                archives.append(path.read_bytes())
            self.assertEqual(*archives)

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


class InstallerManifestTest(unittest.TestCase):
    def test_exact_role_assets_and_binding(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            source = root / "source"
            (source / "packaging").mkdir(parents=True)
            template = Path(__file__).with_name("install-release.sh.in").read_text()
            (source / "packaging/install-release.sh.in").write_text(template)
            roles = installer_assets("linux", "amd64")
            asset = "nodrix-linux-amd64"
            selected = {"bytes": 7, "sha256": hashlib.sha256(b"fixture").hexdigest()}
            manifest = {"release": {"os": "linux", "arch": "amd64", "version": "preview",
                                    "identity": selected}, "asset": asset,
                        "installers": roles.copy(), "artifacts": {name: {} for name in roles.values()}}
            for role, name in roles.items():
                (root / name).write_text(release_installer(role, "preview", asset, selected, template))
            verify_installers(root, source, manifest)
            del manifest["installers"]["agent"]
            with self.assertRaisesRegex(RuntimeError, "installer selection mismatch"):
                verify_installers(root, source, manifest)
            manifest["installers"] = roles
            name = roles["agent"]
            original = manifest["artifacts"].pop(name)
            with self.assertRaisesRegex(RuntimeError, "missing from artifact inventory"):
                verify_installers(root, source, manifest)
            manifest["artifacts"][name] = original
            (root / name).write_bytes((root / roles["controller"]).read_bytes())
            with self.assertRaisesRegex(RuntimeError, "does not bind selected role"):
                verify_installers(root, source, manifest)


if __name__ == "__main__":
    unittest.main()
