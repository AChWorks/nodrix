#!/usr/bin/env python3
"""Verify a private candidate's source inputs and rebuild with a fresh offline Go cache.

This is build/source evidence, not a license opinion, signature, installation
or publication. The selected compatible Go toolchain and native compiler
(if used by the original build) are prerequisites, not bundled artifacts.
"""
import argparse
import base64
import hashlib
import json
import os
import stat
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tarfile
import tempfile
# Do not create untracked bytecode in an exact source checkout.
sys.dont_write_bytecode = True
from release_identity import release_flags, update_generation
from release_installer import installer_assets, release_installer


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def identity(path):
    with path.open("rb") as f:
        return {"bytes": path.stat().st_size, "sha256": hashlib.file_digest(f, "sha256").hexdigest()}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def unpack(path, destination):
    # Only exact, independently hash-verified candidate archives. Still
    # reject archive traversal, links, devices and duplicate file members.
    with tarfile.open(path, "r:gz") as tar:
        files = set()
        for member in tar:
            name = PurePosixPath(member.name)
            require(not name.is_absolute() and ".." not in name.parts and
                    (member.isdir() or member.isfile()), "invalid source archive member")
            if member.isfile():
                require(member.name == name.as_posix() and member.name not in files,
                        "duplicate or ambiguous source archive member")
                files.add(member.name)
            tar.extract(member, destination, filter="data")
    return files


def verify_source_tree(work, files, expected):
    """Reconstruct the Git tree of the archived tracked files and modes.

    This binds the source to the independently accepted candidate tree, not
    just to its self-described archive checksum or its linked module graph.
    Git itself is not needed in the offline rebuild environment.
    """
    algorithm = {40: "sha1", 64: "sha256"}.get(len(expected))
    require(algorithm is not None and all(c in "0123456789abcdef" for c in expected),
            "invalid expected Git tree identity")
    require(files and all(name.startswith("nodrix/") for name in files),
            "unexpected source archive location")

    def object_hash(kind, size):
        digest = hashlib.new(algorithm)
        digest.update(kind + b" " + str(size).encode("ascii") + b"\0")
        return digest

    def tree(directory):
        entries = []
        for path in directory.iterdir():
            name = os.fsencode(path.name)
            if path.is_dir():
                child = tree(path)
                # Git does not track empty directories.
                if child is not None:
                    entries.append((name + b"/", b"40000", name, child))
            else:
                metadata = path.stat()
                mode = metadata.st_mode
                require(stat.S_ISREG(mode), "unexpected source tree file type")
                digest = object_hash(b"blob", metadata.st_size)
                with path.open("rb") as f:
                    for chunk in iter(lambda: f.read(1024 * 1024), b""):
                        digest.update(chunk)
                entries.append((name, b"100755" if mode & stat.S_IXUSR else b"100644",
                                name, digest.digest()))
        if not entries:
            return None
        data = b"".join(mode + b" " + name + b"\0" + digest
                        for _, mode, name, digest in sorted(entries))
        result = object_hash(b"tree", len(data))
        result.update(data)
        return result.digest()

    actual = tree(work / "nodrix")
    require(actual is not None and actual.hex() == expected,
            "source archive Git tree mismatch: expected " + expected +
            ", observed " + (actual.hex() if actual is not None else "empty"))
    return len(files)


def verify_installers(root, source_root, manifest):
    release = manifest["release"]
    expected = installer_assets(release["os"], release["arch"])
    require(manifest.get("installers") == expected, "installer selection mismatch")
    if not expected:
        return
    template = (source_root / "packaging/install-release.sh.in").read_text(encoding="utf-8")
    for role, name in expected.items():
        require(name in manifest["artifacts"], "installer missing from artifact inventory")
        rendered = release_installer(role, release["version"], manifest["asset"],
                                     release["identity"], template)
        require((root / name).read_bytes() == rendered.encode("utf-8"),
                "installer does not bind selected role, release and source template")
        print("RELEASE_INSTALLER_BINDING_PASS", role, name, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--go", type=Path, required=True,
                        help="explicit compatible installed Go toolchain executable")
    parser.add_argument("--scratch-parent", type=Path,
                        help="existing private build scratch parent (optional)")
    args = parser.parse_args()
    root = args.candidate.resolve(strict=True)
    go = args.go.resolve(strict=True)
    require(not (root / "INCOMPLETE").exists(), "incomplete candidate")
    manifest = read_json(root / "candidate.json")
    for name, expected in manifest["artifacts"].items():
        require(PurePosixPath(name).name == name and identity(root / name) == expected,
                "candidate member identity mismatch: " + name)
    source = manifest["module_source"]
    require(source["format"] == "go-file-proxy-v2" and
            source["artifact"] == "module-source.tar.gz", "unsupported module source evidence")
    info = read_json(root / "build-info.json")
    binary = root / manifest["asset"]
    observed = json.loads(subprocess.check_output([go, "version", "-m", "-json", binary], text=True))
    require(observed == info and identity(binary) == manifest["release"]["identity"],
            "selected executable identity mismatch")
    settings = {s["Key"]: s["Value"] for s in info["Settings"]}
    require(settings["vcs.revision"] == manifest["revision"] and settings["vcs.modified"] == "false",
            "executable source identity mismatch")
    require(subprocess.check_output([go, "version"], text=True).split()[2] == info["GoVersion"],
            "select the original compatible Go version")
    with tempfile.TemporaryDirectory(prefix="nodrix-source-rebuild-", dir=args.scratch_parent) as raw:
        work = Path(raw)
        source_files = unpack(root / "source.tar.gz", work)
        count = verify_source_tree(work, source_files, manifest["tree"])
        print("RELEASE_SOURCE_TREE_PASS", manifest["tree"], "files=" + str(count), flush=True)
        verify_installers(root, work / "nodrix", manifest)
        require(manifest["update_generation"] == update_generation(work / "nodrix"),
                "update generation differs from archived source")
        archive = unpack(root / source["artifact"], work / "modules")
        inventory = read_json(work / "modules" / "module-source.json")
        require(inventory["schema"] == 2 and len(inventory["modules"]) == source["modules"] and
                len(inventory["graph_metadata"]) == source["graph_metadata"],
                "module source inventory mismatch")
        sums = {(path, version): digest for path, version, digest in
                (line.split() for line in (work / "nodrix" / "go.sum").read_text().splitlines())}
        covered = {}
        files = {"module-source.json"}
        for mod in inventory["modules"]:
            key = mod["path"], mod["version"]
            require(key not in covered and sums.get(key) == mod["sum"] and
                    sums.get((key[0], key[1] + "/go.mod")) == mod["go_mod_sum"],
                    "module source checksum differs from committed source")
            covered[key] = mod["sum"]
            require(len(mod["files"]) == 3 and
                    {PurePosixPath(p).suffix for p in mod["files"]} == {".info", ".mod", ".zip"},
                    "incomplete module proxy response")
            for name, expected in mod["files"].items():
                require(name in archive and name.startswith("proxy/") and name not in files and
                        identity(work / "modules" / name) == expected, "module proxy member differs")
                files.add(name)
        metadata = set(covered)
        for mod in inventory["graph_metadata"]:
            key = mod["path"], mod["version"]
            name = mod["file"]
            require(key not in metadata and sums.get((key[0], key[1] + "/go.mod")) == mod["go_mod_sum"],
                    "graph metadata checksum differs from committed source")
            require(name in archive and name.startswith("proxy/") and name not in files and
                    name.endswith(".mod") and identity(work / "modules" / name) == mod["identity"],
                    "graph metadata member differs")
            raw_hash = hashlib.sha256((work / "modules" / name).read_bytes()).hexdigest()
            digest = "h1:" + base64.b64encode(hashlib.sha256(
                (raw_hash + "  go.mod\n").encode()).digest()).decode()
            require(digest == mod["go_mod_sum"], "graph metadata Go checksum differs")
            metadata.add(key)
            files.add(name)
        require(files == archive, "unlisted module source content")
        linked = {(m["Path"], m["Version"]): m["Sum"] for m in info.get("Deps", [])}
        require(len(linked) == source["linked_modules"] and
                all(covered.get(key) == value for key, value in linked.items()),
                "incomplete linked module source")
        # Read-only Go module verification uses the committed go.sum.
        # No remote proxy fallback, sumdb lookup, auto toolchain fetch,
        # ambient workspace or pre-existing module/build cache is used.
        env = dict(os.environ, GOENV="off", GOWORK="off", GOFLAGS="", GOTOOLCHAIN="local",
                   GOPROXY=(work / "modules" / "proxy").as_uri(), GONOPROXY="none",
                   GOPRIVATE="", GOSUMDB="off", GOMODCACHE=str(work / "modcache"),
                   GOCACHE=str(work / "buildcache"))
        for key in ("GOOS", "GOARCH", "CGO_ENABLED", "GOAMD64", "GOARM", "GOARM64",
                    "GO386", "GOMIPS", "GOMIPS64", "GOPPC64", "GORISCV64", "GOWASM",
                    "GOEXPERIMENT"):
            if key in settings:
                env[key] = settings[key]
        rebuilt = work / "rebuilt"
        cwd = work / "nodrix"
        original_mod = (cwd / "go.mod").read_bytes()
        original_sum = (cwd / "go.sum").read_bytes()
        subprocess.check_call([go, "mod", "verify"], cwd=cwd, env=env)
        subprocess.check_call([go, "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                               release_flags(manifest["release"]["version"], manifest["intended_channel"]),
                               "-o", rebuilt, "./cmd/nodrix"], cwd=cwd, env=env)
        subprocess.check_call([go, "mod", "verify"], cwd=cwd, env=env)
        require((cwd / "go.mod").read_bytes() == original_mod and
                (cwd / "go.sum").read_bytes() == original_sum,
                "offline rebuild changed committed module declarations")
        actual = json.loads(subprocess.check_output([go, "version", "-m", "-json", rebuilt], text=True))
        # Go can derive Main.Version from the original Git checkout. A
        # source archive deliberately lacks VCS metadata, so compare the
        # program/module path and dependencies, not that derived version.
        require(actual["GoVersion"] == info["GoVersion"] and actual["Path"] == info["Path"] and
                actual["Main"]["Path"] == info["Main"]["Path"],
                "offline rebuilt program identity differs")
        require(actual.get("Deps", []) == info.get("Deps", []),
                "offline rebuilt dependency identity differs")
        rebuilt_settings = {s["Key"]: s["Value"] for s in actual["Settings"]}
        require(all(rebuilt_settings.get(k) == v for k, v in settings.items()
                    if k != "vcs" and not k.startswith("vcs.")),
                "offline rebuilt build settings differ")
        print("SOURCE_BUILD_VERSION", "candidate=" + info["Main"]["Version"],
              "archive=" + actual["Main"]["Version"], flush=True)
        # This proves source build closure, not bit-for-bit reproducibility.
        print("OFFLINE_RELEASE_SOURCE_REBUILD_PASS", "modules=" + str(len(covered)),
              "linked=" + str(len(linked)), "graph_metadata=" + str(len(metadata)), "rebuilt_sha256=" + identity(rebuilt)["sha256"],
              flush=True)


if __name__ == "__main__":
    main()
