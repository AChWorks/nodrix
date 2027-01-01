#!/usr/bin/env python3
"""Prepare private release-candidate evidence; never publish or install."""
import argparse
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
from contextlib import contextmanager
from datetime import datetime, timezone
# Do not create untracked bytecode in an exact source checkout.
sys.dont_write_bytecode = True
from release_identity import release_flags, update_generation
from release_installer import installer_assets, release_installer


def run(*args):
    return subprocess.check_output(args, text=True)


def identity(path):
    with path.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    return {"bytes": path.stat().st_size, "sha256": digest}


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def json_stream(raw):
    decoder = json.JSONDecoder()
    while raw.strip():
        obj, end = decoder.raw_decode(raw.lstrip())
        yield obj
        raw = raw.lstrip()[end:]


def notice_files(directory):
    # Do not mistake package source (e.g. notice_response.go) for a notice.
    pattern = re.compile(r"^(license|licence|copying|notice|copyright|patents)(?:[-_.].*)?$", re.I)
    return sorted(p for p in directory.iterdir()
                  if p.is_file() and p.suffix.lower() != ".go" and pattern.match(p.name))


@contextmanager
def source_archive(path):
    # Omit the output filename and wall clock from the gzip header.
    with path.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w") as archive:
            yield archive


def add_notice(archive, source, name):
    # Use the same regular-file metadata as the module source archive.
    with source.open("rb") as stream:
        member = tarfile.TarInfo(name)
        member.size = os.fstat(stream.fileno()).st_size
        member.mode = 0o644
        archive.addfile(member, stream)


def collect_notices(out, deps, packages, goroot):
    roots = {m["Path"]: Path(m["Dir"]) for m in
             (p["Module"] for p in packages if p.get("Module") and not p["Module"].get("Main"))
             if m.get("Dir")}
    dirs = {}
    for p in packages:
        if not p.get("Dir"):
            continue
        module = p.get("Module") or {}
        key = module.get("Path")
        if key in deps:
            root = roots[key]
        elif p.get("Goroot"):
            key, root = "go-toolchain", goroot
        else:
            continue
        current = Path(p["Dir"])
        if not current.is_relative_to(root):
            raise RuntimeError("package directory outside its recorded source root")
        while True:
            dirs.setdefault(key, set()).add(current)
            if current == root:
                break
            current = current.parent

    entries = {}
    with source_archive(out / "third-party-notices.tar.gz") as tar:
        for key in sorted(dirs):
            root = goroot if key == "go-toolchain" else roots[key]
            files = sorted({f for directory in dirs[key] for f in notice_files(directory)})
            if not files:
                raise RuntimeError("missing license/notice evidence for " + key)
            prefix = key if key == "go-toolchain" else key + "@" + deps[key]["Version"]
            entries[key] = []
            for f in files:
                name = prefix + "/" + str(f.relative_to(root))
                add_notice(tar, f, name)
                entries[key].append(name)
        font = Path("cmd/nodrix/panel_assets/Vazirmatn-OFL.txt")
        add_notice(tar, font, "Vazirmatn/OFL.txt")
        add_notice(tar, Path("cmd/nodrix/panel_assets/Lucide-LICENSE.txt"), "Lucide@1.89.0/LICENSE")
        add_notice(tar, Path("LICENSE"), "NODRIX/LICENSE")
    return entries


def proxy_escape(value):
    return "".join("!" + c.lower() if "A" <= c <= "Z" else c for c in value)


def go_mod_hash(path):
    # Go's dirhash.Hash1 for the single member named go.mod.
    raw_hash = hashlib.sha256(path.read_bytes()).hexdigest()
    return "h1:" + base64.b64encode(hashlib.sha256(
        (raw_hash + "  go.mod\n").encode()).digest()).decode()


def collect_module_source(out, deps, modcache):
    """Retain exact public Go module archives, not the developer's cache.

    The regular Go file-proxy layout can populate an empty module cache.
    Include the selected module graph's direct requirements as resolved by
    Go, without downloading or copying unrelated cached modules, credentials,
    sumdb state, VCS checkouts or the toolchain.
    """
    sums = {(path, version): digest for path, version, digest in
            (line.split() for line in Path("go.sum").read_text().splitlines())}
    source_root = (modcache / "cache" / "download").resolve()
    modules = list(json_stream(run("go", "mod", "download", "-json")))
    # Populate the verification graph even on a fresh developer cache.
    subprocess.check_call(["go", "mod", "verify"])
    inventory = []
    graph_metadata = []
    seen = set()
    with source_archive(out / "module-source.tar.gz") as tar:
        for m in sorted(modules, key=lambda m: (m["Path"], m["Version"])):
            path, version = m["Path"], m["Version"]
            key = (path, version)
            if (m.get("Error") or m.get("Replace") or key in seen or
                    not m.get("Sum") or not m.get("GoModSum") or
                    sums.get(key) != m["Sum"] or
                    sums.get((path, version + "/go.mod")) != m["GoModSum"]):
                raise RuntimeError("module source does not bind committed sums: " + path)
            seen.add(key)
            files = {}
            for field, suffix in (("Info", ".info"), ("GoMod", ".mod"), ("Zip", ".zip")):
                selected = Path(m[field])
                if (selected.is_symlink() or not selected.is_file() or
                        not selected.resolve().is_relative_to(source_root) or
                        selected.name != version + suffix or selected.parent.name != "@v"):
                    raise RuntimeError("invalid Go module source locator: " + path)
                member = "proxy/" + selected.resolve().relative_to(source_root).as_posix()
                if not member.startswith("proxy/") or member in files:
                    raise RuntimeError("invalid module source identity")
                files[member] = identity(selected)
                # Normalize metadata; the payload is the selected Go
                # proxy response, not any mutable owner-specific metadata.
                ti = tarfile.TarInfo(member)
                ti.size = files[member]["bytes"]
                ti.mode = 0o644
                with selected.open("rb") as f:
                    tar.addfile(ti, f)
            inventory.append({"path": path, "version": version, "sum": m["Sum"],
                              "go_mod_sum": m["GoModSum"], "files": files})
        sources = {(m["path"], m["version"]): m["sum"] for m in inventory}
        if not all(sources.get((path, m["Version"])) == m.get("Sum") for path, m in deps.items()):
            raise RuntimeError("linked module source coverage incomplete")
        # Graph verification can require older dependency go.mod files even
        # though their source ZIPs are not selected for the build. Include
        # the available committed checksum-bound metadata, not their
        # source ZIPs. The fresh-cache verifier establishes closure.
        for (path, mod_version), digest in sorted(sums.items()):
            if not mod_version.endswith("/go.mod"):
                continue
            version = mod_version.removesuffix("/go.mod")
            if (path, version) in seen:
                continue
            relative = Path(proxy_escape(path)) / "@v" / (proxy_escape(version) + ".mod")
            selected = source_root / relative
            # go.sum may retain versions whose metadata is not needed
            # for this graph. Do not require unrelated cache history.
            if not selected.exists():
                continue
            if (selected.is_symlink() or not selected.is_file() or
                    not selected.resolve().is_relative_to(source_root) or
                    go_mod_hash(selected) != digest):
                raise RuntimeError("unavailable checksum-bound graph metadata: " + path + "@" + version)
            member = "proxy/" + relative.as_posix()
            expected = identity(selected)
            ti = tarfile.TarInfo(member)
            ti.size = expected["bytes"]
            ti.mode = 0o644
            with selected.open("rb") as f:
                tar.addfile(ti, f)
            graph_metadata.append({"path": path, "version": version,
                                   "go_mod_sum": digest, "file": member,
                                   "identity": expected})
        raw = (json.dumps({"schema": 2, "modules": inventory, "graph_metadata": graph_metadata}, indent=2) + "\n").encode()
        ti = tarfile.TarInfo("module-source.json")
        ti.size = len(raw)
        ti.mode = 0o644
        tar.addfile(ti, io.BytesIO(raw))
    return {"artifact": "module-source.tar.gz", "format": "go-file-proxy-v2",
            "modules": len(inventory), "linked_modules": len(deps),
            "graph_metadata": len(graph_metadata)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version", required=True, help="intended release tag, not a published release")
    p.add_argument("--channel", choices=("stable", "preview"), required=True)
    p.add_argument("--notes", type=Path, help="optional UTF-8 release notes for offline or mirror checks")
    p.add_argument("--output", type=Path, required=True, help="new candidate directory outside checkout")
    a = p.parse_args()
    notes = a.notes.read_text(encoding="utf-8") if a.notes else ""
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    try:
        timestamp = datetime.now(timezone.utc) if epoch is None else datetime.fromtimestamp(int(epoch), timezone.utc)
    except (ValueError, OverflowError, OSError):
        p.error("SOURCE_DATE_EPOCH must represent a UTC timestamp in seconds")
    root = Path(run("git", "rev-parse", "--show-toplevel").strip()).resolve()
    os.chdir(root)
    out = a.output.resolve()
    if out.is_relative_to(root):
        p.error("output must be outside the checkout")
    revision = run("git", "rev-parse", "HEAD").strip()
    tree = run("git", "rev-parse", "HEAD^{tree}").strip()
    if run("git", "status", "--porcelain"):
        p.error("build evidence requires an exact clean checkout")
    env = json.loads(run("go", "env", "-json", "GOOS", "GOARCH", "GOROOT", "GOMODCACHE"))
    out.mkdir(mode=0o700)
    pending = out / "INCOMPLETE"
    pending.touch()
    binary = out / ("nodrix-" + env["GOOS"] + "-" + env["GOARCH"] +
                    (".exe" if env["GOOS"] == "windows" else ""))
    subprocess.check_call(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=true",
                           release_flags(a.version, a.channel), "-o", str(binary), "./cmd/nodrix"])
    info = json.loads(run("go", "version", "-m", "-json", str(binary)))
    settings = {s["Key"]: s["Value"] for s in info["Settings"]}
    if (settings.get("vcs.revision") != revision or settings.get("vcs.modified") != "false" or
            settings.get("GOOS") != env["GOOS"] or settings.get("GOARCH") != env["GOARCH"]):
        raise RuntimeError("binary identity does not match selected checkout/platform")
    deps = {m["Path"]: m for m in info.get("Deps", [])}
    if any(m.get("Replace") for m in deps.values()):
        raise RuntimeError("replacement source evidence is not implemented by this preparation tool")
    packages = list(json_stream(run("go", "list", "-mod=readonly", "-deps", "-json", "./cmd/nodrix")))
    listed = {(p["Module"]["Path"], p["Module"]["Version"]) for p in packages
              if p.get("Module") and not p["Module"].get("Main")}
    if listed != {(m["Path"], m["Version"]) for m in deps.values()}:
        raise RuntimeError("linked module inventory differs from selected package graph")
    notices = collect_notices(out, deps, packages, Path(env["GOROOT"]))
    module_source = collect_module_source(out, deps, Path(env["GOMODCACHE"]))
    raw = identity(binary)
    installers = installer_assets(env["GOOS"], env["GOARCH"])
    if installers:
        template = Path("packaging/install-release.sh.in").read_text(encoding="utf-8")
        for role, name in installers.items():
            launcher = out / name
            launcher.write_text(release_installer(role, a.version, binary.name, raw, template),
                                encoding="utf-8")
            launcher.chmod(0o755)
    components = []
    for name, m in sorted(deps.items()):
        components.append({"type": "library", "name": name, "version": m["Version"],
                           "properties": [{"name": "go:module:sum", "value": m.get("Sum", "")},
                                          {"name": "nodrix:notice:paths", "value": json.dumps(notices[name])}]})
    components.extend([
        {"type": "library", "name": "Go standard library", "version": info["GoVersion"],
         "properties": [{"name": "nodrix:notice:paths", "value": json.dumps(notices["go-toolchain"])}]},
        {"type": "library", "name": "Vazirmatn", "licenses": [{"license": {"id": "OFL-1.1"}}],
         "hashes": [{"alg": "SHA-256", "content": identity(Path("cmd/nodrix/panel_assets/Vazirmatn.woff2"))["sha256"]}],
         "properties": [{"name": "nodrix:notice:paths", "value": "Vazirmatn/OFL.txt"}]},
        {"type": "library", "name": "Lucide", "version": "1.89.0",
         "licenses": [{"license": {"id": "ISC"}}, {"license": {"id": "MIT"}}],
         "hashes": [{"alg": "SHA-256", "content": identity(Path("cmd/nodrix/panel_assets/panel_icons.html"))["sha256"]}],
         "properties": [{"name": "nodrix:notice:paths", "value": "Lucide@1.89.0/LICENSE"},
                        {"name": "nodrix:upstream:revision", "value": "e284334dbe0a2d4ec1d6656f829b9c86355b9d8a"}]},
    ])
    write_json(out / "sbom.cdx.json", {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"timestamp": timestamp.isoformat(),
                     "component": {"type": "application", "name": "NODRIX", "version": a.version,
                                   "licenses": [{"license": {"id": "AGPL-3.0-only"}}],
                                   "hashes": [{"alg": "SHA-256", "content": raw["sha256"]}]}},
        "components": components})
    write_json(out / "build-info.json", info)
    subprocess.check_call(["git", "archive", "--format=tar.gz", "--prefix=nodrix/",
                           "--output=" + str(out / "source.tar.gz"), revision])
    if run("git", "rev-parse", "HEAD").strip() != revision or run("git", "status", "--porcelain"):
        raise RuntimeError("checkout changed during preparation")
    write_json(out / "candidate.json", {"publication": "not_published", "intended_channel": a.channel,
        "update_generation": update_generation(root), "release_notes": notes,
        "revision": revision, "tree": tree, "asset": binary.name,
        "release": {"component": "nodrix", "version": a.version, "os": env["GOOS"], "arch": env["GOARCH"],
                    "identity": raw},
        "artifacts": {f.name: identity(f) for f in sorted(out.iterdir()) if f != pending},
        "installers": installers,
        "module_source": module_source,
        "license_evidence": "linked module notices and exact module source collected; distribution and corresponding-source review pending"})
    (out / "SHA256SUMS").write_text("".join(
        identity(f)["sha256"] + "  " + f.name + "\n" for f in sorted(out.iterdir()) if f != pending),
        encoding="utf-8")
    pending.unlink()
    print("RELEASE_CANDIDATE_PREPARED", revision, tree, raw["sha256"], out)


if __name__ == "__main__":
    main()
