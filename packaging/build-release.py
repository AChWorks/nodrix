#!/usr/bin/env python3
"""Prepare private release-candidate evidence; never publish or install."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
from datetime import datetime, timezone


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
    with tarfile.open(out / "third-party-notices.tar.gz", "w:gz") as tar:
        for key in sorted(dirs):
            root = goroot if key == "go-toolchain" else roots[key]
            files = sorted({f for directory in dirs[key] for f in notice_files(directory)})
            if not files:
                raise RuntimeError("missing license/notice evidence for " + key)
            prefix = key if key == "go-toolchain" else key + "@" + deps[key]["Version"]
            entries[key] = []
            for f in files:
                name = prefix + "/" + str(f.relative_to(root))
                tar.add(f, arcname=name, recursive=False)
                entries[key].append(name)
        font = Path("cmd/nodrix/panel_assets/Vazirmatn-OFL.txt")
        tar.add(font, arcname="Vazirmatn/OFL.txt", recursive=False)
        tar.add("LICENSE", arcname="NODRIX/LICENSE", recursive=False)
    return entries


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version", required=True, help="intended release tag, not a published release")
    p.add_argument("--channel", choices=("stable", "preview"), required=True)
    p.add_argument("--output", type=Path, required=True, help="new candidate directory outside checkout")
    a = p.parse_args()
    root = Path(run("git", "rev-parse", "--show-toplevel").strip()).resolve()
    os.chdir(root)
    out = a.output.resolve()
    if out.is_relative_to(root):
        p.error("output must be outside the checkout")
    revision = run("git", "rev-parse", "HEAD").strip()
    tree = run("git", "rev-parse", "HEAD^{tree}").strip()
    if run("git", "status", "--porcelain"):
        p.error("build evidence requires an exact clean checkout")
    env = json.loads(run("go", "env", "-json", "GOOS", "GOARCH", "GOROOT"))
    out.mkdir(mode=0o700)
    pending = out / "INCOMPLETE"
    pending.touch()
    binary = out / ("nodrix-" + env["GOOS"] + "-" + env["GOARCH"] +
                    (".exe" if env["GOOS"] == "windows" else ""))
    subprocess.check_call(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=true",
                           "-o", str(binary), "./cmd/nodrix"])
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
    raw = identity(binary)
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
    ])
    write_json(out / "sbom.cdx.json", {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(),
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
        "revision": revision, "tree": tree, "asset": binary.name,
        "release": {"component": "nodrix", "version": a.version, "os": env["GOOS"], "arch": env["GOARCH"],
                    "identity": raw},
        "artifacts": {f.name: identity(f) for f in sorted(out.iterdir()) if f != pending},
        "license_evidence": "linked module notices collected; distribution and corresponding-source review pending"})
    (out / "SHA256SUMS").write_text("".join(
        identity(f)["sha256"] + "  " + f.name + "\n" for f in sorted(out.iterdir()) if f != pending),
        encoding="utf-8")
    pending.unlink()
    print("RELEASE_CANDIDATE_PREPARED", revision, tree, raw["sha256"], out)


if __name__ == "__main__":
    main()
