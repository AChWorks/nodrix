#!/usr/bin/env python3
"""Plan and run change-impact checks without installing tools or starting labs."""
import argparse
import json
import re
import shutil
from pathlib import Path
import subprocess
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
PACKAGING = ("python3", "-B", "-m", "unittest", "discover", "-s", "packaging", "-p", "test_*.py")
FIXTURE_TESTS = {
    # Local tests and the actual helper inputs they load transitively.
    "test-native-stl-managed.py": {
        "native-stl-managed.py", "native-composed-nodes.py",
        "native-connected-lifecycle.py", "native-unit-lifecycle.py", "installed-process.py",
    },
    "test-paired-receiver.py": {"paired-receiver.py"},
}
IMPACT = "validation/impact/"
CATALOG_CHECK = ["go", "test", "-count=1", "./cmd/nodrix", "-run",
                 "^TestPanel.*(Presentation|Catalog|Labels|Text)"]
META = {"achworks.yaml", ".gitignore", "LICENSE"}
SELECTOR = {"validation/check.py", "validation/test_check.py"}


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def changed(base):
    # No rename detection: old and new paths both affect validation.
    paths = git("diff", "--name-only", "-z", "--no-renames", base, "--").split(b"\0")
    paths += git("ls-files", "--others", "--exclude-standard", "-z").split(b"\0")
    return sorted({p.decode("utf-8", "surrogateescape") for p in paths if p})


def packages():
    decoder = json.JSONDecoder()
    raw = subprocess.check_output(["go", "list", "-json", "./..."], cwd=ROOT, text=True)
    result = []
    while raw.strip():
        raw = raw.lstrip()
        value, end = decoder.raw_decode(raw)
        result.append(value)
        raw = raw[end:]
    return result


def doc(path):
    return (path in META or path == "README.md" or path == "AGENTS.md"
            or (path.endswith(".md") and path.startswith(("docs/", "validation/"))))


def text_modes(base, paths):
    # A change to the selector itself must not use its own new logic to
    # narrow the accompanying application checks.
    if any(p in SELECTOR or p.startswith(IMPACT) for p in paths):
        return {}
    pairs = []
    for path in paths:
        if not path.endswith(".go") or path.startswith(IMPACT):
            continue
        source = ROOT / path
        if not source.is_file():
            continue
        previous = subprocess.run(["git", "show", f"{base}:{path}"], cwd=ROOT,
                                  capture_output=True)
        if previous.returncode != 0:
            continue  # new or renamed source, not a proved text-only edit
        try:
            pairs.append({"Path": path, "Before": previous.stdout.decode("utf-8"),
                          "After": source.read_text(encoding="utf-8")})
        except UnicodeError:
            continue
    if not pairs:
        return {}
    # Standard-library-only native Go syntax/token comparison; never run
    # it for Markdown-only work. Failure is conservative, not a skipped gate.
    try:
        result = subprocess.run(["go", "run", "./validation/impact"], cwd=ROOT,
                                input=json.dumps(pairs), text=True, capture_output=True)
        if result.returncode == 0:
            return json.loads(result.stdout)
    except (OSError, ValueError):
        pass
    print("Text-only classification unavailable; retaining ordinary validation.", flush=True)
    return {}


def classify(paths, graph=None):
    """Returns (Go package paths, packaging checks, selector checks, fixture paths, manual review)."""
    go_paths, fixtures, manual = set(), set(), set()
    package_checks = selector = full = False
    for path in paths:
        if doc(path):
            if path == "LICENSE":
                manual.add("Review matching distribution notices if the license changes.")
            if path == "achworks.yaml":
                manual.add("Review the descriptor against the Koinon schema.")
            continue
        if path in SELECTOR:
            selector = True
            continue
        if path.startswith(IMPACT):
            continue
        if path.startswith("validation/stage-a/"):
            # Concluded experiment; archived, not part of runtime validation.
            manual.add("Historical Stage A changes: verify the pinned reproduction reference.")
            continue
        if path == "scripts/install-preview.sh" or (path.startswith("packaging/") and not path.startswith("packaging/systemd/")):
            package_checks = True
            continue
        if path.startswith("validation/stage-b/") and not path.endswith(".go"):
            name = Path(path).name
            for test, inputs in FIXTURE_TESTS.items():
                if name == test or name in inputs:
                    fixtures.add(test)
            # Other fixtures can dynamically load installed-process helpers.
            if name in {"installed-process.py", "test-installed-process-lifecycle.py"}:
                manual.add("Opt-in installed-process lifecycle checks: see validation/stage-b/README.md; no automatic private PostgreSQL/process run.")
            manual.add("Inspect changed fixture syntax and select its documented isolated run if needed.")
            continue
        if path in {"go.mod", "go.sum", "go.work", "go.work.sum"}:
            full = package_checks = True
            continue
        if path.startswith(("cmd/", "internal/", "packaging/systemd/", "validation/stage-b/")):
            go_paths.add(path)
            if path.startswith("validation/stage-b/"):
                manual.add("Standalone tagged Go fixture changes need their documented opt-in validation.")
            if path.startswith("packaging/systemd/"):
                manual.add("Review native unit effects; isolated installation evidence when applicable.")
            continue
        # Unknown/configuration changes cannot silently become docs-only.
        full = package_checks = selector = True
        manual.add(f"Unclassified path: {path}; review its actual consumers.")
    if not (go_paths or full):
        return [], package_checks, selector, sorted(fixtures), sorted(manual)
    if full:
        return ["./..."], package_checks, selector, sorted(fixtures), sorted(manual)
    if graph is None:
        graph = packages()
    by_dir = {Path(p["Dir"]).relative_to(ROOT).as_posix(): p for p in graph}
    by_import = {p["ImportPath"]: p for p in graph}
    impacted, changed_runtime = set(), set()
    for path in go_paths:
        parent = Path(path).parent
        # Go source belongs to its exact package directory. Walking up
        # would hide a deleted or build-excluded nested Go package.
        if not path.endswith(".go"):
            while parent.as_posix() not in by_dir and parent != Path("."):
                parent = parent.parent
        p = by_dir.get(parent.as_posix())
        if p is None:
            # Includes deleted/renamed whole packages and build-excluded roots.
            return ["./..."], package_checks, selector, sorted(fixtures), sorted(manual)
        name = p["ImportPath"]
        impacted.add(name)
        if not path.endswith("_test.go"):
            changed_runtime.add(name)
    # Follow ordinary imports transitively, then include packages whose tests
    # import any changed runtime dependency. Test-only changes do not propagate.
    while True:
        added = {p["ImportPath"] for p in graph if set(p.get("Imports", [])) & changed_runtime}
        if added <= changed_runtime:
            break
        changed_runtime |= added
    impacted |= changed_runtime
    impacted |= {
        p["ImportPath"] for p in graph
        if set(p.get("TestImports", []) + p.get("XTestImports", [])) & changed_runtime
    }
    selected = sorted("./" + Path(by_import[name]["Dir"]).relative_to(ROOT).as_posix() for name in impacted)
    return selected, package_checks, selector, sorted(fixtures), sorted(manual)


def plan(paths, graph=None, modes=None):
    modes = modes or {}
    ordinary = [p for p in paths if modes.get(p) not in {"comment_or_format", "catalog_text"}]
    go, pkg, selector, fixtures, manual = classify(ordinary, graph)
    commands = []
    if any(p.startswith(IMPACT) for p in paths) and "./..." not in go and "./validation/impact" not in go:
        commands.append(["go", "test", "./validation/impact"])
    if any(modes.get(p) == "catalog_text" for p in paths) and "./..." not in go and "./cmd/nodrix" not in go:
        commands.append(list(CATALOG_CHECK))
    if selector:
        commands.append(["python3", "-B", "-m", "unittest", "discover", "-s", "validation", "-p", "test_check.py"])
    if pkg:
        commands.append(list(PACKAGING))
    if go:
        if go == ["./..."]:
            commands.append(["go", "mod", "verify"])
        commands.append(["go", "vet", *go])
        commands.append(["go", "test", "-race", "-vet=off", "-count=1", *go])
        manual.append("Select applicable opt-in browser, database, native or release qualification; default skips are not evidence.")
    for f in fixtures:
        commands.append(["python3", "-B", f"validation/stage-b/{f}"])
    return {"paths": paths, "nonfunctional": {p: modes[p] for p in paths
             if modes.get(p) in {"comment_or_format", "catalog_text"}},
            "commands": commands, "manual": manual}


def markdown_lines(path):
    """Yield Markdown outside fenced code; this is a local inline-link check."""
    fence = None
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^\s*(`{3,}|~{3,})", line)
        if match:
            token = match.group(1)
            if fence is None:
                fence = token
            elif token[0] == fence[0] and len(token) >= len(fence):
                fence = None
            continue
        if fence is None:
            yield line


def anchors(path):
    seen, result = {}, set()
    for line in markdown_lines(path):
        heading = re.match(r"^#{1,6}\s+(.+)$", line)
        if heading:
            slug = re.sub(r"[^\w -]", "", heading.group(1).lower()).replace(" ", "-")
            number = seen.get(slug, 0)
            seen[slug] = number + 1
            result.add(slug if number == 0 else f"{slug}-{number}")
    return result


def check_links():
    """Check current tracked/new Markdown inline relative links, not external URLs."""
    entries = git("ls-files", "--cached", "--others", "--exclude-standard", "-z").split(b"\0")
    paths = sorted({ROOT / p.decode("utf-8", "surrogateescape") for p in entries if p.endswith(b".md")})
    cache, problems, count = {}, [], 0
    for path in paths:
        if not path.is_file():
            continue
        for line in markdown_lines(path):
            for target in re.findall(r"\]\(([^)\s]+)\)", line):
                url = urlsplit(target)
                if url.scheme or url.netloc or target.startswith("/"):
                    continue
                local = (path.parent / unquote(url.path)).resolve() if url.path else path
                count += 1
                if not local.exists():
                    problems.append(f"{path.relative_to(ROOT)}: {target}")
                elif url.fragment and local.suffix == ".md" and local.is_file():
                    if local not in cache:
                        cache[local] = anchors(local)
                    if unquote(url.fragment) not in cache[local]:
                        problems.append(f"{path.relative_to(ROOT)}: {target}")
    if problems:
        raise SystemExit("Broken local Markdown links:\n" + "\n".join(problems))
    print(f"Local Markdown inline links: {count} checked")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, help="comparison commit, usually the merge base with the target")
    parser.add_argument("--run", action="store_true", help="execute selected local checks; default is plan only")
    args = parser.parse_args()
    base = git("rev-parse", "--verify", "--end-of-options", args.base + "^{commit}").decode().strip()
    paths = changed(base)
    result = plan(paths, modes=text_modes(base, paths))
    print(json.dumps(result, indent=2), flush=True)
    if args.run:
        subprocess.run(["git", "diff", "--check", base, "--"], cwd=ROOT, check=True)
        check_links()
        # Parse changed Python without creating .pyc. Shell/browser syntax is
        # checked only when its actual interpreter is installed and selected.
        for path in paths:
            source = ROOT / path
            if path.endswith(".py") and source.is_file():
                compile(source.read_bytes(), path, "exec")
            elif path.endswith(".sh") and source.is_file():
                subprocess.run(["bash", "-n", path], cwd=ROOT, check=True)
            elif path.endswith((".mjs", ".js")) and source.is_file():
                if shutil.which("node"):
                    subprocess.run(["node", "--check", path], cwd=ROOT, check=True)
                else:
                    print(f"Not checked (node unavailable): {path}")
        for cmd in result["commands"]:
            subprocess.run(cmd, cwd=ROOT, check=True)
        print("Selected local checks completed; review manual items before acceptance.")


if __name__ == "__main__":
    main()
