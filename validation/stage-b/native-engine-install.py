#!/usr/bin/env python3
"""Qualify composed native-engine install and existing Journal migration.

Run only inside the explicitly selected dedicated NODRIX lab guest. The
caller supplies verified candidate/test binaries and exact release archives.
Creates a unique loopback-only fixture; never reconfigures or restarts the
live Agent/Controller, existing engine instances, or the guest. Failed
fixtures retain evidence for scoped reconciliation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import socket
import subprocess
import sys


def identity(path):
    with path.open("rb") as f:
        return {"bytes": path.stat().st_size,
                "sha256": hashlib.file_digest(f, "sha256").hexdigest()}


def write_new(path, data):
    with path.open("x") as f:
        os.chmod(path, 0o600)
        json.dump(data, f, indent=2)
        f.flush()
        os.fsync(f.fileno())


def run(*args):
    return subprocess.check_output([str(x) for x in args], text=True)


def require(value, reason):
    if not value:
        raise RuntimeError(reason)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--host", required=True)
    p.add_argument("--engine", choices=["backhaul", "frp"], required=True)
    p.add_argument("--user", required=True)
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("--unit-prefix", required=True)
    p.add_argument("--nodrix", type=Path, required=True)
    p.add_argument("--nodrix-sha256", required=True)
    p.add_argument("--engine-test", type=Path, required=True)
    p.add_argument("--engine-test-sha256", required=True)
    for name in ("old", "new"):
        p.add_argument("--"+name+"-archive", type=Path, required=True)
        p.add_argument("--"+name+"-sha256", required=True)
        p.add_argument("--"+name+"-tag", required=True)
        p.add_argument("--"+name+"-member", action="append", required=True,
                       metavar="COMPONENT=EXACT_MEMBER")
    a = p.parse_args()
    require(os.geteuid() == 0 and socket.gethostname() == a.host and
            Path("/root/nodrix-lab/SCOPE").read_text().strip() ==
            "AChWorks/nodrix#1 dedicated lab", "exact dedicated guest identity required")
    require(a.root.is_absolute() and a.root.parent == Path("/opt") and
            not a.root.exists() and a.root.name.startswith("nodrix-r1-"),
            "select a new dedicated fixture root in /opt")
    require(re.fullmatch(r"nodrix-r1-[a-z0-9-]+", a.unit_prefix),
            "select a dedicated fixture unit prefix")
    require(identity(a.nodrix)["sha256"] == a.nodrix_sha256 and
            identity(a.engine_test)["sha256"] == a.engine_test_sha256,
            "candidate or test artifact differs")
    account = pwd.getpwnam(a.user)
    require(account.pw_uid > 0 and account.pw_gid > 0,
            "existing unprivileged fixture account required")
    roles = ["backhaul"] if a.engine == "backhaul" else ["frps", "frpc"]
    archives = {}
    members = {}
    unit_paths = {}
    for version in ("old", "new"):
        path = getattr(a, version+"_archive")
        observed = identity(path)
        require(observed["sha256"] == getattr(a, version+"_sha256"),
                "selected archive differs")
        archives[version] = (path, observed, getattr(a, version+"_tag"))
        pairs = [entry.split("=", 1) for entry in getattr(a, version+"_member")]
        require(len(pairs) == len(roles) and all(len(pair) == 2 for pair in pairs),
                "select every role's exact archive member")
        members[version] = dict(pairs)
        require(set(members[version]) == set(roles), "wrong archive role mapping")
        for role in roles:
            unit = Path("/etc/systemd/system") / (
                a.unit_prefix+"-"+version+"-"+role+"@.service")
            require(not unit.exists() and not unit.is_symlink(), "fixture unit occupied")
            unit_paths[version, role] = unit
    # Preserve the exact selected guest's existing management and native
    # services, not a broad host inventory or a repair of foreign units.
    units = ["nodrix-agent.service", "nodrix-controller.service",
             "simple-tun-link-ipsec.service"]
    units += [line.split()[0] for line in run(
        "systemctl", "list-units", "--all", "--plain", "--no-legend",
        "nodrix-backhaul@*").splitlines()]
    def baseline():
        return {u: run("systemctl", "show", u, "-p", "ActiveState", "-p", "MainPID")
                for u in units}
    initial_runtime = baseline()
    os.umask(0o077)
    a.root.mkdir(mode=0o755)
    a.root.chmod(0o755)
    evidence = a.root / "evidence"
    evidence.mkdir(mode=0o700)
    root = a.root / "instances"
    root.mkdir(mode=0o755)
    root.chmod(0o755)
    store = a.root / "store"
    source = evidence / "source.json"
    write_new(source, {"node": "fixture", "epoch": "fixture-epoch",
                       "socket": str(a.root / "unused.sock"),
                       "journal": str(a.root / "unused-agent.db"),
                       "request_bytes": 1048576, "effect_timeout": "20s"})
    profile = {"root": str(root), "credentials": str(a.root / "credentials"),
               "systemctl": "/usr/bin/systemctl", "ss": "/usr/bin/ss",
               "engine_uid": account.pw_uid, "engine_gid": account.pw_gid,
               "observe_interval": "100ms"}
    all_receipts = {}
    all_plans = {}

    def cli(plan, name, action, success=True):
        plan_path = evidence / (name+".plan.json")
        write_new(plan_path, plan)
        r = subprocess.run([str(a.nodrix), "deployment-local", "-plan",
                            str(plan_path), "-action", action],
                           capture_output=True, text=True, timeout=120)
        (evidence / (name+".stdout.json")).write_text(r.stdout)
        (evidence / (name+".stderr.log")).write_text(r.stderr)
        require((r.returncode == 0) == success,
                "unexpected CLI result; inspect "+str(evidence / (name+".stderr.log")))
        return json.loads(r.stdout)

    for version in ("old", "new"):
        archive, archive_id, tag = archives[version]
        old_id = identity(source)
        selected_targets = []
        for role in roles:
            target = {"component": role, "member": members[version][role],
                      "template": str(unit_paths[version, role])}
            if version == "old":
                target["initial_profile"] = profile
            selected_targets.append(target)
        dest = evidence / ("prepared-"+version)
        plan = {"store": str(store), "source": str(source),
                "expected_configuration": old_id, "directory": str(dest),
                "release": {"Component": a.engine, "Version": tag,
                            "OS": "linux", "Arch": "amd64", "Identity": archive_id},
                "sources": [{"Kind": "local", "Locator": str(evidence / "absent-source")},
                            {"Kind": "local", "Locator": str(archive)}],
                "targets": selected_targets}
        # Exercise the actual all-target preflight against a foreign
        # fixture fragment before any other selected unit publication.
        if version == "new":
            foreign = unit_paths[version, roles[-1]]
            with foreign.open("x") as f:
                f.write("[Service]\nType=oneshot\nExecStart=/usr/bin/true\n")
            foreign_id = identity(foreign)
            failed = cli(plan, "foreign-conflict", "native-engine-install-prepare", False)
            require(failed.get("configuration") is None and not dest.exists(),
                    "configuration published after foreign conflict")
            require(identity(foreign) == foreign_id, "foreign fragment changed")
            require(all(not unit_paths[version, role].exists() for role in roles[:-1]),
                    "another selected unit was published before conflict")
            foreign.unlink()  # Only this invocation-created disposable collision.
            run("systemctl", "daemon-reload")
            print("FOREIGN_TEMPLATE_PREFLIGHT_PASS", flush=True)
        receipt = cli(plan, "install-"+version, "native-engine-install-prepare")
        all_receipts[version] = receipt
        all_plans[version] = plan
        require(identity(source) == old_id and not (a.root / "unused-agent.db").exists(),
                "preparation changed source or initialized Agent journal")
        archive_receipt = receipt["archive"]
        require(archive_receipt["archive"]["identity"] == archive_id and
                archive_receipt["attempts"][0]["state"] == "failed" and
                archive_receipt["attempts"][-1]["state"] == "verified_bytes",
                "offline source fallback not observed")
        for target, member in zip(receipt["targets"], archive_receipt["members"], strict=True):
            role = target["component"]
            require(member["name"] == members[version][role] and
                    member["installed"]["published"] and member["installed"]["durable"] and
                    target["selection"]["binary"] == member["installed"]["path"] and
                    identity(Path(target["selection"]["binary"])) == member["identity"] and
                    target["unit"]["ownership"]["origin"] == "installed" and
                    target["unit"]["native_path"] == str(unit_paths[version, role]) and
                    identity(unit_paths[version, role])["sha256"] == target["selection"]["template_digest"],
                    "acquisition, selection or admitted native unit identity mismatch")
            if version == "new":
                require(member["installed"]["reused"],
                        "failed exact preparation did not reuse acquired bytes")
            print("NATIVE_INSTALL_SELECTION_PASS", version, role,
                  member["identity"]["sha256"], flush=True)
        prepared = receipt["configuration"]["configuration"]
        require(prepared["state"] == "configuration_published",
                "new Agent configuration not published")
        source = Path(prepared["configuration_path"])
        require(identity(source) == prepared["configuration_identity"],
                "prepared configuration identity differs")
        require(initial_runtime == baseline(), "unrelated runtime changed during preparation")
        # No fixture process should be active before the Journal test.
        for line in run("systemctl", "list-units", "--all", "--plain", "--no-legend",
                        a.unit_prefix+"-*").splitlines():
            require(line.split()[2] != "active", "preparation activated native instance")
    def role_profile(config, role):
        if role == "backhaul":
            return config["backhaul"]
        return config["frp"]["server" if role == "frps" else "client"]
    old_config = json.loads(Path(all_receipts["old"]["configuration"]["configuration"]["configuration_path"]).read_text())
    new_config = json.loads(source.read_text())
    env = os.environ.copy()
    prefix = "NODRIX_TEST_"+a.engine.upper()+"_MIGRATION_"
    env.update({prefix+"HOST": a.host, prefix+"ROOT": str(root),
                prefix+"USER": a.user})
    for role in roles:
        old = role_profile(old_config, role)
        new = role_profile(new_config, role)
        target = new["migration_targets"][-1]
        require(all(new[key] == value for key, value in old.items() if key != "migration_targets"),
                "existing role settings or default changed")
        require(target == next(x["selection"] for x in all_receipts["new"]["targets"] if x["component"] == role),
                "new prepared migration selection differs from receipt")
        for version, sel in (("OLD", old), ("NEW", target)):
            label = version if role == "backhaul" else version + ("_SERVER" if role == "frps" else "_CLIENT")
            for field, envname in (("binary", "BINARY"), ("digest", "SHA256"),
                                   ("template", "TEMPLATE"), ("template_digest", "TEMPLATE_SHA256")):
                env[prefix+label+"_"+envname] = sel[field]
    if a.engine == "backhaul":
        env[prefix+"PHASE"] = "roundtrip"
        test = "TestBackhaulInstalledJournalVersionMigration"
        marker = "BACKHAUL_INSTALLED_JOURNAL_RETIRED_PASS"
    else:
        test = "TestFRPInstalledJournalVersionMigration"
        marker = "FRP_INSTALLED_JOURNAL_RETIRED_PASS"
    with (evidence / "installed-journal.log").open("x") as log:
        result = subprocess.run([str(a.engine_test), "-test.v", "-test.count=1",
                                 "-test.run=^"+test+"$"], env=env,
                                stdout=log, stderr=subprocess.STDOUT, timeout=240)
    require(result.returncode == 0 and marker in (evidence / "installed-journal.log").read_text(),
            "native journal qualification failed; preserve fixture for exact reconciliation")
    require(not list(root.iterdir()), "native fixture resources not retired")
    print(marker, flush=True)
    for version, receipt in all_receipts.items():
        for target in receipt["targets"]:
            role = target["component"]
            fragment = target["unit"]["ownership"]["fragment"]
            cli({"store": str(store), "unit": {"fragment": fragment,
                 "systemctl": "/usr/bin/systemctl"}}, "remove-"+version+"-"+role, "unit-remove")
            require(not unit_paths[version, role].exists(), "owned fixture template remains")
    require(initial_runtime == baseline(), "unrelated runtime changed")
    print("COMPOSED_NATIVE_ENGINE_INSTALL_AND_MIGRATION_PASS", a.engine, flush=True)


if __name__ == "__main__":
    main()
