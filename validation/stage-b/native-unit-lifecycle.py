#!/usr/bin/env python3
"""Explicitly authorized dedicated-guest native application lifecycle fixture.

Uses a new, isolated store, local-only Agent journal/socket and uniquely named
unit. Never adopts or changes an existing application or engine installation.
On failure retain the exact fixture and report its locator for reconciliation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


def run(*args, ok=True, timeout=90):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if (result.returncode == 0) != ok:
        raise RuntimeError(f"{args[1:]}: exit {result.returncode}: {result.stdout} {result.stderr}")
    return result.stdout


def identity(path):
    with open(path, "rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    return {"sha256": digest, "bytes": Path(path).stat().st_size}


def require(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def native_state(unit):
    return dict(line.split("=", 1) for line in run(
        "systemctl", "--system", "show", "--property=Id,LoadState,ActiveState,MainPID,UnitFileState",
        "--", unit).splitlines())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--candidate-sha256", required=True)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--baseline-sha256", required=True)
    parser.add_argument("--preserve-service", required=True)
    args = parser.parse_args()
    require(os.environ.get("NODRIX_TEST_NATIVE_SYSTEMD") == "1" and os.geteuid() == 0,
            "run only as root in the explicitly authorized dedicated guest")
    candidate = str(Path(args.candidate).resolve(strict=True))
    baseline = str(Path(args.baseline).resolve(strict=True))
    old, new = identity(baseline), identity(candidate)
    require(old["sha256"] == args.baseline_sha256 and new["sha256"] == args.candidate_sha256 and old != new,
            "fixture artifacts must match independently selected distinct digests")
    sibling = native_state(args.preserve_service)
    require(sibling["ActiveState"] == "active" and int(sibling["MainPID"]) > 0, "preserved service is not active")
    root = Path(tempfile.mkdtemp(prefix="nodrix-r1-native-", dir="/opt"))
    store = str(root / "store")
    unit = root.name + ".service"
    unit_path = Path("/etc/systemd/system") / unit
    config = root / "agent.json"
    journal = root / "agent.db"
    plan_file = root / "plan.json"
    backup = root / "backups"
    print("FIXTURE_ROOT", root, "UNIT", unit, flush=True)
    require(native_state(unit)["LoadState"] == "not-found" and not unit_path.exists(), "fixture unit collision")
    backup.mkdir(mode=0o700)
    config.write_text(json.dumps({"node":root.name, "epoch":"native-fixture", "journal":str(journal),
                                  "socket":str(root / "agent.sock"), "request_bytes":1048576,
                                  "effect_timeout":"3s"}))
    config.chmod(0o600)
    unit_source = root / unit
    unit_source.write_text(f"""[Unit]
Description=NODRIX dedicated local lifecycle fixture
[Service]
Type=simple
User=root
Group=root
ExecStart={store}/agent/nodrix agent -config {config}
Restart=on-failure
[Install]
WantedBy=multi-user.target
""")
    unit_source.chmod(0o600)
    unit_plan = {"fragment":{"role":"agent","path":str(unit_path),"identity":identity(unit_source)}}

    def plan(data):
        plan_file.write_text(json.dumps({"store":store, **data}))
        plan_file.chmod(0o600)

    def local(action, data=None, ok=True):
        plan(data or {})
        raw = run(candidate,"deployment-local","-plan",str(plan_file),"-action",action,ok=ok)
        return json.loads(raw) if raw else None

    def activation(operation, target, previous=None, **extra):
        p = {"operation":operation, "binding":binding, "target":target, "owned_unit":unit_plan,
             "preparation":{"readiness_timeout":15_000_000_000}}
        if previous is not None:
            p["previous"] = previous
        p.update(extra)
        plan(p)
        return p

    def ensure_sibling():
        require(native_state(args.preserve_service) == sibling, "preserved native service state changed")

    local("store-init")
    for source, expected in [(baseline,old),(candidate,new)]:
        result = local("artifact-adopt", {"artifact":expected,"source":source})
        require(result["identity"] == expected and result["durable"], "artifact admission not durable")
    installed = local("unit-install", {"unit":unit_plan,"unit_source":str(unit_source)})
    require(installed["ownership"]["origin"] == "installed" and installed["active_state"] == "inactive",
            "install did not preserve stopped state")
    local("unit-install", {"unit":unit_plan,"unit_source":str(root/"missing-source")})
    effective = local("unit-effective-identity", {"unit":unit_plan})
    binding = {"Role":"agent","Unit":unit,"Config":str(config),"EffectiveUnit":effective,"UID":0,"GID":0}
    actions = {"unit":unit_plan,"binding":binding}
    activation("first-start",old,enable_on_boot=True)
    first = json.loads(run(candidate,"deployment-worker","-plan",str(plan_file)))
    require(first["phase"] == "verified" and first["request"]["enable_on_boot"],
            "initial native application readiness and selected boot enablement not verified")
    started = native_state(unit)
    pid = int(started["MainPID"])
    require(pid > 0 and identity(Path("/proc")/str(pid)/"exe") == old, "wrong running executable")
    require(started["UnitFileState"] == "enabled", "boot enablement not observed in native manager")
    replay = json.loads(run(candidate,"deployment-worker","-plan",str(plan_file)))
    require(replay == first and native_state(unit) == started,
            "exact activation replay changed receipt or native service incarnation")
    ensure_sibling()
    print("NATIVE_INSTALL_START_PASS", pid, flush=True)
    print("NATIVE_ACTIVATION_BOOT_ENABLEMENT_PASS", pid, flush=True)
    local("unit-enable",actions)
    require(native_state(unit) == started, "explicit enablement changed native service state")
    local("unit-remove",{"unit":unit_plan},ok=False)
    local("unit-detach",{"unit":unit_plan})
    require(int(native_state(unit)["MainPID"]) == pid, "detach restarted service")
    adopted = local("unit-adopt",{"unit":unit_plan})
    require(adopted["ownership"]["origin"] == "adopted" and
            adopted["ownership"]["generation"] != installed["ownership"]["generation"] and
            int(native_state(unit)["MainPID"]) == pid, "adoption changed running process or reused ownership")
    ensure_sibling()
    print("NATIVE_ADOPT_DETACH_ENABLE_PASS", flush=True)
    activation("independent-update",new,old,expected_running=old,quiesce=True,
               preparation={"backup_directory":str(backup),"readiness_timeout":15_000_000_000})
    submission = json.loads(run(candidate,"deployment-worker","-plan",str(plan_file),"-schedule",
                                "-worker-sha256",new["sha256"],"-worker-bytes",str(new["bytes"])))
    print("NATIVE_WORKER_SUBMISSION", json.dumps(submission), flush=True)
    deadline = time.monotonic()+90
    record = {}
    while time.monotonic() < deadline:
        result = subprocess.run([candidate,"deployment-worker","-store",store,"-status","independent-update"],
                                capture_output=True,text=True,timeout=10)
        if result.returncode == 0:
            record = json.loads(result.stdout)
            if record["phase"] == "verified":
                break
        time.sleep(.3)
    require(record.get("phase") == "verified" and record.get("backup"), f"native worker not verified: {record}")
    current = int(native_state(unit)["MainPID"])
    require(current > 0 and current != pid and identity(Path("/proc")/str(current)/"exe") == new,
            "new native process identity not verified")
    # The transient unit's actual terminal state must be observed; systemd
    # may already have collected a completed successful one-shot unit.
    while time.monotonic() < deadline:
        worker = native_state(submission["unit"])
        if worker["ActiveState"] == "inactive" and int(worker["MainPID"]) == 0:
            break
        if worker["ActiveState"] == "failed":
            break
        time.sleep(.3)
    worker = native_state(submission["unit"])
    require(worker["ActiveState"] == "inactive" and int(worker["MainPID"]) == 0,
            "worker completion not independently observed")
    ensure_sibling()
    print("NATIVE_INDEPENDENT_UPDATE_PASS", current, record["backup"]["path"], flush=True)
    local("unit-stop",actions)
    local("unit-disable",actions)
    removed = local("unit-remove",{"unit":unit_plan})
    require(removed["load_state"] == "not-found" and not unit_path.exists() and journal.is_file(),
            "uninstall did not preserve journal or remove exact unit")
    ensure_sibling()
    print("NATIVE_REMOVE_PRESERVES_STATE_PASS", flush=True)
    print("NATIVE_UNIT_LIFECYCLE_PASS", root, flush=True)


if __name__ == "__main__":
    main()
