#!/usr/bin/env python3
"""Selected noncanonical local Agent migration and actual guest reboot fixture.

Prepare and verify are separate invocations. The operator reboots only the
authorized guest between them. No existing application unit, package,
configuration, selector or journal is changed; the fixture owns its address.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3

from importlib.util import module_from_spec, spec_from_file_location

def load(name, file):
    spec = spec_from_file_location(name, Path(__file__).with_name(file))
    obj = module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

native = load("native", "native-unit-lifecycle.py")
process = load("process", "installed-process.py")
run, identity, require, native_state = native.run, native.identity, native.require, native.native_state
request, wait = process.request, process.wait_for


def private(path, value):
    with path.open("x") as f:
        f.write(value if isinstance(value, str) else json.dumps(value))
    path.chmod(0o600)


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("phase", choices=("prepare", "verify"))
    p.add_argument("--expected-host", required=True)
    p.add_argument("--candidate", required=True)
    p.add_argument("--candidate-sha256", required=True)
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("--address", required=True)
    p.add_argument("--preserve-service", required=True)
    args = p.parse_args()
    require(os.geteuid() == 0 and os.getenv("NODRIX_TEST_NATIVE_SYSTEMD") == "1"
            and socket.gethostname() == args.expected_host, "exact authorized root guest required")
    root = args.root
    require(root.parent == Path("/opt") and root.name.startswith("nodrix-r1-reboot-migration-")
            and not root.is_symlink(), "select unique private fixture root under /opt")
    candidate = str(Path(args.candidate).resolve(strict=True))
    target = identity(candidate)
    require(target["sha256"] == args.candidate_sha256, "selected candidate mismatch")
    name = root.name + ".service"
    restore = root.name + "-restore.service"
    unit = Path("/etc/systemd/system") / name
    restore_unit = Path("/etc/systemd/system") / restore
    store, config, journal, api = root/"store", root/"settings"/"selected.json", root/"state"/"selected.sqlite", root/"state"/"local.sock"
    legacy = root/"existing"/"custom-agent"
    state = root/"prepared.json"
    plan = root/"plan.json"
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    ip = shutil.which("ip")
    require(ip is not None, "installed ip client required")
    resource = {"engine":"address","instance":"reboot-owned","address":{"ip":args.address}}
    def addr():
        rows = json.loads(run(ip,"-j","-4","address","show"))
        return [(r["ifname"],v["prefixlen"]) for r in rows for v in r.get("addr_info",[]) if v.get("local")==args.address]
    def live(service):
        s = native_state(service)
        require(s["ActiveState"]=="active" and int(s["MainPID"])>0,"selected active service unavailable")
        pid=int(s["MainPID"])
        return {"pid":pid,"identity":identity(Path("/proc")/str(pid)/"exe")}
    def local(action, data=None, ok=True):
        plan.write_text(json.dumps({"store":str(store), **(data or {})}))
        plan.chmod(0o600)
        out=run(candidate,"deployment-local","-plan",str(plan),"-action",action,ok=ok)
        return json.loads(out) if out else None
    def unit_plan(path, source, role=None):
        f={"path":str(path),"identity":identity(source)}
        if role:
            f["role"]=role
        return {"fragment":f}
    def fragment(executable):
        return f"""[Unit]
Description=Disposable NODRIX selected migration and reboot fixture
After=network-online.target {restore}
Wants=network-online.target
[Service]
Type=simple
User=root
Group=root
ExecStart={executable} agent -config {config}
Restart=on-failure
UMask=0077
[Install]
WantedBy=multi-user.target
"""
    def ready():
        r=request(api,"/v1/capabilities")
        require(r["node"]==root.name and r["epoch"]=="migration-reboot","wrong local Agent identity")
        return r
    def operation(id,action,fence):
        return request(api,"/v1/operations/selected","POST",{"id":id,"node":root.name,
                       "epoch":"migration-reboot","action":action,"fence":fence,"resource":resource})
    def history():
        with sqlite3.connect(journal.as_uri()+"?mode=ro",uri=True) as db:
            rows=db.execute("SELECT fingerprint,command,state,receipt FROM operations ORDER BY seq").fetchall()
        return [{"fingerprint":f,"command":json.loads(c),"state":s,"receipt":json.loads(r) if r else None} for f,c,s,r in rows]
    def assert_retained(rows, expected):
        require(rows[:len(expected)]==expected,"original durable history changed")
    def status():
        return request(api,"/v1/resources?key=address%3Areboot-owned")
    def payload():
        require(addr()==[("lo",32)],"fixture address not exactly restored")
        with socket.socket() as receiver:
            receiver.bind((args.address,0))
            receiver.listen(1)
            receiver.settimeout(5)
            token=os.urandom(64)
            with socket.create_connection(receiver.getsockname(),timeout=5) as sender:
                with receiver.accept()[0] as peer:
                    peer.settimeout(5)
                    sender.sendall(token)
                    got=b""
                    while len(got)<len(token):
                        chunk=peer.recv(len(token)-len(got))
                        require(chunk,"receiver EOF")
                        got+=chunk
                    require(got==token,"receiver payload mismatch")
                    peer.sendall(got)
                    echoed=b""
                    while len(echoed)<len(token):
                        chunk=sender.recv(len(token)-len(echoed))
                        require(chunk,"sender EOF")
                        echoed+=chunk
                    require(echoed==token,"echo mismatch")
        return len(token)
    sibling=live(args.preserve_service)
    if args.phase=="prepare":
        require(not root.exists() and not unit.exists() and not restore_unit.exists()
                and native_state(name)["LoadState"]=="not-found"
                and native_state(restore)["LoadState"]=="not-found" and not addr(),"fixture collision")
        root.mkdir(mode=0o700)
        for d in (config.parent,journal.parent,legacy.parent):
            d.mkdir(mode=0o700)
        print("REBOOT_MIGRATION_FIXTURE_ROOT",root,flush=True)
        shutil.copyfile(candidate,legacy)
        legacy.chmod(0o700)
        require(identity(legacy)==target,"existing binary copy mismatch")
        private(config,{"node":root.name,"epoch":"migration-reboot","journal":str(journal),
                        "socket":str(api),"request_bytes":1048576,"effect_timeout":"5s",
                        "logical_address_ip":ip})
        config_id=identity(config)
        # Real pre-existing noncanonical native unit; product adoption must not rewrite it.
        private(unit,fragment(legacy))
        run("systemctl","daemon-reload")
        run("systemctl","start","--",name)
        wait("existing Agent",ready)
        original=live(name)
        require(original["identity"]==target,"wrong existing artifact")
        take=operation("migration-takeover","takeover",0)
        require(take["state"]=="verified" and take["current_fence"]==1,"local authority failed")
        ensure=operation("migration-ensure","ensure",1)
        require(ensure["state"]=="verified" and ensure["observed"]=="present","native address ensure failed")
        before=history()
        require(len(before)==2 and payload()==64,"initial durable state/payload not verified")
        before_status=status()
        local("store-init")
        adopted_artifact=local("artifact-adopt",{"artifact":target,"source":str(legacy)})
        require(adopted_artifact["durable"] and adopted_artifact["identity"]==target,"existing artifact admission failed")
        old_plan=unit_plan(unit,unit,"agent")
        old_unit=unit.read_text()
        old_id=identity(unit)
        adopted=local("unit-adopt",{"unit":old_plan})
        require(adopted["ownership"]["origin"]=="adopted" and live(name)==original
                and identity(unit)==old_id,"adoption changed existing running service")
        private(root/"original.service",old_unit)
        # Explicit administrator transition: stop only the fixture, take the
        # native offline backup, remove the admitted exact stopped fragment,
        # publish the selected new fragment; keep all original app files.
        run("systemctl","stop","--",name)
        require(native_state(name)["MainPID"]=="0","existing writer still active")
        backup=root/"pre-migration-backup"
        backup_result=json.loads(run(candidate,"recovery","node","backup","-config",str(config),"-artifact",str(backup)))
        manifest=json.loads((backup/"agent-state.json").read_text())
        require(manifest["node"]==root.name and manifest["epoch"]=="migration-reboot","backup identity mismatch")
        require(any(c["name"]=="journal.db" and identity(backup/c["name"])=={"sha256":c["sha256"],"bytes":c["bytes"]}
                    for c in manifest["components"]),"backup journal mismatch")
        local("unit-remove",{"unit":old_plan})
        require(not unit.exists(),"original unit fragment still present")
        new_src=root/"selected.service"
        private(new_src,fragment(store/"agent"/"nodrix"))
        new_plan=unit_plan(unit,new_src,"agent")
        installed=local("unit-install",{"unit":new_plan,"unit_source":str(new_src)})
        require(installed["ownership"]["generation"]!=adopted["ownership"]["generation"],"old ownership generation reused")
        binding={"Role":"agent","Unit":name,"Config":str(config),"UID":0,"GID":0,
                 "EffectiveUnit":local("unit-effective-identity",{"unit":new_plan})}
        plan.write_text(json.dumps({"store":str(store),"operation":"migration-first-selector",
                                    "binding":binding,"owned_unit":new_plan,"target":target,
                                    "preparation":{"readiness_timeout":20_000_000_000}}))
        record=json.loads(run(candidate,"deployment-worker","-plan",str(plan)))
        require(record["phase"]=="verified" and live(name)["identity"]==target,"selected migrated runtime not verified")
        require(identity(config)==config_id and identity(legacy)==target,"original files changed")
        require(status()==before_status and operation("migration-ensure","ensure",1)==ensure,
                "migration state or exact replay changed")
        assert_retained(history(),before)
        require(payload()==64 and live(args.preserve_service)==sibling,"migration payload/sibling failed")
        restore_src=root/"selected-restore.service"
        private(restore_src,f"""[Unit]
Description=Disposable NODRIX owned address restoration
Wants=network-online.target
After=network-online.target
Before={name}
[Service]
Type=oneshot
User=root
Group=root
ExecStart={store}/agent/nodrix restore-network -config {config}
RemainAfterExit=yes
UMask=0077
[Install]
WantedBy=multi-user.target
""")
        restore_plan=unit_plan(restore_unit,restore_src)
        local("unit-install",{"unit":restore_plan,"unit_source":str(restore_src)})
        run("systemctl","enable","--",restore)
        local("unit-enable",{"unit":new_plan,"binding":binding})
        require(native_state(name)["UnitFileState"]=="enabled" and
                native_state(restore)["UnitFileState"]=="enabled","boot enablement failed")
        private(state,{"boot":boot,"candidate":target,"config":config_id,"unit":new_plan,
                       "binding":binding,"restore":restore_plan,"history":before,
                       "status":before_status,"ensure":ensure,"sibling":sibling,
                       "migration":record,"original_unit":old_id,"backup":backup_result,
                       "address":args.address})
        print("NATIVE_SELECTED_MIGRATION_PASS",json.dumps({"old":original,"current":live(name),"backup":str(backup)}),flush=True)
        print("NATIVE_REBOOT_PREPARED",root,boot,flush=True)
        return
    saved=json.loads(state.read_text())
    require(saved["candidate"]==target and saved["address"]==args.address
            and identity(config)==saved["config"] and identity(legacy)==target,
            "prepared artifact, address or original file changed")
    require(boot!=saved["boot"],"actual new kernel boot required")
    require(sibling["identity"]==saved["sibling"]["identity"],"original service binary changed")
    current=wait("boot Agent",lambda: live(name) if native_state(name)["ActiveState"]=="active" else None,seconds=60)
    wait("boot local API",ready,seconds=30)
    rs=native_state(restore)
    require(rs["ActiveState"]=="active" and rs["MainPID"]=="0" and rs["UnitFileState"]=="enabled"
            and run("systemctl","show","-p","Result","--value","--",restore).strip()=="success",
            "boot restore native success missing")
    require(current["identity"]==target and native_state(name)["UnitFileState"]=="enabled","boot selected runtime mismatch")
    rows=history()
    assert_retained(rows,saved["history"])
    recovered=[r for r in rows[len(saved["history"]):] if r["command"]["actor"]=="local-recovery:boot"]
    require(len(recovered)==1 and recovered[0]["state"]=="verified"
            and recovered[0]["receipt"]["observed"]=="present"
            and recovered[0]["receipt"]["current_fence"]==1,"missing exact boot recovery receipt")
    actual=status()
    for key in ("fence","local_authority","managed","pending","spec"):
        require(actual.get(key)==saved["status"].get(key),"boot state changed: "+key)
    require(operation("migration-ensure","ensure",1)==saved["ensure"],"historical replay changed after reboot")
    assert_retained(history(),rows)
    require(payload()==64,"postboot new receiver payload failed")
    print("NATIVE_REBOOT_PERSISTENCE_PASS",json.dumps({"before":saved["boot"],"after":boot,
          "agent":current,"original":sibling,"recovery":recovered[0],"payload_bytes":64}),flush=True)
    removed=operation("migration-cleanup","remove",1)
    require(removed["state"]=="verified" and not addr(),"owned fixture address removal failed")
    local("unit-stop",{"unit":saved["unit"],"binding":saved["binding"]})
    local("unit-disable",{"unit":saved["unit"],"binding":saved["binding"]})
    local("unit-remove",{"unit":saved["unit"]})
    run("systemctl","stop","--",restore)
    run("systemctl","disable","--",restore)
    local("unit-remove",{"unit":saved["restore"]})
    require(not unit.exists() and not restore_unit.exists() and journal.is_file()
            and live(args.preserve_service)==sibling,"cleanup changed preserved state")
    print("NATIVE_REBOOT_MIGRATION_FIXTURE_PASS",root,flush=True)


if __name__=="__main__":
    main()
