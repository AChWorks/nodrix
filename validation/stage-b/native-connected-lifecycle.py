#!/usr/bin/env python3
"""Actual installed Controller/Agent/Backhaul lifecycle in an authorized guest.

All services, keys, database, endpoints and unit names belong to this fixture.
No existing database, engine template, unit or credentials are changed.
On failure retain the precise fixture directory and state for reconciliation.
"""
import argparse
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import pwd
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time


def module(name, file):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


local_fixture = module("local_fixture", "native-unit-lifecycle.py")
process_fixture = module("process_fixture", "installed-process.py")
run, identity, require, native_state = (local_fixture.run, local_fixture.identity,
                                         local_fixture.require, local_fixture.native_state)
request, wait, sha = process_fixture.request, process_fixture.wait_for, process_fixture.sha


def write_private(path, value, owner=None):
    path.write_text(json.dumps(value) if not isinstance(value, str) else value)
    path.chmod(0o600)
    if owner is not None:
        os.chown(path, owner.pw_uid, owner.pw_gid)


def owned_dir(path, owner, mode):
    path.mkdir(mode=mode)
    os.chown(path, owner.pw_uid, owner.pw_gid)
    path.chmod(mode)
    return path


def selected_artifact(path, digest):
    path = str(Path(path).resolve(strict=True))
    selected = identity(path)
    require(selected["sha256"] == digest, "selected artifact digest mismatch")
    return path, selected


class NativeLifecycle:
    def __init__(self, candidate, root, old, new):
        self.candidate = candidate
        self.root = root
        self.store = str(root / "store")
        self.plan = root / "lifecycle.json"
        self.old, self.new = old, new

    def input(self, value):
        write_private(self.plan, {"store": self.store, **value})

    def local(self, action, value=None, ok=True):
        self.input(value or {})
        raw = run(self.candidate, "deployment-local", "-plan", str(self.plan), "-action", action, ok=ok)
        return json.loads(raw) if raw else None

    def artifact(self, source, expected):
        result = self.local("artifact-adopt", {"source":source, "artifact":expected})
        require(result["identity"] == expected and result["durable"], "artifact publication not verified")
        return result

    def unit(self, role, name, content):
        path = Path("/etc/systemd/system") / name
        require(not path.exists(), "fixture unit name already present")
        src = self.root / name
        write_private(src, content)
        fragment = {"path":str(path),"identity":identity(src)}
        if role:
            fragment["role"] = role
        plan = {"fragment":fragment}
        installed = self.local("unit-install", {"unit":plan,"unit_source":str(src)})
        require(installed["ownership"]["origin"] == "installed", "unit ownership not installed")
        return plan, installed

    def app(self, role, owner, config):
        name = f"{self.root.name}-{role}.service"
        require(native_state(name)["LoadState"] == "not-found", "existing fixture service")
        p, installed = self.unit(role,name,f"""[Unit]
Description=NODRIX disposable connected {role}
[Service]
Type=simple
User={owner.pw_uid}
Group={owner.pw_gid}
UMask=0077
ExecStart={self.store}/{role}/nodrix {role} -config {config}
Restart=on-failure
[Install]
WantedBy=multi-user.target
""")
        binding = {"Role":role,"Unit":name,"Config":str(config),
                   "UID":owner.pw_uid,"GID":owner.pw_gid,
                   "EffectiveUnit":self.local("unit-effective-identity",{"unit":p})}
        return {"unit":p,"binding":binding,"generation":installed["ownership"]["generation"]}

    def activation(self, app, operation, target, previous=None, backup=None, quiesce=False, schedule=False):
        value = {"operation":operation,"binding":app["binding"],"owned_unit":app["unit"],
                 "target":target,"preparation":{"readiness_timeout":20_000_000_000}}
        if previous is not None:
            value["previous"] = previous
        if backup is not None:
            value["preparation"]["backup_directory"] = str(backup)
        if quiesce:
            value["quiesce"] = True
        self.input(value)
        args = [self.candidate,"deployment-worker","-plan",str(self.plan)]
        if not schedule:
            record = json.loads(run(*args, timeout=90))
        else:
            admission = json.loads(run(*args,"-schedule","-worker-sha256",self.new["sha256"],
                                       "-worker-bytes",str(self.new["bytes"])))
            print("NATIVE_WORKER_SUBMISSION", operation, admission["unit"], flush=True)
            def terminal():
                out = subprocess.run([self.candidate,"deployment-worker","-store",self.store,"-status",operation],
                                     capture_output=True,text=True,timeout=10)
                if out.returncode:
                    return None
                record = json.loads(out.stdout)
                return record if record["phase"] == "verified" else None
            record = wait(operation+" durable activation",terminal,seconds=90)
            wait(operation+" worker terminal",lambda: native_state(admission["unit"])["ActiveState"]=="inactive"
                 and native_state(admission["unit"])["MainPID"]=="0")
        require(record["phase"] == "verified", "activation not verified")
        if backup is not None:
            require(record.get("backup"), "native backup not retained")
        pid = int(native_state(app["binding"]["Unit"])["MainPID"])
        require(pid > 0 and identity(Path("/proc")/str(pid)/"exe") == target, "wrong live artifact")
        print("NATIVE_APPLICATION_VERIFIED",operation,pid,json.dumps(record),flush=True)
        return pid

    def adopt_active(self, app, pid):
        action = {"unit":app["unit"],"binding":app["binding"]}
        self.local("unit-enable", action)
        self.local("unit-remove", {"unit":app["unit"]}, ok=False)
        self.local("unit-detach", {"unit":app["unit"]})
        adopted = self.local("unit-adopt", {"unit":app["unit"]})
        require(adopted["ownership"]["origin"] == "adopted"
                and adopted["ownership"]["generation"] != app["generation"]
                and int(native_state(app["binding"]["Unit"])["MainPID"]) == pid,
                "active adoption changed process or retained obsolete authority")
        app["generation"] = adopted["ownership"]["generation"]

    def remove(self, app):
        action = {"unit":app["unit"],"binding":app["binding"]}
        self.local("unit-stop",action)
        self.local("unit-disable",action)
        result = self.local("unit-remove",{"unit":app["unit"]})
        require(result["load_state"] == "not-found" and not Path(app["unit"]["fragment"]["path"]).exists(),
                "unit removal not verified")


def certificates(root, names, controller_owner, controller_ip="127.0.0.1"):
    ca = root/"ca.pem"
    run("openssl","req","-x509","-newkey","ed25519","-nodes","-days","1",
        "-subj","/CN=Disposable connected fixture CA",
        "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign",
        "-addext","subjectKeyIdentifier=hash","-keyout",str(root/"ca.key"),"-out",str(ca))
    ca.chmod(0o644)
    result = {}
    for name in names:
        cert,key,csr,ext = (root/f"{name}.{suffix}" for suffix in ("pem","key","csr","ext"))
        write_private(ext,"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                          "authorityKeyIdentifier=keyid,issuer\nsubjectKeyIdentifier=hash\n"
                          +(f"extendedKeyUsage=serverAuth\nsubjectAltName=IP:{controller_ip}\n" if name=="controller" else "extendedKeyUsage=clientAuth\n"))
        run("openssl","req","-new","-newkey","ed25519","-nodes","-subj","/CN="+name,
            "-keyout",str(key),"-out",str(csr))
        run("openssl","x509","-req","-in",str(csr),"-CA",str(ca),"-CAkey",str(root/"ca.key"),
            "-set_serial",str(secrets.randbits(120)),"-days","1","-extfile",str(ext),"-out",str(cert))
        if name=="controller":
            for path in (cert,key):
                os.chown(path,controller_owner.pw_uid,controller_owner.pw_gid)
        result[name] = {"cert":str(cert),"key":str(key),"ca":str(ca)}
    return result


def remote_update(lifecycle, app, config, backup, target_path, target, ctl_socket,
                  node, inventory, before, preserved, payload):
    """Use the actual authenticated Controller request and native worker only."""
    old = lifecycle.new
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(os.uname().machine)
    require(arch is not None, "fixture requires an independently built native target")
    require(target != old and before["artifact"] == old, "wrong remote-update predecessor")
    unit = app["binding"]["Unit"]
    prior_pid = int(native_state(unit)["MainPID"])
    require(prior_pid == before["pid"], "pre-update authenticated PID mismatch")
    release = "fixture-remote-target"
    profile = {
        "store": lifecycle.store, "binding": app["binding"], "owned_unit": app["unit"],
        "preparation": {"backup_directory": str(backup), "readiness_timeout": 20_000_000_000},
        "sources": {"fixture": {"release": {"component": "nodrix", "version": release,
                    "os": "linux", "arch": arch, "identity": target},
                    "sources": [{"Kind": "local", "Locator": target_path}]}}}
    companion = Path(str(config) + ".remote-update.json")
    require(not companion.exists(), "fixture companion already exists")
    write_private(companion, profile)
    selection = {"id": "installed-remote-update", "node": node, "release": release,
                 "os": "linux", "arch": arch, "artifact": target, "source": "fixture"}
    selected = lifecycle.root/"remote-selection.json"
    write_private(selected, selection)
    def submit():
        result = subprocess.run([lifecycle.candidate, "ops", "-socket", str(ctl_socket), "agent-update"],
                                input=json.dumps(selection), text=True, capture_output=True, timeout=15)
        require(result.returncode == 0, "Controller update selection failed: " + result.stderr)
        return json.loads(result.stdout)
    def status():
        return json.loads(run(lifecycle.candidate, "ops", "-socket", str(ctl_socket),
                              "-id", selection["id"], "agent-update-status", timeout=15))
    submitted = submit()
    operation = submitted["native_operation"]
    worker = "nodrix-deployment-" + sha(json.dumps([lifecycle.store, operation],
                                        separators=(",", ":")).encode()) + ".service"
    print("NATIVE_REMOTE_UPDATE_SUBMITTED", selection["id"], operation, worker, flush=True)
    def terminal():
        current = status()
        require(current["state"] not in ("rejected", "resolved_locally_unverified", "retired_writer"),
                "unexpected terminal remote update: " + json.dumps(current))
        return current if current["state"] == "verified" else None
    # Check the independently supervised payload path while the request is
    # in progress, without stopping or restarting the Agent from this fixture.
    deadline = time.monotonic() + 120
    during, failed, agent_down = 0, 0, 0
    terminal_status = None
    while time.monotonic() < deadline:
        preserved()
        down = native_state(unit)["MainPID"] == "0"
        if payload():
            during += 1
            if down and native_state(unit)["MainPID"] == "0":
                agent_down += 1
        else:
            failed += 1
        terminal_status = terminal()
        if terminal_status:
            break
        time.sleep(.1)
    require(terminal_status is not None and during > 0 and failed == 0,
            f"remote update or sampled data plane failed: success={during}, failures={failed}")
    write_private(lifecycle.root/"remote-status.json", terminal_status)
    record = json.loads(run(lifecycle.candidate, "deployment-worker", "-store", lifecycle.store,
                            "-status", operation))
    verified = record["verified_process"]
    live_pid = int(native_state(unit)["MainPID"])
    proc = Path("/proc")/str(live_pid)
    ticks = (proc/"stat").read_text().rsplit(")", 1)[1].split()[19]
    runtime = {"artifact": identity(proc/"exe"), "os": "linux", "arch": arch,
               "pid": live_pid, "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
               "start_ticks": ticks}
    require(live_pid != prior_pid and runtime["artifact"] == target and
            terminal_status["report"]["activated"] == terminal_status["reconnect"] == runtime and
            terminal_status["reconnect_kind"] == "activation_incarnation" and
            record["phase"] == "verified" and verified["pid"] == live_pid and
            verified["boot_id"] == runtime["boot_id"] and verified["start_ticks"] == ticks and
            {k:verified["file"][k] for k in ("sha256","bytes")} == target and record["previous_process"]["pid"] == prior_pid,
            "durable activation, authenticated reconnect and live process disagree")
    require(record["stop_requested"] and record["restart_requested"], "missing native transition evidence")
    saved = record["backup"]
    saved_path = Path(saved["path"])
    manifest_raw = (saved_path/"agent-state.json").read_bytes().removesuffix(b"\n")
    require(saved["kind"] == "agent_state" and saved_path.parent == backup and
            {"sha256":sha(manifest_raw),"bytes":len(manifest_raw)} == saved["identity"], "unverified native backup")
    manifest = json.loads(manifest_raw)
    require(manifest["node"] == node and manifest["epoch"] == terminal_status["request"]["epoch"],
            "wrong native backup identity")
    for member in manifest["components"]:
        require(member["name"] in ("journal.db", "journal.db.telemetry") and
                identity(saved_path/member["name"]) == {"sha256":member["sha256"], "bytes":member["bytes"]},
                "native backup component differs")
    wait("remote worker terminal", lambda: native_state(worker)["ActiveState"] == "inactive"
         and native_state(worker)["MainPID"] == "0")
    require(Path(lifecycle.store, "agent/nodrix").resolve() ==
            Path(lifecycle.store, "versions", target["sha256"], "nodrix").resolve(),
            "wrong selected artifact")
    wait("authenticated live runtime", lambda: (inventory().get("last_runtime") or {}).get("identity") == runtime)
    plan = Path(lifecycle.store, "." + worker.removesuffix(".service"), "plan.json")
    record_path = Path(lifecycle.store, ".nodrix-activation-" + sha(operation.encode()) + ".json")
    retained = (identity(plan), identity(record_path))
    require(submit() == terminal_status and status() == terminal_status, "exact request replay changed receipt")
    time.sleep(.6)
    require(int(native_state(unit)["MainPID"]) == live_pid and
            retained == (identity(plan), identity(record_path)), "replay changed the activation")
    require(len(list(backup.iterdir())) == 1, "unexpected extra backup")
    preserved()
    wait("payload after Remote Update", payload)
    print("NATIVE_CONTROLLER_REMOTE_UPDATE_PASS", json.dumps({"status": terminal_status,
          "backup": saved["identity"], "worker": worker, "payload_checks": during, "payload_failures": failed, "agent_down_payload_checks": agent_down,
          "native_record": retained[1], "plan": retained[0]}), flush=True)
    return live_pid


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("candidate","candidate-sha256","baseline","baseline-sha256","backhaul","backhaul-sha256",
                "preserve-service","expected-host"):
        parser.add_argument("--"+key,required=True)
    parser.add_argument("--remote-target")
    parser.add_argument("--remote-target-sha256")
    args=parser.parse_args()
    require(bool(args.remote_target) == bool(args.remote_target_sha256), "select exact remote target bytes")
    require(os.environ.get("NODRIX_TEST_NATIVE_SYSTEMD")=="1" and os.geteuid()==0 and
            socket.gethostname()==args.expected_host,
            "explicitly selected authorized dedicated guest required")
    candidate,new=selected_artifact(args.candidate,args.candidate_sha256)
    baseline,old=selected_artifact(args.baseline,args.baseline_sha256)
    backhaul,engine_id=selected_artifact(args.backhaul,args.backhaul_sha256)
    require(old!=new,"distinct baseline/candidate required")
    remote = selected_artifact(args.remote_target,args.remote_target_sha256) if args.remote_target else None
    if remote:
        require(remote[1] != new and remote[1] != old, "distinct Remote Update target required")
    starting = new if remote else old
    preserved=native_state(args.preserve_service)
    require(preserved["ActiveState"]=="active" and int(preserved["MainPID"])>0,"existing service unavailable")
    root=Path(tempfile.mkdtemp(prefix="nodrix-r1-connected-",dir="/opt"))
    root.chmod(0o755)  # daemon accounts can traverse, protected data below remain private
    print("CONNECTED_FIXTURE_ROOT",root,flush=True)
    lifecycle=NativeLifecycle(candidate,root,old,new)
    postgres=pwd.getpwnam("postgres")
    controller_owner=pwd.getpwnam("nodrix-controller")
    engine_owner=pwd.getpwnam("nodrix-backhaul")
    root_owner=pwd.getpwuid(0)
    pg=Path(run("pg_config","--bindir").strip())
    pg_data=owned_dir(root/"pg",postgres,0o700)
    pg_socket=owned_dir(root/"pgsocket",postgres,0o700)
    os.chown(pg_socket,postgres.pw_uid,controller_owner.pw_gid)
    pg_socket.chmod(0o770)
    ctl_root=owned_dir(root/"controller",controller_owner,0o700)
    ctl_backup=owned_dir(ctl_root/"backup",controller_owner,0o700)
    agent_root=owned_dir(root/"agent",root_owner,0o700)
    agent_backup=owned_dir(agent_root/"backup",root_owner,0o700)
    engine_root=owned_dir(root/"backhaul",root_owner,0o755)
    credentials=owned_dir(root/"credentials",root_owner,0o700)
    write_private(credentials/"fixture",secrets.token_hex(32))
    # Existing installed tools only. The socket and data are private and
    # peer authentication uses an existing unprivileged daemon account.
    def as_pg(*cmd,ok=True):
        return run("runuser","-u","postgres","--",*map(str,cmd),ok=ok)
    as_pg(pg/"initdb","-D",pg_data,"-U","postgres","--auth-local=peer","--auth-host=reject",
          "--no-locale","--encoding=UTF8")
    as_pg(pg/"pg_ctl","-D",pg_data,"-l",pg_data/"fixture.log","-o",
          f"-k {pg_socket} -c listen_addresses='' -c unix_socket_permissions=0777 -p 5432","-w","start")
    print("PRIVATE_POSTGRES_STARTED",pg_data,flush=True)
    admin=[pg/"psql","-X","-v","ON_ERROR_STOP=1","-h",pg_socket,"-p","5432","-U","postgres","-d","postgres"]
    as_pg(*admin,"-c",'CREATE ROLE "nodrix-controller" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE')
    as_pg(*admin,"-c",'CREATE DATABASE nodrix_connected_fixture OWNER "nodrix-controller"')
    certs=certificates(root,("controller","agent"),controller_owner)
    ctl_config=ctl_root/"config.json"
    ctl_socket=ctl_root/"api.sock"
    epoch="native-connected"
    node=root.name+"-agent"
    # Reserve three loopback candidate ports until all addresses chosen.
    sockets=[socket.socket(socket.AF_INET,socket.SOCK_STREAM) for _ in range(3)]
    for sock in sockets:
        sock.bind(("127.0.0.1",0))
    ctl_port,tunnel_port,entry_port=(sock.getsockname()[1] for sock in sockets)
    for sock in sockets:
        sock.close()
    backend=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    backend.bind(("127.0.0.1",0)); backend.listen()
    backend_addr="127.0.0.1:"+str(backend.getsockname()[1])
    def echo_server():
        while True:
            try:
                conn,_=backend.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(2)
                try:
                    while data:=conn.recv(65536):
                        conn.sendall(data)
                except OSError:
                    pass
    threading.Thread(target=echo_server,daemon=True).start()
    write_private(ctl_config,{"dsn":f"host={pg_socket} port=5432 user=nodrix-controller dbname=nodrix_connected_fixture sslmode=disable",
                  "epoch":epoch,"socket":str(ctl_socket),"listen":f"127.0.0.1:{ctl_port}",
                  "tls":certs["controller"],"local_owners":[0,controller_owner.pw_uid],
                  "request_bytes":1048576,"request_timeout":"3s"},controller_owner)
    lifecycle.local("store-init")
    lifecycle.artifact(baseline,old)
    lifecycle.artifact(candidate,new)
    installed_engine=lifecycle.artifact(backhaul,engine_id)
    # Prove exact installed compatible artifact reuse without fetching.
    reuse=lifecycle.artifact(str(root/"not-present"),engine_id)
    require(reuse["reused"],"compatible engine artifact not reused")
    engine_path=installed_engine["path"]
    template_name=root.name+"-backhaul@.service"
    template,template_status=lifecycle.unit("",template_name,f"""[Unit]
Description=NODRIX independent fixture Backhaul %i
[Service]
Type=simple
User={engine_owner.pw_uid}
Group={engine_owner.pw_gid}
ExecStart={engine_path} -c {engine_root}/%i/config.toml
Restart=on-failure
RestartSec=1
UMask=0077
[Install]
WantedBy=multi-user.target
""")
    print("NATIVE_ENGINE_TEMPLATE_INSTALLED",template_name,flush=True)
    controller=lifecycle.app("controller",controller_owner,ctl_config)
    controller_pid=lifecycle.activation(controller,"controller-start",starting)
    lifecycle.adopt_active(controller,controller_pid)
    join=secrets.token_urlsafe(32)
    join_path=agent_root/"join"
    write_private(join_path,join)
    cert_der=subprocess.run(["openssl","x509","-in",certs["agent"]["cert"],"-outform","DER"],check=True,capture_output=True).stdout
    request(ctl_socket,"/v1/nodes/register","POST",{"node":node,"certificate_sha256":sha(cert_der),
            "join_sha256":sha(join.encode()),"expires_at":(dt.datetime.now(dt.timezone.utc)+dt.timedelta(minutes=30)).isoformat()},201)
    agent_config=agent_root/"config.json"
    journal=agent_root/"agent.db"
    write_private(agent_config,{"node":node,"epoch":epoch,"journal":str(journal),
                  "socket":str(agent_root/"api.sock"),"controller_url":f"https://127.0.0.1:{ctl_port}",
                  "tls":certs["agent"],"join_file":str(join_path),"request_bytes":1048576,
                  "request_timeout":"3s","effect_timeout":"15s","poll_interval":"250ms","parallelism":2,
                  "backhaul":{"binary":engine_path,"digest":engine_id["sha256"],"root":str(engine_root),
                  "credentials":str(credentials),"systemctl":shutil.which("systemctl"),"ss":shutil.which("ss"),
                  "template":template["fragment"]["path"],"template_digest":template["fragment"]["identity"]["sha256"],
                  "engine_uid":engine_owner.pw_uid,"engine_gid":engine_owner.pw_gid,"observe_interval":"100ms"}},
                  root_owner)
    agent=lifecycle.app("agent",root_owner,agent_config)
    agent_pid=lifecycle.activation(agent,"agent-start",starting)
    lifecycle.adopt_active(agent,agent_pid)
    def inventory():
        return request(ctl_socket,"/v1/nodes/"+node+"/inventory")
    enrolled=wait("authenticated enrollment",lambda: (i if (i:=inventory())["enrolled"] and i["last_seen"]
                   and "backhaul" in (i.get("configured_adapters") or []) else None))
    print("NATIVE_AUTHENTICATED_ENROLLMENT_PASS",json.dumps(enrolled),flush=True)
    if not remote:
        previous_seen=enrolled["last_seen"]
        agent_pid=lifecycle.activation(agent,"agent-update",new,old,agent_backup,True,True)
        require(int(native_state(controller["binding"]["Unit"])["MainPID"])==controller_pid,"Agent upgrade restarted Controller")
        wait("Agent authenticated reconnect",lambda: (i if (i:=inventory())["enrolled"] and i["last_seen"]!=previous_seen else None))
        print("NATIVE_AGENT_RECONNECT_PASS",flush=True)
    resources=[
        {"engine":"backhaul","instance":"connected-server","backhaul":{"role":"server","transport":"tcp",
         "tunnel":f"127.0.0.1:{tunnel_port}","entry":f"127.0.0.1:{entry_port}","backend":backend_addr,"credential":"fixture"}},
        {"engine":"backhaul","instance":"connected-client","backhaul":{"role":"client","transport":"tcp",
         "tunnel":f"127.0.0.1:{tunnel_port}","credential":"fixture"}}]
    def job(id,action,resource):
        request(ctl_socket,"/v1/jobs","POST",{"id":id,"node":node,"action":action,"fence":0,"resource":resource},202)
        def terminal():
            j=request(ctl_socket,"/v1/jobs/"+id)
            if j["state"] in ("verified","rejected","uncertain"):
                require(j["state"]=="verified",f"{id} not verified: {j}")
                return j
        result=wait(id,terminal,seconds=45)
        print("NATIVE_REMOTE_EFFECT_VERIFIED",id,json.dumps(result),flush=True)
        return result
    receipts=[job("engine-create-"+str(i),"ensure",r) for i,r in enumerate(resources)]
    instances=[root.name+"-backhaul@"+sha(("backhaul:"+r["instance"]).encode())+".service" for r in resources]
    engine_pids=[native_state(name)["MainPID"] for name in instances]
    require(all(int(pid)>0 for pid in engine_pids),"native engine PIDs not available")
    def payload():
        sent=secrets.token_bytes(4096)
        try:
            with socket.create_connection(("127.0.0.1",entry_port),timeout=1) as c:
                c.settimeout(2); c.sendall(sent)
                got=b""
                while len(got)<len(sent):
                    part=c.recv(len(sent)-len(got))
                    if not part:
                        return False
                    got+=part
                return got==sent
        except OSError:
            return False
    wait("native Backhaul payload",payload)
    if remote:
        before = wait("predecessor authenticated runtime", lambda: (inventory().get("last_runtime") or {}).get("identity"))
        def preserved_independent():
            require(native_state(args.preserve_service)==preserved, "original Agent changed")
            require(int(native_state(controller["binding"]["Unit"])["MainPID"])==controller_pid, "Controller changed")
            require([native_state(name)["MainPID"] for name in instances]==engine_pids, "independent engine changed")
        agent_pid=remote_update(lifecycle,agent,agent_config,agent_backup,*remote,ctl_socket,node,
                                inventory,before,preserved_independent,payload)
        require([request(ctl_socket,"/v1/jobs/engine-create-"+str(i)) for i in range(2)]==receipts,
                "original remote receipts changed")
    else:
        lifecycle.local("unit-remove",{"unit":template},ok=False)
        lifecycle.local("unit-detach",{"unit":template})
        adopted=lifecycle.local("unit-adopt",{"unit":template})
        require(adopted["ownership"]["generation"]!=template_status["ownership"]["generation"],"template re-adoption retained old authority")
        require([native_state(name)["MainPID"] for name in instances]==engine_pids,"template adoption restarted engine")
        print("NATIVE_ENGINE_ADOPT_AND_PAYLOAD_PASS",engine_pids,flush=True)
        old_seen=inventory()["last_seen"]
        controller_pid=lifecycle.activation(controller,"controller-update",new,old,ctl_backup,False,True)
        wait("Controller authenticated reconnect",lambda: (i if (i:=inventory())["last_seen"]!=old_seen else None))
        require(int(native_state(agent["binding"]["Unit"])["MainPID"])==agent_pid,"Controller update restarted Agent")
        require([native_state(name)["MainPID"] for name in instances]==engine_pids,"Controller update restarted independent engine")
        require([request(ctl_socket,"/v1/jobs/engine-create-"+str(i)) for i in range(2)]==receipts,"original remote receipts changed")
        wait("payload after Controller upgrade",payload)
        print("NATIVE_CONTROLLER_ONLINE_BACKUP_UPDATE_PASS",flush=True)
        # Stop/start the selected Agent at the same immutable version while
        # the independently supervised engine continues to carry payload.
        lifecycle.local("unit-stop",{"unit":agent["unit"],"binding":agent["binding"]})
        wait("payload during Agent downtime",payload)
        require([native_state(name)["MainPID"] for name in instances]==engine_pids,"Agent stop changed independent engine")
        old_seen=inventory()["last_seen"]
        agent_pid=lifecycle.activation(agent,"agent-resume",new,new)
        wait("Agent resume and authenticated contact",lambda: (i if (i:=inventory())["last_seen"]!=old_seen else None))
        require([native_state(name)["MainPID"] for name in instances]==engine_pids,"Agent resume changed independent engine")
        wait("payload after Agent resume",payload)
        print("NATIVE_INDEPENDENT_DATA_PLANE_PASS",flush=True)
    for i in (1,0):
        job("engine-remove-"+str(i),"remove",resources[i])
    removed=lifecycle.local("unit-remove",{"unit":template})
    require(removed["load_state"]=="not-found" and not Path(template["fragment"]["path"]).exists(),"engine template remains installed")
    lifecycle.remove(agent)
    lifecycle.remove(controller)
    require(journal.is_file() and pg_data.is_dir(),"uninstall removed native state")
    as_pg(pg/"pg_ctl","-D",pg_data,"-m","fast","-w","stop")
    pg_status=subprocess.run(["runuser","-u","postgres","--",str(pg/"pg_ctl"),"-D",str(pg_data),"status"],capture_output=True,text=True)
    require(pg_status.returncode==3 and not (pg_data/"postmaster.pid").exists(),"private database shutdown unverified")
    backend.close()
    require(native_state(args.preserve_service)==preserved,"existing service state changed")
    for name in [agent["binding"]["Unit"],controller["binding"]["Unit"],*instances]:
        state=native_state(name)
        require(state["MainPID"]=="0" and state["ActiveState"]=="inactive","fixture service remains active: "+name)
    print("NATIVE_REMOTE_UPDATE_FIXTURE_PASS" if remote else "NATIVE_CONNECTED_LIFECYCLE_PASS",root,flush=True)


if __name__=="__main__":
    main()
