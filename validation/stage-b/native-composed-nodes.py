#!/usr/bin/env python3
"""R1 two-VM installed engine acceptance on a selected private path.

Explicitly selected dedicated Incus guests only, with separate fixture Agents,
journals, protected artifacts, templates, credentials and receiver. No baseline
service, link, address, route, sysctl or host package is modified.
The original mixed-engine scenario uses planned retirement/re-admission.
The managed FRP scenario instead uses the actual private Controller/PostgreSQL
and authenticated Agents with in-place engine_migrate, reverse migration and
durable receipt replay. Failure retains exact fixture state for reconciliation.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import socket
import ssl
import sqlite3
import subprocess
import sys
import threading
import time

from importlib.util import module_from_spec, spec_from_file_location
from urllib.parse import urlencode

def load(name, file):
    spec=spec_from_file_location(name, Path(__file__).with_name(file))
    m=module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

common=load("connected_fixture", "native-connected-lifecycle.py")
run, identity, require, native_state = common.run, common.identity, common.require, common.native_state
wait, sha = common.wait, common.sha
write_private, Lifecycle = common.write_private, common.NativeLifecycle
NAMES=("frp-stable","frp-canary","bh-stable","bh-selected")
MANAGED_NAMES=("frp-stable","frp-canary")
BACKHAUL_MODES=("tcp","tcpmux","udp","ws","wss","wsmux","wssmux")
MATRIX_NAMES=tuple("bh-"+mode for mode in BACKHAUL_MODES)
MATRIX_SELECTED="bh-wssmux"
def names_for(plan):
    names=MATRIX_NAMES if plan.get("matrix") else MANAGED_NAMES if plan.get("managed") else NAMES
    require(tuple(plan["ports"])==names,"fixture resource plan differs from selected scenario")
    return names

def tags_for(names):
    return {name: i+1 for i,name in enumerate(names)}

def protocols_for(plan,name):
    if not plan.get("matrix") or name=="bh-tcp":
        return ("tcp","udp")
    return ("udp",) if name=="bh-udp" else ("tcp",)

def matrix_options(role,transport):
    # Only fixture-owned runtime options; never invoke host-wide tuning.
    opts={"skip_optz":True,"log_level":"warn"}
    if role=="server": opts.update(channel_size=32,heartbeat=5)
    else: opts.update(connection_pool=4,retry_interval=1,dial_timeout=3,aggressive_pool=False)
    if transport!="udp": opts.update(nodelay=True,keepalive_period=20)
    if transport in ("tcpmux","wsmux","wssmux"):
        opts.update(mux_version=2,mux_framesize=16384)
        if role=="server": opts["mux_con"]=2
    return opts
FILES=("nodrix","frps","frpc","frps-0711","frpc-0711","backhaul",
       "native-composed-nodes.py","native-connected-lifecycle.py",
       "native-unit-lifecycle.py","installed-process.py")
MATRIX_FILES=tuple(f for f in FILES if not f.startswith(("frps","frpc")))
MANAGED_FILES=tuple(f for f in FILES if f!="backhaul")
SCOPE="AChWorks/nodrix#1"
ORIGINAL=("nodrix-agent.service",)
FRP_NAME="native-composed.test.invalid"

def request(path,route,method="GET",body=None,expected=200):
    # The shared installed-process helper defaults to two seconds. Engine
    # retirement can outlast that; let the configured 25s effect deadline
    # produce its durable receipt instead of canceling the server request.
    conn=common.process_fixture.UnixHTTP(path)
    conn.timeout=35
    try:
        conn.request(method,route,body=None if body is None else json.dumps(body),
                     headers={"Content-Type":"application/json"})
        res=conn.getresponse()
        raw=res.read()
        require(res.status==expected,f"{method} {route}: HTTP {res.status}, expected {expected}")
        return json.loads(raw)
    finally:
        conn.close()


def require_label(label):
    require(re.fullmatch(r"nodrix-r1-composed-[a-z0-9]+",label) is not None,"select fixture name")

def root_for(label):
    require_label(label)
    return Path("/opt")/label

def state_of(names):
    out={}
    for name in names:
        s=native_state(name)
        require(s["ActiveState"]=="active" and int(s["MainPID"])>0,"preserved service unavailable")
        out[name]=s
    return out

def bind_ports(ip,count):
    sockets=[]
    ports=[]
    try:
        for _ in range(count):
            t=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
            t.bind((ip,0))
            sockets.append(t)
            port=t.getsockname()[1]
            u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
            u.bind((ip,port))
            sockets.append(u)
            ports.append(port)
        return ports
    finally:
        for s in sockets: s.close()

def read_exact(conn,n):
    data=b""
    while len(data)<n:
        part=conn.recv(n-len(data))
        if not part: raise OSError("premature EOF")
        data+=part
    return data

def receiver(config):
    raw=json.loads(Path(config).read_text())
    plan=raw["ports"] if "ports" in raw else raw
    tcp_bytes=raw.get("tcp_bytes",8192)
    tags=tags_for(plan)
    def transformed(data,tag):
        return bytes([data[0]^tag])+data[1:]
    def record(name,network,data):
        print("RECEIVER",name,network,len(data),sha(data),flush=True)
    def tcp_conn(c,name,tag):
        try:
            with c:
                c.settimeout(5)
                data=read_exact(c,tcp_bytes)
                record(name,"tcp",data)
                c.sendall(transformed(data,tag))
        except OSError: pass
    def tcp_loop(s,name,tag):
        while True:
            c,_=s.accept()
            threading.Thread(target=tcp_conn,args=(c,name,tag),daemon=True).start()
    def udp_loop(s,name,tag):
        while True:
            data,peer=s.recvfrom(65535)
            if len(data)==1024:
                record(name,"udp",data)
                s.sendto(transformed(data,tag),peer)
    sockets=[]
    for name,tag in tags.items():
        port=plan[name]
        t=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        bind=raw.get("binds",{}).get(name,"127.0.0.1")
        t.bind((bind,port)); t.listen()
        u.bind((bind,port))
        sockets.extend((t,u))
        threading.Thread(target=tcp_loop,args=(t,name,tag),daemon=True).start()
        threading.Thread(target=udp_loop,args=(u,name,tag),daemon=True).start()
    print("RECEIVER_READY",flush=True)
    threading.Event().wait()

def setup_managed_controller(root, life, inp, plan):
    """Use the existing native application lifecycle and a private PG cluster."""
    postgres, owner = pwd.getpwnam("postgres"), pwd.getpwnam("nodrix-controller")
    pg = Path(run("pg_config", "--bindir").strip())
    data = common.owned_dir(root/"pg", postgres, 0o700)
    sock = common.owned_dir(root/"pgsocket", postgres, 0o700)
    os.chown(sock, postgres.pw_uid, owner.pw_gid)
    sock.chmod(0o770)
    ctl = common.owned_dir(root/"controller", owner, 0o700)
    tls = {}
    for k, name in (("cert","controller.pem"),("key","controller.key"),("ca","ca.pem")):
        dst=ctl/name
        shutil.copyfile(inp/("management-"+name),dst)
        os.chown(dst,owner.pw_uid,owner.pw_gid)
        dst.chmod(0o600)
        tls[k]=str(dst)
    def as_pg(*cmd):
        return run("runuser","-u","postgres","--",*map(str,cmd))
    as_pg(pg/"initdb","-D",data,"-U","postgres","--auth-local=peer",
          "--auth-host=reject","--no-locale","--encoding=UTF8")
    as_pg(pg/"pg_ctl","-D",data,"-l",data/"fixture.log","-o",
          f"-k {sock} -c listen_addresses='' -c unix_socket_permissions=0777 -p 5432","-w","start")
    admin=[pg/"psql","-X","-v","ON_ERROR_STOP=1","-h",sock,"-p","5432","-U","postgres","-d","postgres"]
    as_pg(*admin,"-c",'CREATE ROLE "nodrix-controller" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE')
    as_pg(*admin,"-c",'CREATE DATABASE nodrix_managed_frp_fixture OWNER "nodrix-controller"')
    config=ctl/"config.json"
    api=ctl/"api.sock"
    write_private(config,{"dsn":f"host={sock} port=5432 user=nodrix-controller dbname=nodrix_managed_frp_fixture sslmode=disable",
        "epoch":"composed-native","socket":str(api),"listen":f"{plan['ip_b']}:{plan['controller_port']}",
        "tls":tls,"local_owners":[0,owner.pw_uid],"request_bytes":1048576,"request_timeout":"5s"},owner)
    app=life.app("controller",owner,config)
    pid=life.activation(app,"controller-first",life.new)
    for registration in plan["registrations"]:
        request(api,"/v1/nodes/register","POST",registration,201)
    return {"app":app,"pid":pid,"socket":str(api),"pg_ctl":str(pg/"pg_ctl"),"pg_data":str(data)}


def wait_managed_agents(socket_path, root, candidate_id, engine):
    def ready():
        result={}
        for side in ("a","b"):
            n=root.name+"-"+side
            i=request(socket_path,"/v1/nodes/"+n+"/inventory")
            if not (i["enrolled"] and i["last_seen"] and engine in (i.get("configured_adapters") or [])):
                return None
            observed=(i.get("last_runtime") or {}).get("identity")
            if not observed or observed["artifact"]!=candidate_id:
                return None
            result[side]={"node":n,"artifact":observed["artifact"],"pid":observed["pid"]}
        return result
    return wait("both authenticated native Agents",ready,seconds=60)


def submit_managed_job(ctl,command):
    require(native_state(ctl["app"]["binding"]["Unit"])["MainPID"]==str(ctl["pid"]),"fixture Controller changed")
    api=ctl["socket"]
    prepared=request(api,"/v1/operations/preview","POST",command)
    require(all(prepared.get(k)==v for k,v in command.items() if k!="resource"),
            "Controller preview changed selected command")
    require(request(api,"/v1/operations/submit","POST",prepared,202)["id"]==command["id"],"submit mismatch")
    def terminal():
        job=request(api,"/v1/jobs/"+command["id"])
        if job["state"] in ("verified","rejected","uncertain"):
            require(job["state"]=="verified",command["id"]+" not verified: "+json.dumps(job))
            require(job["command"]==prepared and job["receipt"]["id"]==command["id"],"exact job changed")
            return job
    job=wait(command["id"],terminal,seconds=90)
    request(api,"/v1/operations/submit","POST",prepared,202)
    require(request(api,"/v1/jobs/"+command["id"])==job,"exact submission replay changed job")
    return job


def ack_managed_receipt(cfg,job):
    command=job["command"]
    require(command["node"]==cfg["node"],"wrong receiving Agent")
    def accepted():
        with sqlite3.connect(Path(cfg["journal"]).as_uri()+"?mode=ro",uri=True) as db:
            row=db.execute("SELECT command,state,receipt,sent FROM operations WHERE id=?",
                           ("remote:"+command["id"],)).fetchone()
        return row if row and row[3]==1 else None
    row=wait("durable acknowledged exact receipt",accepted,seconds=30)
    require(json.loads(row[0])==command and row[1]=="verified" and json.loads(row[2])==job["receipt"],
            "Controller/Agent exact receipt mismatch")
    return {"id":command["id"],"state":row[1],"sent":row[3]}


def guest(args):
    require(os.geteuid()==0 and os.getenv("NODRIX_TEST_NATIVE_SYSTEMD")=="1"
            and socket.gethostname()==args.host,"exact root guest required")
    root=root_for(args.label)
    inp=Path(str(root)+"-input")
    require(inp.is_dir() and not inp.is_symlink(),"selected input not present")
    candidate=str(inp/"nodrix")
    candidate_id=identity(candidate)
    statefile=root/"prepared.json"
    role="server" if args.side=="a" else "client"
    original=ORIGINAL if args.side=="a" else ORIGINAL+("nodrix-controller.service",)
    if native_state("simple-tun-link-ipsec.service")["ActiveState"]=="active":
        original+=("simple-tun-link-ipsec.service",)
    original+=tuple(line.split()[0] for line in run("systemctl","list-units","--all","--plain","--no-legend",
                 "nodrix-backhaul@*").splitlines() if line.split()[2]=="active")
    if args.action=="ports":
        return bind_ports(args.ip if args.side=="a" else "127.0.0.1",
                          args.count or (8 if args.side=="a" else 4))
    if args.action=="controller-port":
        return bind_ports(args.ip,1)[0]
    if args.action=="network":
        return {"routes":json.loads(run("ip","-j","-4","route","get",args.peer,"from",args.ip)),
                "rpf":run("sysctl","net.ipv4.conf.all.rp_filter","net.ipv4.conf."+args.dev+".rp_filter").strip(),
                "original":state_of(original),"boot":Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
    require(args.action!="setup" or not root.exists(),"fixture already exists")
    life=Lifecycle(candidate,root,candidate_id,candidate_id)
    if args.action=="setup":
        plan=json.load(sys.stdin)
        names=names_for(plan)
        matrix=plan.get("matrix",False)
        managed=plan.get("managed",False)
        root.mkdir(mode=0o755)
        root.chmod(0o755)
        print("COMPOSED_GUEST_ROOT",str(root),flush=True)
        for name in ("frp","backhaul","credentials","agent"):
            mode=0o700 if name in ("credentials","agent") else 0o755
            (root/name).mkdir(mode=mode)
            (root/name).chmod(mode)
        for name in ("token","cert","key"):
            if (inp/name).exists():
                shutil.copyfile(inp/name,root/"credentials"/name)
                (root/"credentials"/name).chmod(0o600)
        owner=pwd.getpwnam("nodrix-backhaul")
        life.local("store-init")
        life.artifact(candidate,candidate_id)
        binaries={}
        templates={}
        unit_plans=[]
        frp_name="frps" if role=="server" else "frpc"
        engine_inputs=[] if managed else [("bh-default","backhaul"),("bh-selected","backhaul")]
        if not matrix: engine_inputs[:0]=[("frp-current",frp_name),("frp-older",frp_name+"-0711")]
        for label,file in engine_inputs:
            source=str(inp/file)
            artifact=identity(source)
            deployed=life.artifact(source,artifact)
            binary=deployed["path"]
            if label=="bh-selected":
                require(deployed["reused"] and binary==binaries["bh-default"]["binary"],"compatible Backhaul artifact was not reused")
            directory=root/("frp" if label.startswith("frp") else "backhaul")
            config_name="config.json" if label.startswith("frp") else "config.toml"
            unit_name=root.name+"-"+label+"@.service"
            unit, _=life.unit("",unit_name,f"""[Unit]
Description=NODRIX private composed fixture {label} %i
[Service]
Type=simple
User={owner.pw_uid}
Group={owner.pw_gid}
ExecStart={binary} -c {directory}/%i/{config_name}
Restart=on-failure
RestartSec=1
UMask=0077
[Install]
WantedBy=multi-user.target
""")
            binaries[label]={"binary":binary,"digest":artifact["sha256"],"template":unit["fragment"]["path"],
                             "template_digest":unit["fragment"]["identity"]["sha256"]}
            templates[label]=unit
            unit_plans.append(unit)
        def profile(label,directory,overrides):
            return {**binaries[label],"root":str(root/directory),"credentials":str(root/"credentials"),
                    "systemctl":shutil.which("systemctl"),"ss":shutil.which("ss"),
                    "engine_uid":owner.pw_uid,"engine_gid":owner.pw_gid,"observe_interval":"100ms",
                    "instances":{name:binaries[picked] for name,picked in overrides.items()}}
        config=root/"agent"/"config.json"
        cfg={"node":root.name+"-"+args.side,"epoch":"composed-native","journal":str(root/"agent"/"journal.db"),
             "socket":str(root/"agent"/"api.sock"),"request_bytes":1048576,"effect_timeout":"25s"}
        if not managed:
            cfg["backhaul"]=profile("bh-default","backhaul",
                                {MATRIX_SELECTED if matrix else "bh-selected":"bh-selected"})
        generation=None
        if matrix and role=="server":
            cfg["certificates"]=str(root/"certificates")
            material=life.local("certificate-provision",{"store":cfg["certificates"],"method":"import",
                 "certificate":str(root/"credentials"/"cert"),"key":str(root/"credentials"/"key"),"names":[FRP_NAME]})
            generation=material["generation"]
            require(generation.startswith("cert-"),"shared certificate generation missing")
        if not matrix:
            cfg["frp"]={role:profile("frp-current","frp",{"frp-canary":"frp-older"})}
        controller=None
        if managed:
            cfg["frp"][role]["migration_targets"]=[binaries["frp-older"],binaries["frp-current"]]
            cfg["controller_url"]=f"https://{plan['ip_b']}:{plan['controller_port']}"
            cfg["tls"]={}
            for k,name in (("cert","agent.pem"),("key","agent.key"),("ca","ca.pem")):
                dst=root/"agent"/name
                shutil.copyfile(inp/("management-"+name),dst)
                dst.chmod(0o600)
                cfg["tls"][k]=str(dst)
            join=root/"agent"/"join"
            shutil.copyfile(inp/"management-join",join)
            join.chmod(0o600)
            cfg.update(join_file=str(join),request_timeout="5s",poll_interval="250ms",parallelism=2)
            if args.side=="b":
                controller=setup_managed_controller(root,life,inp,plan)
        write_private(config,cfg)
        app=life.app("agent",pwd.getpwuid(0),config)
        life.activation(app,"agent-first",candidate_id)
        resources={}
        for name in names:
            spec=plan["ports"][name]
            ctl=plan["ip_a"]+":"+str(spec["ctl"])
            entry=plan["ip_a"]+":"+str(spec["entry"])
            backend="127.0.0.1:"+str(spec["backend"])
            if name.startswith("frp"):
                if role=="server":
                    body={"server":{"control":ctl,"proxy_bind":plan["ip_a"],"force_tls":True,
                         "allow_ports":[{"start":spec["entry"],"end":spec["entry"]}],
                         "tls":{"certificate":"cert","key":"key"}}}
                else:
                    body={"client":{"server":ctl,"source":plan["ip_b"],"enable_tls":True,"server_name":FRP_NAME,
                         "tls":{"trusted_ca":"cert"},
                         "proxies":[{"name":name+"-"+n,"protocol":n,"backend":backend,"remote_port":spec["entry"]}
                                    for n in ("tcp","udp")]}}
                resources[name]={"engine":"frp","instance":name,"frp":{"credential":"token",**body}}
            else:
                transport=spec["transport"] if matrix else "tcp"
                body={"role":role,"transport":transport,"tunnel":ctl,"credential":"token"}
                if matrix:
                    body["native"]={"options":matrix_options(role,transport)}
                    if role=="server":
                        body["native"]["mappings"]=[{"bind":entry,"backend":backend},
                            {"bind":plan["ip_a"]+":"+str(spec["entry2"]),"backend":str(spec["backend"])}]
                        if transport=="tcp": body["udp"]=True
                        if transport in ("wss","wssmux"):
                            body["tls"]={"certificate":generation,"key":generation}
                elif role=="server": body.update(entry=entry,backend=backend,udp=True)
                resources[name]={"engine":"backhaul","instance":name,"backhaul":body}
        s={"plan":plan,"app":app,"config":str(config),"resources":resources,"binaries":binaries,
           "templates":unit_plans,"original":state_of(original),"receiver":None,"candidate":candidate_id,
           "controller":controller}
        if args.side=="b":
            rc=root/"receiver.json"
            rc.write_text(json.dumps({"ports":{name:plan["ports"][name]["backend"] for name in names},
                                      "tcp_bytes":65536 if matrix or managed else 8192}))
            rc.chmod(0o644)
            receiver_unit=root.name+"-receiver.service"
            rp,_=life.unit("",receiver_unit,f"""[Unit]
Description=NODRIX disposable distinct receiver
[Service]
Type=simple
User={owner.pw_uid}
Group={owner.pw_gid}
ExecStart={sys.executable} -B {inp}/native-composed-nodes.py receiver {rc}
UMask=0077
""")
            run("systemctl","start","--",receiver_unit)
            wait("receiver readiness",lambda: "RECEIVER_READY" in run("journalctl","-u",receiver_unit,"-o","cat","--no-pager"))
            s["receiver"]={"unit":rp,"name":receiver_unit,"pid":native_state(receiver_unit)["MainPID"]}
        write_private(statefile,s)
        return {"node":cfg["node"],"original":s["original"],"artifacts":binaries}
    require(statefile.is_file(),"fixture state unavailable")
    s=json.loads(statefile.read_text())
    names=names_for(s["plan"])
    matrix=s["plan"].get("matrix",False)
    managed=s["plan"].get("managed",False)
    tags=tags_for(names)
    config=Path(s["config"])
    cfg=json.loads(config.read_text())
    api=cfg["socket"]
    require(s["candidate"]==candidate_id and state_of(original)==s["original"],"preserved service or fixture artifact changed")
    def operation(name,action,id,fence=1,**selection):
        return request(api,"/v1/operations/selected","POST",{"id":id,"node":cfg["node"],"epoch":cfg["epoch"],
                       "action":action,"fence":fence,"resource":s["resources"][name],**selection})
    def status(name):
        key=s["resources"][name]["engine"]+":"+name
        return request(api,"/v1/resources?key="+key)
    def history():
        with sqlite3.connect(Path(cfg["journal"]).as_uri()+"?mode=ro",uri=True) as db:
            rows=db.execute("SELECT fingerprint,command,state,receipt FROM operations ORDER BY seq").fetchall()
        return [{"fingerprint":f,"command":json.loads(c),"state":st,"receipt":json.loads(r) if r else None} for f,c,st,r in rows]
    def selected(name):
        if managed:
            report=status(name)["engine_selection"]
            choice=next(c for c in report["configured_choices"] if c["id"]==report["selected"])
            return next(b for b in s["binaries"].values()
                        if b["digest"]==choice["binary_sha256"] and b["template_digest"]==choice["template_sha256"])
        if name.startswith("frp"):
            return cfg["frp"][role]["instances"].get(name,cfg["frp"][role])
        return cfg["backhaul"]["instances"].get(name,cfg["backhaul"])
    def live(name):
        selection=selected(name)
        key=s["resources"][name]["engine"]+":"+name
        if name.startswith("frp"): key+=":"+role
        unit=Path(selection["template"]).name.replace("@.service","@"+sha(key.encode())+".service")
        native=native_state(unit)
        require(native["ActiveState"]=="active" and native["UnitFileState"]=="enabled" and int(native["MainPID"])>0,"native engine not ready "+name)
        proc=identity(Path("/proc")/native["MainPID"]/"exe")
        require(proc["sha256"]==selection["digest"],"native selected artifact mismatch "+name)
        return {"unit":unit,"pid":native["MainPID"],"sha256":proc["sha256"]}
    if args.action=="managed-ready":
        require(managed and args.side=="b","select fixture Controller")
        ctl=s["controller"]
        return wait_managed_agents(ctl["socket"],root,candidate_id,"frp")
    if args.action=="managed-spec":
        require(managed and args.names in names,"select fixture resource")
        return s["resources"][args.names]
    if args.action=="managed-state":
        require(managed and args.names in names,"select fixture managed resource")
        return status(args.names)
    if args.action=="managed-job":
        require(managed and args.side=="b","select fixture Controller")
        command=json.load(sys.stdin)
        require(command["node"] in (root.name+"-a",root.name+"-b") and
                command["resource"]["engine"]=="frp" and command["resource"]["instance"] in names,
                "outside fixture command")
        return submit_managed_job(s["controller"],command)
    if args.action=="managed-receipt":
        require(managed,"select fixture Agent")
        return ack_managed_receipt(cfg,json.load(sys.stdin))
    if args.action=="managed-restart":
        require(managed,"select fixture Agent only")
        before=history()
        running={n:live(n) for n in names}
        app=s["app"]
        life.local("unit-stop",{"unit":app["unit"],"binding":app["binding"]})
        life.activation(app,"agent-reopen",candidate_id,candidate_id)
        require(history()==before and {n:live(n) for n in names}==running,
                "Agent reopen changed engine processes or exact receipt history")
        return {"pid":native_state(app["binding"]["Unit"])["MainPID"],"history":len(before)}
    if args.action in ("ensure","retire"):
        require(not managed,"managed fixture uses only Controller effects")
        selected_names=args.names.split(",")
        for name in selected_names:
            require(name in names,"unknown fixture resource")
            if args.first:
                take=operation(name,"takeover","take-"+name,0)
                require(take["state"]=="verified" and take["current_fence"]==1,"takeover failed")
            action="ensure" if args.action=="ensure" else "remove"
            id=args.step+"-"+name
            receipt=operation(name,action,id)
            require(receipt["state"]=="verified" and receipt["current_fence"]==1 and
                    receipt["observed"]==("present" if action=="ensure" else "absent"),"native lifecycle failed "+json.dumps(receipt))
            require(operation(name,action,id)==receipt,"exact replay changed")
            if action=="remove":
                require(not status(name)["managed"],"removed instance remains managed")
            print("TYPED_RECEIPT",json.dumps(receipt),flush=True)
        return {name:live(name) for name in selected_names} if args.action=="ensure" else {"retired":selected_names}
    if args.action=="resume-retire":
        # Explicit operator-selected continuation after a failed final
        # retirement. Never blindly resubmit an uncertain mutation.
        for name in args.names.split(","):
            require(name in names,"select fixture resource")
            current=status(name)
            require(current["fence"]==1 and current["local_authority"],"fixture authority changed")
            pending=current.get("pending")
            if pending:
                cmd=current.get("pending_command",{})
                require(pending=="final-"+name and current.get("pending_source")=="local"
                        and cmd.get("id")==pending and cmd.get("action")=="remove"
                        and cmd.get("resource")==s["resources"][name]
                        and cmd.get("node")==cfg["node"] and cmd.get("epoch")==cfg["epoch"]
                        and cmd.get("fence")==1 and cmd.get("actor")=="local-uid:0",
                        "unexpected pending operation; retain fixture")
                receipt=operation(name,"reconcile","reconcile-final-"+name)
                require(receipt["state"]=="verified","exact pending readback unresolved")
                print("TYPED_RECONCILIATION",json.dumps(receipt),flush=True)
                current=status(name)
                require(not current["pending"],"pending outcome remains unresolved")
            if current["managed"]:
                id="resume-final-"+name
                receipt=operation(name,"remove",id)
                require(receipt["state"]=="verified" and receipt.get("observed")=="absent"
                        and receipt["current_fence"]==1,"explicit resumed removal not verified")
                require(operation(name,"remove",id)==receipt,"exact resumed removal replay changed")
                print("TYPED_RECEIPT",json.dumps(receipt),flush=True)
            else:
                # A completed removal must be backed by the retained
                # final-stage receipt, not merely an empty managed flag.
                matches=[r for r in history()
                         if r["command"].get("id") in ("final-"+name,"resume-final-"+name)
                         and r["command"].get("action")=="remove" and r["state"]=="verified"
                         and r["receipt"] and r["receipt"].get("observed")=="absent"]
                require(matches,"no exact completed final-stage removal")
            current=status(name)
            require(not current["managed"] and not current["pending"],"fixture retirement unresolved")
        return {"retired":args.names.split(",")}
    if args.action=="select":
        require(not matrix,"version canary is the mixed-provider scenario")
        name="frp-canary"
        require(not status(name)["managed"] and not status(name)["pending"],"selected resource still owned or unresolved")
        before=history()
        siblings={n:live(n) for n in NAMES if n!=name}
        life.local("unit-stop",{"unit":s["app"]["unit"],"binding":s["app"]["binding"]})
        cfg["frp"][role]["instances"][name]=s["binaries"][args.step]
        write_private(config,cfg)
        life.activation(s["app"],"agent-select-"+args.step,candidate_id,candidate_id)
        require(history()==before,"version selection changed previous receipts")
        require({n:live(n) for n in siblings}==siblings,"version selection restarted siblings")
        return {"selection":args.step,"siblings":siblings}
    if args.action=="live":
        return {name:live(name) for name in args.names.split(",")}
    if args.action=="activation":
        require(matrix and args.side=="b" and args.names==MATRIX_SELECTED and args.step in ("start","stop"),
                "select exact matrix canary activation")
        name=args.names
        seen=operation(name,"inspect",args.step+"-read-"+name,instance_lifecycle={})
        require(seen["state"]=="verified" and seen["desired_lifecycle"]==
                ("active" if args.step=="stop" else "stopped"),"exact selected lifecycle inspection failed")
        selection={"revision":seen["lifecycle_revision"],"native_identity":seen["native_instance_identity"],
                   "native_revision":seen["native_instance_revision"]}
        id=args.step+"-"+name
        r=operation(name,args.step,id,instance_lifecycle=selection)
        expected="active" if args.step=="start" else "stopped"
        require(r["state"]=="verified" and r["desired_lifecycle"]==expected and r["native_lifecycle"]==expected,
                "selected lifecycle effect unverified "+json.dumps(r))
        require(operation(name,args.step,id,instance_lifecycle=selection)==r,"activation receipt replay differs")
        st=status(name)
        require(st["managed"] and st["desired_lifecycle"]==expected and not st["pending"],"managed activation not retained")
        return live(name) if expected=="active" else r
    if args.action=="tls":
        require(matrix and args.side=="b","independent TLS probe from selected peer")
        cert=root/"credentials"/"cert"
        digest=sha(ssl.PEM_cert_to_DER_cert(cert.read_text()))
        ctx=ssl.create_default_context(cafile=str(cert))
        result={}
        for name in ("bh-wss","bh-wssmux"):
            addr=(s["plan"]["ip_a"],s["plan"]["ports"][name]["ctl"])
            with socket.create_connection(addr,timeout=5) as conn:
                with ctx.wrap_socket(conn,server_hostname=FRP_NAME) as tls:
                    require(sha(tls.getpeercert(binary_form=True))==digest,"unexpected TLS leaf")
                    result[name]={"leaf":digest,"tls":tls.version(),"hostname":FRP_NAME}
        return result
    if args.action=="probe":
        require(args.side=="a","probe from selected entry node only")
        negative=args.step=="negative"
        require(not negative or (matrix and args.names==MATRIX_SELECTED),"invalid negative-control scope")
        results=[]
        for name in args.names.split(","):
            require(name in names,"unknown probe resource")
            spec=s["plan"]["ports"][name]
            for transport in protocols_for(s["plan"],name):
                n=(65536 if matrix or managed else 8192) if transport=="tcp" else 1024
                for mapping in ("entry","entry2") if matrix else ("entry",):
                    address=(s["plan"]["ip_a"],spec[mapping])
                    deadline=time.monotonic()+(5 if negative else 30)
                    while time.monotonic()<deadline:
                        data=secrets.token_bytes(n)
                        want=bytes([data[0]^tags[name]])+data[1:]
                        try:
                            start=time.monotonic()
                            with socket.socket(socket.AF_INET,socket.SOCK_STREAM if transport=="tcp" else socket.SOCK_DGRAM) as conn:
                                conn.settimeout(2)
                                conn.connect(address)
                                conn.sendall(data)
                                got=read_exact(conn,n) if transport=="tcp" else conn.recv(n+1)
                            if got==want:
                                require(not negative,"stopped client unexpectedly delivered payload")
                                results.append({"name":name,"transport":transport,"mapping":mapping,"bytes":n,
                                                "sha256":sha(data),"elapsed_ms":round((time.monotonic()-start)*1000,3)})
                                break
                        except OSError: pass
                        time.sleep(.25)
                    else:
                        require(negative,"receiver payload unavailable "+name+" "+transport+" "+mapping)
                        results.append({"name":name,"transport":transport,"mapping":mapping,"state":"no_matching_payload"})
        return results
    if args.action=="receiver-logs":
        require(args.side=="b" and s["receiver"] is not None,"wrong receiver")
        require(native_state(s["receiver"]["name"])["MainPID"]==s["receiver"]["pid"],"receiver changed")
        return [line for line in run("journalctl","-u",s["receiver"]["name"],"-o","cat","--no-pager").splitlines()
                if line.startswith("RECEIVER ")]
    if args.action=="cleanup":
        for name in names:
            require(not status(name)["managed"] and not status(name)["pending"],"fixture resource still managed")
        if s["receiver"]:
            name=s["receiver"]["name"]
            require(native_state(name)["MainPID"]==s["receiver"]["pid"],"receiver changed")
            run("systemctl","stop","--",name)
            life.local("unit-remove",{"unit":s["receiver"]["unit"]})
        for template in s["templates"]:
            result=life.local("unit-remove",{"unit":template})
            require(result["load_state"]=="not-found","engine template remains")
        life.remove(s["app"])
        if managed and args.side=="b":
            ctl=s["controller"]
            life.remove(ctl["app"])
            run("runuser","-u","postgres","--",ctl["pg_ctl"],"-D",ctl["pg_data"],"-m","fast","-w","stop")
            require(not (Path(ctl["pg_data"])/"postmaster.pid").exists(),"fixture PostgreSQL remains active")
        require(Path(cfg["journal"]).is_file() and state_of(original)==s["original"],"preserved state changed")
        return {"retained":str(root),"receipts":len(history()),"original":s["original"]}
    raise RuntimeError("unknown guest action")

def orchestrate(a):
    require(os.geteuid()==0,"run on the authorized Incus lab host as root")
    root=root_for(a.label)
    inp=Path(str(root)+"-input")
    bundle=Path(a.bundle).resolve(strict=True)
    manifest=bundle/"SHA256SUMS"
    require(identity(manifest)["sha256"]==a.manifest_sha256,"selected manifest mismatch")
    names=MATRIX_NAMES if a.backhaul_matrix else MANAGED_NAMES if a.managed_frp else NAMES
    files=MATRIX_FILES if a.backhaul_matrix else MANAGED_FILES if a.managed_frp else FILES
    hashes={}
    for line in manifest.read_text().splitlines():
        h,name=line.split(None,1)
        name=name.strip()
        require(name in files and name not in hashes and identity(bundle/name)["sha256"]==h,"bundle member mismatch")
        hashes[name]=h
    require(set(hashes)==set(files),"bundle incomplete")
    guests={"a":(a.a,a.a_uuid,a.a_ip,a.b_ip),"b":(a.b,a.b_uuid,a.b_ip,a.a_ip)}
    for side,(host,uuid,ip,peer) in guests.items():
        require(run("incus","config","get",host,"user.nodrix-scope").strip()==SCOPE
                and run("incus","config","get",host,"volatile.uuid").strip()==uuid
                and run("incus","exec",host,"--","hostname").strip()==host,"guest scope mismatch")
        for path in (root,inp):
            absent=run("incus","exec",host,"--","sh","-c",'test ! -e "$1" && test ! -L "$1" && echo ABSENT',"sh",str(path))
            require(absent.strip()=="ABSENT","fixture collision or absent guest")
    evidence=Path("/root")/(a.label+"-evidence")
    evidence.mkdir(mode=0o700)
    print("COMPOSED_HOST_EVIDENCE",evidence,flush=True)
    # Disposable certificate and token only; no baseline material is accessed.
    material=evidence/"material"
    material.mkdir(mode=0o700)
    write_private(material/"token",secrets.token_hex(32))
    run("openssl","req","-x509","-newkey","ed25519","-nodes","-days","1",
        "-subj","/CN="+FRP_NAME,"-addext","subjectAltName=DNS:"+FRP_NAME,
        "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,digitalSignature,keyCertSign",
        "-addext","extendedKeyUsage=serverAuth","-keyout",str(material/"key"),"-out",str(material/"cert"))
    for f in ("key","cert"): (material/f).chmod(0o600)
    registrations=[]
    if a.managed_frp:
        management=material/"management"
        management.mkdir(mode=0o700)
        certs=common.certificates(management,("controller","agent-a","agent-b"),pwd.getpwuid(0),a.b_ip)
        for side in ("a","b"):
            join=secrets.token_urlsafe(32)
            write_private(management/("join-"+side),join)
            der=subprocess.run(["openssl","x509","-in",certs["agent-"+side]["cert"],"-outform","DER"],
                               check=True,capture_output=True).stdout
            registrations.append({"node":root.name+"-"+side,"certificate_sha256":sha(der),
                "join_sha256":sha(join.encode()),"expires_at":(dt.datetime.now(dt.timezone.utc)+dt.timedelta(minutes=30)).isoformat()})
    def transfer(host,src,dst,mode):
        # Native stdin transfer is individually verified; no success-only
        # assumption about the host/guest transport.
        with Path(src).open("rb") as payload:
            subprocess.run(["incus","exec",host,"--","bash","-c",
                'umask 077; set -C; cat > "$1"; chmod "$2" "$1"',"bash",str(dst),mode],
                stdin=payload,check=True,timeout=60,capture_output=True)
        require(run("incus","exec",host,"--","sha256sum",str(dst)).split()[0]==identity(src)["sha256"],
                "guest input digest differs "+str(dst))
    def call(side,action,step="",names="",first=False,body=None,count=0):
        host,uuid,ip,peer=guests[side]
        cmd=["incus","exec",host,"--","env","NODRIX_TEST_NATIVE_SYSTEMD=1","python3","-B",
             str(inp/"native-composed-nodes.py"),"guest",action,"--label",a.label,"--side",side,"--host",host,
             "--ip",ip,"--peer",peer,"--dev",a.dev,"--step",step,"--names",names,"--count",str(count)]
        if first: cmd.append("--first")
        r=subprocess.run(cmd,input="" if body is None else json.dumps(body),text=True,capture_output=True,timeout=max(150,40*len(names.split(","))))
        require(r.returncode==0,action+" "+side+" failed: "+r.stdout+r.stderr)
        lines=r.stdout.splitlines()
        require(lines and lines[-1].startswith("RESULT "),"guest result unavailable: "+r.stdout)
        for line in lines[:-1]: print(side,line,flush=True)
        result=json.loads(lines[-1][7:])
        print("COMPOSED_RESULT",side,action,step,json.dumps(result),flush=True)
        return result
    for side,(host,uuid,ip,peer) in guests.items():
        run("incus","exec",host,"--","mkdir","-m","0755",str(inp))
        selected=set(files)-({"frpc","frpc-0711"} if side=="a" else {"frps","frps-0711"})
        for name in sorted(selected):
            transfer(host,bundle/name,inp/name,"0555")
        for name in ("token","cert","key") if side=="a" else ("token","cert"):
            transfer(host,material/name,inp/name,"0600")
        if a.managed_frp:
            sources={"agent.pem":certs["agent-"+side]["cert"],"agent.key":certs["agent-"+side]["key"],
                     "ca.pem":certs["agent-"+side]["ca"],"join":management/("join-"+side)}
            if side=="b":
                sources.update({"controller.pem":certs["controller"]["cert"],"controller.key":certs["controller"]["key"]})
            for name,source in sources.items():
                transfer(host,source,inp/("management-"+name),"0600")
    # Material copies in exact guests are retained for selected re-admission.
    for f in ("token","key","cert"): (material/f).unlink()
    if a.managed_frp:
        shutil.rmtree(management)  # only this invocation-created synthetic material
    material.rmdir()
    before={side:call(side,"network") for side in guests}
    for side,v in before.items(): require(v["routes"][0]["dev"]==a.dev,"existing selected FIB path differs")
    stride=3 if a.backhaul_matrix else 2
    ports_a=call("a","ports",count=stride*len(names))
    ports_b=call("b","ports",count=len(names))
    plan={"ip_a":a.a_ip,"ip_b":a.b_ip,"matrix":a.backhaul_matrix,"managed":a.managed_frp,
          "ports":{name:{"ctl":ports_a[stride*i],"entry":ports_a[stride*i+1],"backend":ports_b[i]}
                   for i,name in enumerate(names)}}
    if a.backhaul_matrix:
        for i,name in enumerate(names):
            plan["ports"][name].update(entry2=ports_a[stride*i+2],transport=BACKHAUL_MODES[i])
    if a.managed_frp:
        plan.update(controller_port=call("b","controller-port"),registrations=registrations)
    write_private(evidence/"plan.json",plan)
    for side in (("b","a") if a.managed_frp else guests):
        call(side,"setup",body=plan)
    all_names=",".join(names)
    stable=",".join(n for n in names if n!=(MATRIX_SELECTED if a.backhaul_matrix else "frp-canary"))
    if a.managed_frp:
        return qualify_managed_frp(a,call,guests,plan,before,hashes,evidence)
    initial={side:call(side,"ensure","initial",all_names,True) for side in guests}
    for side in guests:
        if a.backhaul_matrix:
            require(all(initial[side][n]["sha256"]==hashes["backhaul"] for n in names) and
                    len({initial[side][n]["unit"] for n in names})==len(names),"matrix native instance identity mismatch")
        else:
            prefix="frps" if side=="a" else "frpc"
            require(initial[side]["frp-stable"]["sha256"]==hashes[prefix] and
                    initial[side]["frp-canary"]["sha256"]==hashes[prefix+"-0711"] and
                    initial[side]["bh-stable"]["sha256"]==hashes["backhaul"] and
                    initial[side]["bh-selected"]["sha256"]==hashes["backhaul"] and
                    initial[side]["bh-stable"]["unit"]!=initial[side]["bh-selected"]["unit"],
                    "initial side-by-side version/instance selection not verified")
    samples=[]
    def probe(names):
        batch=call("a","probe",names=names)
        logs=set(call("b","receiver-logs"))
        for v in batch:
            marker=f"RECEIVER {v['name']} {v['transport']} {v['bytes']} {v['sha256']}"
            require(marker in logs,"independent receiver evidence absent")
        samples.extend(batch)
    probe(all_names)
    if a.backhaul_matrix:
        write_private(evidence/"tls.json",call("b","tls"))
        call("b","activation","stop",MATRIX_SELECTED)
        negative=call("a","probe","negative",MATRIX_SELECTED)
        require(len(negative)==2 and all(v["state"]=="no_matching_payload" for v in negative),
                "negative control missing")
        write_private(evidence/"negative.json",negative)
        probe(stable)
        require(call("a","live",names=all_names)==initial["a"],"server changed during client stop")
        require(call("b","live",names=stable)=={n:initial["b"][n] for n in names if n!=MATRIX_SELECTED},
                "independent clients changed during selected stop")
        resumed=call("b","activation","start",MATRIX_SELECTED)
        require(resumed["pid"]!=initial["b"][MATRIX_SELECTED]["pid"] and resumed["sha256"]==hashes["backhaul"],
                "new selected process identity unavailable")
        probe(all_names)
        require(call("a","live",names=all_names)==initial["a"] and
                call("b","live",names=stable)=={n:initial["b"][n] for n in names if n!=MATRIX_SELECTED},
                "unrelated native processes changed on resume")
        print("BACKHAUL_MATRIX_SELECTED_RECOVERY_PASS",a.dev,flush=True)
    else:
        for target in ("frp-current","frp-older"):
            for side in ("b","a"): call(side,"retire",target+"-retire","frp-canary")
            probe(stable)
            for side in guests: call(side,"select",target)
            for side in guests: call(side,"ensure",target+"-ensure","frp-canary")
            probe(all_names)
            for side in guests:
                now=call(side,"live",names=all_names)
                require(all(now[n]==initial[side][n] for n in NAMES if n!="frp-canary"),"unrelated engine restarted")
                expected=hashes[("frps" if side=="a" else "frpc")+("-0711" if target=="frp-older" else "")]
                require(now["frp-canary"]["sha256"]==expected,"selected canary version not running")
            print("COMPOSED_SELECTED_VERSION_PASS",target,flush=True)
    after={side:call(side,"network") for side in guests}
    for side in guests:
        old,new=before[side],after[side]
        require(old["original"]==new["original"] and old["boot"]==new["boot"] and old["rpf"]==new["rpf"] and
                all(old["routes"][0].get(key)==new["routes"][0].get(key) for key in ("dst","from","dev","gateway","prefsrc")),
                "baseline network or service observation changed")
    write_private(evidence/"samples.json",samples)
    for side in ("b","a"): call(side,"retire","final",all_names)
    for side in ("b","a"): call(side,"cleanup")
    print("NATIVE_TWO_VM_BACKHAUL_MATRIX_PASS" if a.backhaul_matrix else "NATIVE_TWO_VM_COMPOSED_VERSION_PASS",
          len(samples),str(evidence),flush=True)

def qualify_managed_frp(a,call,guests,plan,before,hashes,evidence):
    """One installed real Controller, two remote Agents and actual FRP
    selected/sibling pairs. Never release/recreate the selected resource
    just to change version. Existing IPIP only, no new route/link effects."""
    enrolled=call("b","managed-ready")
    names=MANAGED_NAMES
    specs={side:{name:call(side,"managed-spec",names=name) for name in names} for side in guests}
    saved=[]
    samples=[]
    def job(side,name,action,label,**fields):
        resource=specs[side][name]
        if action!="ensure":
            st=call(side,"managed-state",names=name)
            resource=st["spec"]
            require(st["managed"] and not st["pending"] and not st["local_authority"] and st["fence"]==0,
                    "exact central ownership missing")
        command={"id":label+"-"+side+"-"+name,"node":enrolled[side]["node"],"action":action,
                 "fence":0,"resource":resource,**fields}
        result=call("b","managed-job",body=command)
        call(side,"managed-receipt",body=result)
        saved.append(result)
        return result
    def payload():
        batch=call("a","probe",names=",".join(names))
        logs=set(call("b","receiver-logs"))
        for v in batch:
            require(f"RECEIVER {v['name']} {v['transport']} {v['bytes']} {v['sha256']}" in logs,
                    "independent receiver hash missing")
        samples.extend(batch)
    for side in guests:
        for name in names: job(side,name,"ensure","initial")
    initial={side:call(side,"live",names=",".join(names)) for side in guests}
    for side in guests:
        binary="frps" if side=="a" else "frpc"
        require(initial[side]["frp-stable"]["sha256"]==hashes[binary] and
                initial[side]["frp-canary"]["sha256"]==hashes[binary+"-0711"],"initial independent version choice differs")
    payload()
    def siblings():
        for side in guests:
            require(call(side,"live",names="frp-stable")["frp-stable"]==initial[side]["frp-stable"],
                    "independent stable process restarted")
    for version in ("current","older"):
        # Client first for upgrade and server first for reverse migration;
        # each selected peer still talks to its unchanged opposite version.
        for side in (("b","a") if version=="current" else ("a","b")):
            name="frp-canary"
            st=call(side,"managed-state",names=name)
            report=st["engine_selection"]
            binary=("frps" if side=="a" else "frpc")+("-0711" if version=="older" else "")
            target=next(c["id"] for c in report["configured_choices"] if c["binary_sha256"]==hashes[binary])
            before_live={s:call(s,"live",names=",".join(names)) for s in guests}
            job(side,name,"engine_migrate",version,
                engine_migration={"from":report["selected"],"to":target,"revision":st["repair_revision"]})
            after=call(side,"managed-state",names=name)
            require(after["engine_selection"]["selected"]==target and after["engine_selection"]["origin"]=="journal"
                    and after["spec"]==st["spec"],"effective selection or retained native resource changed")
            actual=call(side,"live",names=name)[name]
            require(actual["sha256"]==hashes[binary] and actual["pid"]!=before_live[side][name]["pid"],
                    "actual selected process did not transition")
            peer="a" if side=="b" else "b"
            require(call(peer,"live",names=",".join(names))==before_live[peer],"opposite node process restarted")
            siblings()
            payload()
            # Ordinary inspect/ensure now use the persisted selection,
            # not the configured initial per-instance override.
            job(side,name,"inspect",version+"-inspect")
            job(side,name,"ensure",version+"-ensure")
            require(call(side,"live",names=name)[name]==actual,"ordinary effect restarted migrated process")
        if version=="current":
            pid=call("b","managed-restart")["pid"]
            require(str(call("b","managed-ready")["b"]["pid"])==pid,"reopened Agent not authenticated")
            siblings()
            payload()
        print("MANAGED_FRP_SELECTED_VERSION_PASS",version,flush=True)
    after={side:call(side,"network") for side in guests}
    for side in guests:
        old,new=before[side],after[side]
        require(old["original"]==new["original"] and old["boot"]==new["boot"] and old["rpf"]==new["rpf"] and
                all(old["routes"][0].get(k)==new["routes"][0].get(k) for k in ("dst","from","dev","gateway","prefsrc")),
                "existing network or service changed")
    for side in ("b","a"):
        for name in names: job(side,name,"remove","final")
    write_private(evidence/"managed-jobs.json",saved)
    write_private(evidence/"samples.json",samples)
    for side in ("a","b"): call(side,"cleanup")
    print("NATIVE_TWO_VM_MANAGED_FRP_MIGRATION_PASS",len(saved),len(samples),str(evidence),flush=True)


def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="mode",required=True)
    h=sub.add_parser("host")
    for flag in ("bundle","manifest-sha256","label","a","a-uuid","a-ip","b","b-uuid","b-ip","dev"):
        h.add_argument("--"+flag,required=True)
    scenarios=h.add_mutually_exclusive_group()
    scenarios.add_argument("--backhaul-matrix",action="store_true",help="all seven native Backhaul transports on the selected existing path")
    scenarios.add_argument("--managed-frp",action="store_true",help="real Controller and two Agents with independent in-place FRP version migration")
    g=sub.add_parser("guest")
    g.add_argument("action",choices=("ports","controller-port","network","setup","ensure","retire","resume-retire","select","live","probe","activation","tls","receiver-logs","managed-ready","managed-spec","managed-state","managed-job","managed-receipt","managed-restart","cleanup"))
    for flag in ("label","side","host","ip","peer","dev"):
        g.add_argument("--"+flag,required=True)
    g.add_argument("--step",default="")
    g.add_argument("--names",default="")
    g.add_argument("--first",action="store_true")
    g.add_argument("--count",type=int,default=0)
    r=sub.add_parser("receiver")
    r.add_argument("config")
    a=p.parse_args()
    if a.mode=="host": orchestrate(a)
    elif a.mode=="receiver": receiver(a.config)
    else: print("RESULT",json.dumps(guest(a)),flush=True)

if __name__=="__main__":
    main()
