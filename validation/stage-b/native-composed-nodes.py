#!/usr/bin/env python3
"""R1 two-VM mixed-engine or full Backhaul transport acceptance on a selected private path.

Explicitly selected dedicated Incus guests only. Each uses a separate local
Agent/journal, protected artifacts, fixture templates, credentials and backend.
No baseline service, link, address, route, sysctl or host package is modified.
The selected canary is explicitly retired/re-admitted for a version change
with retained provisioner material; this is not in-place snapshot migration.
Failure retains the exact fixture and private log for reconciliation.
"""
import argparse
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
BACKHAUL_MODES=("tcp","tcpmux","udp","ws","wss","wsmux","wssmux")
MATRIX_NAMES=tuple("bh-"+mode for mode in BACKHAUL_MODES)
MATRIX_SELECTED="bh-wssmux"
def names_for(plan):
    names=MATRIX_NAMES if plan.get("matrix") else NAMES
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
        t.bind(("127.0.0.1",port)); t.listen()
        u.bind(("127.0.0.1",port))
        sockets.extend((t,u))
        threading.Thread(target=tcp_loop,args=(t,name,tag),daemon=True).start()
        threading.Thread(target=udp_loop,args=(u,name,tag),daemon=True).start()
    print("RECEIVER_READY",flush=True)
    threading.Event().wait()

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
    if args.action=="ports":
        return bind_ports(args.ip if args.side=="a" else "127.0.0.1",
                          args.count or (8 if args.side=="a" else 4))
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
        engine_inputs=[("bh-default","backhaul"),("bh-selected","backhaul")]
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
             "socket":str(root/"agent"/"api.sock"),"request_bytes":1048576,"effect_timeout":"25s",
             "backhaul":profile("bh-default","backhaul",
                                {MATRIX_SELECTED if matrix else "bh-selected":"bh-selected"})}
        generation=None
        if matrix and role=="server":
            cfg["certificates"]=str(root/"certificates")
            material=life.local("certificate-provision",{"store":cfg["certificates"],"method":"import",
                 "certificate":str(root/"credentials"/"cert"),"key":str(root/"credentials"/"key"),"names":[FRP_NAME]})
            generation=material["generation"]
            require(generation.startswith("cert-"),"shared certificate generation missing")
        if not matrix:
            cfg["frp"]={role:profile("frp-current","frp",{"frp-canary":"frp-older"})}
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
           "templates":unit_plans,"original":state_of(original),"receiver":None,"candidate":candidate_id}
        if args.side=="b":
            rc=root/"receiver.json"
            rc.write_text(json.dumps({"ports":{name:plan["ports"][name]["backend"] for name in names},
                                      "tcp_bytes":65536 if matrix else 8192}))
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
    if args.action in ("ensure","retire"):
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
                n=(65536 if matrix else 8192) if transport=="tcp" else 1024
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
    names=MATRIX_NAMES if a.backhaul_matrix else NAMES
    files=MATRIX_FILES if a.backhaul_matrix else FILES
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
    def call(side,action,step="",names="",first=False,body=None,count=0):
        host,uuid,ip,peer=guests[side]
        cmd=["incus","exec",host,"--","env","NODRIX_TEST_NATIVE_SYSTEMD=1","python3","-B",
             str(inp/"native-composed-nodes.py"),"guest",action,"--label",a.label,"--side",side,"--host",host,
             "--ip",ip,"--peer",peer,"--dev",a.dev,"--step",step,"--names",names,"--count",str(count)]
        if first: cmd.append("--first")
        r=subprocess.run(cmd,input=None if body is None else json.dumps(body),text=True,capture_output=True,timeout=max(150,40*len(names.split(","))))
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
            run("incus","file","push",str(bundle/name),host+str(inp/name),"--uid=0","--gid=0","--mode=0555")
        for name in sorted(selected):
            got=run("incus","exec",host,"--","sha256sum",str(inp/name)).split()[0]
            require(got==hashes[name],"guest input mismatch "+name)
        for name in ("token","cert","key") if side=="a" else ("token","cert"):
            run("incus","file","push",str(material/name),host+str(inp/name),"--uid=0","--gid=0","--mode=0600")
            require(run("incus","exec",host,"--","sha256sum",str(inp/name)).split()[0]==identity(material/name)["sha256"],"fixture material transfer failed")
    # Material copies in exact guests are retained for selected re-admission.
    for f in ("token","key","cert"): (material/f).unlink()
    material.rmdir()
    before={side:call(side,"network") for side in guests}
    for side,v in before.items(): require(v["routes"][0]["dev"]==a.dev,"existing selected FIB path differs")
    stride=3 if a.backhaul_matrix else 2
    ports_a=call("a","ports",count=stride*len(names))
    ports_b=call("b","ports",count=len(names))
    plan={"ip_a":a.a_ip,"ip_b":a.b_ip,"matrix":a.backhaul_matrix,
          "ports":{name:{"ctl":ports_a[stride*i],"entry":ports_a[stride*i+1],"backend":ports_b[i]}
                   for i,name in enumerate(names)}}
    if a.backhaul_matrix:
        for i,name in enumerate(names):
            plan["ports"][name].update(entry2=ports_a[stride*i+2],transport=BACKHAUL_MODES[i])
    write_private(evidence/"plan.json",plan)
    for side in guests: call(side,"setup",body=plan)
    all_names=",".join(names)
    stable=",".join(n for n in names if n!=(MATRIX_SELECTED if a.backhaul_matrix else "frp-canary"))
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

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="mode",required=True)
    h=sub.add_parser("host")
    for flag in ("bundle","manifest-sha256","label","a","a-uuid","a-ip","b","b-uuid","b-ip","dev"):
        h.add_argument("--"+flag,required=True)
    h.add_argument("--backhaul-matrix",action="store_true",help="all seven native Backhaul transports on the selected existing path")
    g=sub.add_parser("guest")
    g.add_argument("action",choices=("ports","network","setup","ensure","retire","resume-retire","select","live","probe","activation","tls","receiver-logs","cleanup"))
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
