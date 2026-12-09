#!/usr/bin/env python3
"""Actual installed protected STL pairing and Controller-managed lifecycle.

Only the selected dedicated Incus lab guests, unique native identities and
disjoint private link networks. Unlike the plain namespace fixture this uses
the shared installed STL State and real service manager; retain compatible
private recovery and exact evidence before any effect. Failure stops the
sequence, preserving the selected original and handoff for reconciliation.
No replacement of installed applications or existing native Links.
"""
import argparse
import datetime as dt
import ipaddress
import json
import os
from pathlib import Path
import pwd
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
from importlib.util import module_from_spec, spec_from_file_location

spec=spec_from_file_location("composed",Path(__file__).with_name("native-composed-nodes.py"))
base=module_from_spec(spec)
spec.loader.exec_module(base)
common=base.common
run,identity,require,native_state,wait,sha=base.run,base.identity,base.require,base.native_state,base.wait,base.sha
write_private,Lifecycle,request=base.write_private,base.Lifecycle,base.request
STL="/usr/local/bin/stl"
DEFAULT_MODES=("wss","quic","masque","ipsec")
MODES=DEFAULT_MODES+("ipsec-nat-t",)
IPSEC_MODES={"ipsec":"esp","ipsec-nat-t":"nat-t"}
FILES=("nodrix","native-stl-managed.py","native-composed-nodes.py",
       "native-connected-lifecycle.py","native-unit-lifecycle.py","installed-process.py")

def stl(*args):
    return json.loads(run(STL,*args,"--json",timeout=90))

def original():
    names=("nodrix-agent.service","simple-tun-link-ipsec.service","simple-tun-link-restore.service",
           "nodrix-controller.service")
    names+=tuple(line.split()[0] for line in run("systemctl","list-units","--all","--plain",
                  "--no-legend","nodrix-backhaul@*").splitlines() if line.split()[2]=="active")
    return {n:native_state(n) for n in names}

def original_snapshot():
    ids=[l["id"] for l in stl("link","list")["links"]]
    return {"services":original(),"intents":{i:stl("link","intent",i) for i in ids},
            "routes":json.loads(run("ip","-j","-4","route","show","table","main")),
            "boot":Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "restore":identity("/etc/systemd/system/simple-tun-link-restore.service"),
            "native_artifact":identity(STL),
            "agent_artifact":identity("/usr/local/libexec/nodrix-lab-r1-01a78e2/nodrix"),
            "agent_config":identity("/etc/nodrix/agent-r1-01a78e2.json")}

def root_for(label):
    base.require_label(label)
    return Path("/opt")/label

def private_json(p):
    return json.loads(Path(p).read_text())

def pair_plan(name, index, ip_a, ip_b, ports, existing):
    # The selected native variant determines the public resource and request.
    # ESP and NAT-T share the same IPsec CLI and management lifecycle.
    mode="ipsec" if name in IPSEC_MODES else name
    n=110+index
    aa,bb=f"10.253.{n}.1/30",f"10.253.{n}.2/30"
    if mode=="masque": aa,bb=f"10.253.{n}.1/32",f"10.253.{n}.2/32"
    if mode=="ipsec": aa,bb=f"10.253.{n}.0/31",f"10.253.{n}.1/31"
    lid="lnk_"+secrets.token_hex(16)
    req={"schema_version":1,"link_id":lid,"underlay":{"local":ip_a,"peer":ip_b},"addresses":{"local":aa,"peer":bb},"role":"listen"}
    if mode in ("wss","quic"):
        req.update(listen_port=ports["a"]["wg"][index],peer_port=ports["b"]["wg"][index],remote_forward_udp_port=ports["b"]["host"][index])
        req["tcp_port" if mode=="wss" else "udp_port"]=ports["a"]["host"][index]
    elif mode=="masque":
        req.update(tcp_port=ports["a"]["host"][index],tls_server_name=ip_a)
    elif mode=="ipsec":
        req={"link_id":lid,"encapsulation":IPSEC_MODES[name],"underlay_local":ip_a,"underlay_peer":ip_b,"local":aa,"peer":bb}
    else:
        raise RuntimeError("unknown selected fixture mode")
    used={v for rows in ports.values() for values in rows.values() for v in values}
    probe_port=next(n for n in range(40000+index,65536) if n not in used and n not in {p["payload_port"] for p in existing.values()})
    return {"id":lid,"mode":mode,"addresses":{"a":aa,"b":bb},"payload_port":probe_port,"request":req}

def validate_pair_resource(v, item, plan, side):
    peer="b" if side=="a" else "a"
    l=v["link"]
    require(v["instance"]==item["id"] and v["engine"]=="stl" and l["underlay_local"]==plan["ip_"+side] and
            l["underlay_peer"]==plan["ip_"+peer] and l["local"]==item["addresses"][side] and
            l["peer"]==item["addresses"][peer],"native committed public resource differs from selected pair")
    if item["mode"]=="ipsec":
        require(l["backend"]=="ipsec-"+item["request"]["encapsulation"],"native IPsec encapsulation differs from selected pair")
    return v

def mode_cli(binary, cfg, mode, action, *args, ok=True):
    cmd=[binary,"ipsec-local"] if mode=="ipsec" else [binary,"carrier-local","-mode",mode]
    result=run(*cmd,"-config",str(cfg),"-action",action,*args,timeout=150,ok=ok)
    return json.loads(result) if result else None

def guest(a):
    require(os.geteuid()==0 and socket.gethostname()==a.host and
            Path("/root/nodrix-lab/SCOPE").read_text().strip()=="AChWorks/nodrix#1 dedicated lab",
            "exact dedicated lab guest required")
    root=root_for(a.label)
    inp=Path(str(root)+"-input")
    candidate=str(inp/"nodrix")
    candidate_id=identity(candidate)
    prepared=root/"prepared.json"
    side,peer=a.side,"b" if a.side=="a" else "a"
    if a.action=="ports":
        # One control port plus disjoint native port selections per fixture mode.
        count=len(MODES)
        ports=base.bind_ports("0.0.0.0",2*count+1)
        return {"host":ports[:count+1],"wg":ports[count+1:]}
    if a.action=="snapshot":
        return original_snapshot()
    life=Lifecycle(candidate,root,candidate_id,candidate_id)
    if a.action=="setup":
        plan=json.load(sys.stdin)
        require(not root.exists() and identity(STL)["sha256"]==plan["stl_sha256"],"fixture root or native artifact differs")
        baseline=original_snapshot()
        require(baseline==plan["before"][side],"baseline changed since selection")
        require(not any(x["pending_operations"] for x in baseline["intents"].values()),"existing native transaction pending")
        actual=private_json("/etc/nodrix/agent-r1-01a78e2.json")
        with sqlite3.connect(Path(actual["journal"]).as_uri()+"?mode=ro",uri=True) as db:
            require(db.execute("SELECT count(*) FROM resources WHERE pending IS NOT NULL").fetchone()[0]==0,
                    "existing Agent pending operation")
        if side=="b":
            ctl=private_json("/var/lib/nodrix-controller/management-8557457/controller.json")
            require(not any(request(ctl["socket"],"/v1/jobs?state="+state)["items"]
                        for state in ("queued","dispatched")),"existing Controller pending job")
        routes=json.loads(run("ip","-j","-4","route","show","table","all"))
        for item in plan["pairs"].values():
            require(item["id"] not in baseline["intents"],"fixture native identity occupied")
            for address in item["addresses"].values():
                selected=ipaddress.ip_network(address,strict=False)
                for row in routes:
                    dst=row.get("dst","default")
                    if dst!="default":
                        require(not ipaddress.ip_network(dst,strict=False).overlaps(selected),
                                "selected fixture address overlaps an existing route")
            absent=stl("link","intent",item["id"])
            require(absent["saved_state"]=="absent" and absent["retained_identity"] is False,
                    "selected native identity not vacant")
        root.mkdir(mode=0o755);root.chmod(0o755)
        recovery=root/"recovery";recovery.mkdir(mode=0o700)
        before_state=identity("/var/lib/simple-tun-link/state.json")
        run("tar","-C","/","-cf",str(recovery/"native-state.tar"),"var/lib/simple-tun-link",
            "etc/systemd/system/simple-tun-link-restore.service")
        (recovery/"native-state.tar").chmod(0o600)
        require(identity("/var/lib/simple-tun-link/state.json")==before_state,"native State changed during recovery acquisition")
        run("tar","-tf",str(recovery/"native-state.tar"))
        write_private(recovery/"baseline.json",{"public":baseline,"state":before_state,"archive":identity(recovery/"native-state.tar")})
        print("PROTECTED_NATIVE_RECOVERY",str(recovery),identity(recovery/"native-state.tar"),flush=True)
        (root/"agent").mkdir(mode=0o700)
        (root/"private").mkdir(mode=0o700)
        life.local("store-init");life.artifact(candidate,candidate_id)
        cfg={"node":root.name+"-"+side,"epoch":"composed-native","journal":str(root/"agent/journal.db"),
             "socket":str(root/"agent/api.sock"),"request_bytes":1048576,"effect_timeout":"75s",
             "stl":{"Binary":STL,"IP":"/usr/sbin/ip","Digest":plan["stl_sha256"]},
             "controller_url":f"https://{plan['ip_b']}:{plan['controller_port']}",
             "request_timeout":"5s","poll_interval":"250ms","parallelism":2,"tls":{}}
        for k,name in (("cert","agent.pem"),("key","agent.key"),("ca","ca.pem")):
            dst=root/"agent"/name
            shutil.copyfile(inp/("management-"+name),dst);dst.chmod(0o600);cfg["tls"][k]=str(dst)
        join=root/"agent/join";shutil.copyfile(inp/"management-join",join);join.chmod(0o600)
        cfg["join_file"]=str(join)
        config=root/"agent/config.json";write_private(config,cfg)
        ctl=base.setup_managed_controller(root,life,inp,plan) if side=="b" else None
        app=life.app("agent",pwd.getpwuid(0),config)
        life.activation(app,"agent-first",candidate_id)
        write_private(prepared,{"plan":plan,"app":app,"controller":ctl,"candidate":candidate_id})
        return {"node":cfg["node"],"recovery":identity(recovery/"native-state.tar")}
    s=private_json(prepared)
    plan=s["plan"]
    require(candidate_id==s["candidate"] and identity(STL)["sha256"]==plan["stl_sha256"],
            "selected fixture artifact changed")
    require(original()==plan["before"][side]["services"],"existing service changed")
    config=root/"agent/config.json";cfg=private_json(config)
    if a.action=="ready":
        require(side=="b","select Controller")
        return base.wait_managed_agents(s["controller"]["socket"],root,candidate_id,"stl")
    if a.action=="job":
        require(side=="b","select Controller")
        command=json.load(sys.stdin)
        require(command["node"] in (root.name+"-a",root.name+"-b") and
                command["resource"]["engine"]=="stl" and command["resource"]["instance"] in
                {v["id"] for v in plan["pairs"].values()},"outside fixture command")
        return base.submit_managed_job(s["controller"],command)
    if a.action=="ack":
        return base.ack_managed_receipt(cfg,json.load(sys.stdin))
    if a.action=="cleanup":
        for p in plan["pairs"].values():
            i=stl("link","intent",p["id"])
            require(i["saved_state"]=="absent" and not i["pending_operations"],"native fixture not retired")
            st=request(cfg["socket"],"/v1/resources?key=stl:"+p["id"])
            require(not st["managed"] and not st["pending"],"managed fixture not retired")
        if (root/"receiver.json").exists():
            unit=private_json(root/"receiver-unit.json")
            name=Path(unit["fragment"]["path"]).name
            run("systemctl","stop","--",name);life.local("unit-remove",{"unit":unit})
        life.remove(s["app"])
        if side=="b":
            ctl=s["controller"];life.remove(ctl["app"])
            run("runuser","-u","postgres","--",ctl["pg_ctl"],"-D",ctl["pg_data"],"-m","fast","-w","stop")
        require(original_snapshot()==plan["before"][side],"original State projection or host route/service changed")
        # External fixture offers were retained until exact native retirement.
        for name in plan["pairs"]:
            p=root/"private"/(name+".offer")
            require(p.is_file() and not p.is_symlink(),"fixture offer unavailable")
            p.unlink()
        return {"retained":str(root),"baseline_preserved":True}
    if a.action=="receiver-start":
        ports={n:v["payload_port"] for n,v in plan["pairs"].items()}
        bind={n:v["addresses"][side].split("/")[0] for n,v in plan["pairs"].items()}
        rc=root/"receiver.json";write_private(rc,{"ports":ports,"binds":bind,"tcp_bytes":65536})
        name=root.name+"-receiver.service"
        unit,_=life.unit("",name,f"""[Unit]
Description=NODRIX dedicated protected carrier receiver
[Service]
Type=simple
User=root
ExecStart={sys.executable} -B {inp}/native-composed-nodes.py receiver {rc}
UMask=0077
""")
        write_private(root/"receiver-unit.json",unit)
        run("systemctl","start","--",name)
        wait("receiver ready",lambda:"RECEIVER_READY" in run("journalctl","-u",name,"-o","cat","--no-pager"))
        return {"unit":name,"pid":native_state(name)["MainPID"]}
    if a.action=="receiver-logs":
        return [line for line in run("journalctl","-u",root.name+"-receiver.service","-o","cat","--no-pager").splitlines() if line.startswith("RECEIVER ")]
    require(a.name in plan["pairs"],"select exact fixture pair")
    item=plan["pairs"][a.name];mode=item["mode"];link=item["id"]
    offer=root/"private"/(a.name+".offer")
    def cli(action,*args,**kwargs):
        return mode_cli(candidate,config,mode,action,*args,**kwargs)
    def resource():
        return cli("observe" if mode=="ipsec" else "resource","-link",link)
    def validate_resource(v):
        return validate_pair_resource(v,item,plan,side)
    if a.action=="create":
        require(side=="a","select creator")
        req=item["request"];p=root/"private"/(a.name+"-request.json");write_private(p,req)
        cli("create","-request",str(p),"-handoff",str(offer))
        validate_resource(resource())
        return {"offer":identity(offer)}
    if a.action=="import":
        require(side=="b","select recipient")
        review=cli("preview","-handoff",str(offer))
        require((review["endpoint"]["link_id"] if mode=="ipsec" else review["link_id"])==link,"unexpected native preview identity")
        p=root/"private"/(a.name+"-review.json");write_private(p,review)
        cli("import","-handoff",str(offer),"-review",str(p))
        return validate_resource(resource())
    if a.action=="resource":
        return validate_resource(resource())
    if a.action=="connect":
        require(mode=="ipsec","select native IPsec")
        p=root/"private"/(a.name+"-resource.json");write_private(p,resource())
        return cli("connect","-resource",str(p))
    if a.action=="state":
        return request(cfg["socket"],"/v1/resources?key=stl:"+link)
    if a.action=="retire":
        review=cli("intent" if mode=="ipsec" else "observe","-link",link)
        p=root/"private"/(a.name+"-retire.json");write_private(p,review)
        require(review["intent"]["saved_state"]=="absent" and review["intent"]["removal_receipts"],"native removal not established")
        result=cli("retire","-link",link,"-review",str(p))
        require(result["retired"] is True,"native retirement not verified")
        return result
    if a.action=="probe":
        addr=(item["addresses"][peer].split("/")[0],item["payload_port"])
        local=item["addresses"][side].split("/")[0]
        tag=base.tags_for(plan["pairs"])[a.name]
        result=[]
        for transport,n in (("tcp",65536),("udp",1024)):
            deadline=time.monotonic()+40
            while time.monotonic()<deadline:
                data=secrets.token_bytes(n)
                want=bytes([data[0]^tag])+data[1:]
                try:
                    with socket.socket(socket.AF_INET,socket.SOCK_STREAM if transport=="tcp" else socket.SOCK_DGRAM) as c:
                        c.settimeout(4);c.bind((local,0));c.connect(addr);c.sendall(data)
                        got=base.read_exact(c,n) if transport=="tcp" else c.recv(n+1)
                        if got==want:
                            result.append({"name":a.name,"side":side,"transport":transport,"bytes":n,"sha256":sha(data)})
                            break
                except OSError: pass
                time.sleep(.4)
            else: raise RuntimeError("receiver payload unverified "+a.name+" "+transport)
        return result
    raise RuntimeError("unknown selected action")

def transfer(host,src,dst):
    with Path(src).open("rb") as payload:
        subprocess.run(["incus","exec",host,"--","sh","-c",'umask 077; set -C; cat > "$1"',"sh",str(dst)],
                       stdin=payload,check=True,timeout=90,capture_output=True)
    require(run("incus","exec",host,"--","sha256sum",str(dst)).split()[0]==identity(src)["sha256"],"guest input digest differs")

def verify_resume(mode,after_start,plan,saved,samples,hosts,root,inp,call):
    names=list(plan["pairs"])
    require(mode in names,"resume mode not selected")
    initial=[f"initial-{stage}-{side}-{n}" for n in names for side in ("a","b") for stage in ("read","adopt")]
    stages=("repair","tune-read","tune","stop-read","stop","start-read","start")
    expected=initial+[f"{stage}-a-{n}" for n in names[:names.index(mode)+int(after_start)] for stage in stages]
    require([j["command"]["id"] for j in saved]==expected and all(j["state"]=="verified" for j in saved),
            "retained operation sequence is not the exact selected probe checkpoint")
    # Read actual Controller jobs and durable Agent rows, never resubmit
    # earlier effects to reconstruct the checkpoint.
    code="""import json,sys,sqlite3,pathlib
from importlib.util import spec_from_file_location,module_from_spec
p=pathlib.Path(sys.argv[1]); side=sys.argv[2]
spec=spec_from_file_location("fixture",str(p)+"-input/native-stl-managed.py")
m=module_from_spec(spec);spec.loader.exec_module(m)
body=json.load(sys.stdin)
s=m.private_json(p/"prepared.json")
assert s["plan"]==body["plan"]
assert m.original()==s["plan"]["before"][side]["services"]
cfg=m.private_json(p/"agent/config.json")
wanted={ "remote:"+j["command"]["id"]:j for j in body["jobs"] if j["command"]["node"]==cfg["node"]}
with sqlite3.connect(pathlib.Path(cfg["journal"]).as_uri()+"?mode=ro",uri=True) as db:
 rows=db.execute("SELECT id,command,state,receipt,sent FROM operations").fetchall()
 assert {row[0] for row in rows}==set(wanted)
 for k,c,state,r,sent in rows:
  assert state=="verified" and sent==1 and json.loads(c)==wanted[k]["command"] and json.loads(r)==wanted[k]["receipt"]
 assert db.execute("SELECT count(*) FROM resources WHERE pending IS NOT NULL").fetchone()[0]==0
if side=="b":
 api=s["controller"]["socket"]
 assert not any(m.request(api,"/v1/jobs?state="+state)["items"] for state in ("queued","dispatched"))
 for j in body["jobs"]:
  assert m.request(api,"/v1/jobs/"+j["command"]["id"])==j
print("RETAINED_RECEIPTS_VERIFIED",side,len(wanted))
"""
    for side,(host,_,_) in hosts.items():
        result=subprocess.run(["incus","exec",host,"--","python3","-B","-c",code,str(root),side],
                              input=json.dumps({"plan":plan,"jobs":saved}),text=True,capture_output=True,timeout=90)
        require(result.returncode==0,"retained receipt mismatch "+side+": "+result.stderr)
        print(result.stdout.strip(),flush=True)
    for n in names:
        for side in hosts:
            st=call(side,"state",n)
            require(st["managed"] and not st["pending"] and not st["local_authority"] and st["fence"]==0 and
                    st["desired_lifecycle"]=="active","retained managed state not active")
    expected_samples={}
    for n in names:
        count=2 if names.index(n)<names.index(mode) else int(after_start) if n==mode else 0
        for side in hosts:
            for transport,size in (("tcp",65536),("udp",1024)):
                expected_samples[(n,side,transport,size)]=count
    actual={k:0 for k in expected_samples}
    logs={side:set(call(side,"receiver-logs")) for side in hosts}
    for v in samples:
        k=(v["name"],v["side"],v["transport"],v["bytes"])
        require(k in actual,"unexpected retained sample")
        actual[k]+=1
        peer="b" if v["side"]=="a" else "a"
        require(f'RECEIVER {v["name"]} {v["transport"]} {v["bytes"]} {v["sha256"]}' in logs[peer],
                "retained receiver evidence missing")
    require(actual==expected_samples,"retained sample sequence differs")
    print("STL_MANAGED_RESUME_PROBE",mode,"post-start" if after_start else "initial",len(saved),len(samples),flush=True)

def orchestrate(a):
    require(os.geteuid()==0,"selected Incus lab host root required")
    root=root_for(a.label);inp=Path(str(root)+"-input")
    bundle=Path(a.bundle).resolve(strict=True)
    manifest=bundle/"SHA256SUMS"
    require(identity(manifest)["sha256"]==a.manifest_sha256,"bundle manifest differs")
    hashes={}
    for line in manifest.read_text().splitlines():
        h,n=line.split(None,1);n=n.strip()
        require(n in FILES and n not in hashes and identity(bundle/n)["sha256"]==h,"bundle member mismatch")
        hashes[n]=h
    require(set(hashes)==set(FILES),"incomplete bundle")
    hosts={"a":(a.a,a.a_uuid,a.a_ip),"b":(a.b,a.b_uuid,a.b_ip)}
    def call(side,action,name="",body=None):
        host,uuid,ip=hosts[side]
        cmd=["incus","exec",host,"--","python3","-B",str(inp/"native-stl-managed.py"),"guest",action,
             "--label",a.label,"--host",host,"--side",side,"--ip",ip,"--name",name]
        r=subprocess.run(cmd,input="" if body is None else json.dumps(body),text=True,capture_output=True,timeout=210)
        require(r.returncode==0,f"{side} {action} {name} failed: "+r.stdout+r.stderr)
        lines=r.stdout.splitlines()
        require(lines and lines[-1].startswith("RESULT "),"missing guest result")
        for line in lines[:-1]: print(side,line,flush=True)
        result=json.loads(lines[-1][7:])
        if action!="receiver-logs":
            print("STL_FIXTURE",side,action,name,json.dumps(result),flush=True)
        return result
    resume=a.resume_probe or a.resume_initial_probe
    for side,(host,uuid,ip) in hosts.items():
        require(run("incus","config","get",host,"volatile.uuid").strip()==uuid and
                run("incus","config","get",host,"user.nodrix-scope").strip()==base.SCOPE and
                run("incus","exec",host,"--","hostname").strip()==host,"wrong guest identity")
        if resume:
            for n,h in hashes.items():
                require(run("incus","exec",host,"--","sha256sum",str(inp/n)).split()[0]==h,
                        "retained guest input changed")
        else:
            for p in (root,inp):
                require(run("incus","exec",host,"--","sh","-c",'test ! -e "$1" && test ! -L "$1" && echo ABSENT',"sh",str(p)).strip()=="ABSENT","fixture path occupied")
    evidence=Path("/root")/(a.label+"-evidence")
    if resume:
        plan=private_json(evidence/"plan.json")
        require(list(plan["pairs"])==a.modes.split(",") and plan["ip_a"]==a.a_ip and
                plan["ip_b"]==a.b_ip and plan["stl_sha256"]==a.stl_sha256,
                "retained plan differs from selected fixture")
        saved=private_json(evidence/"jobs.json")
        samples=private_json(evidence/"samples.json")
        verify_resume(resume,bool(a.resume_probe),plan,saved,samples,hosts,root,inp,call)
    else:
        evidence.mkdir(mode=0o700)
        print("STL_MANAGED_EVIDENCE",str(evidence),flush=True)
        material=evidence/"management";material.mkdir(mode=0o700)
        certs=common.certificates(material,("controller","agent-a","agent-b"),pwd.getpwuid(0),a.b_ip)
        registrations=[]
        for side,(host,uuid,ip) in hosts.items():
            run("incus","exec",host,"--","mkdir","-m","0700",str(inp))
            for n in FILES:
                transfer(host,bundle/n,inp/n)
            run("incus","exec",host,"--","chmod","0500",str(inp/"nodrix"))
            join=secrets.token_urlsafe(32);write_private(material/("join-"+side),join)
            der=subprocess.run(["openssl","x509","-in",certs["agent-"+side]["cert"],"-outform","DER"],check=True,capture_output=True).stdout
            registrations.append({"node":root.name+"-"+side,"certificate_sha256":sha(der),"join_sha256":sha(join.encode()),
                                  "expires_at":(dt.datetime.now(dt.timezone.utc)+dt.timedelta(minutes=45)).isoformat()})
            sources={"agent.pem":certs["agent-"+side]["cert"],"agent.key":certs["agent-"+side]["key"],"ca.pem":certs["agent-"+side]["ca"],"join":material/("join-"+side)}
            if side=="b": sources.update({"controller.pem":certs["controller"]["cert"],"controller.key":certs["controller"]["key"]})
            for n,p in sources.items(): transfer(host,p,inp/("management-"+n))
        shutil.rmtree(material)
        before={side:call(side,"snapshot") for side in hosts}
        ports={side:call(side,"ports") for side in hosts}
        plan={"ip_a":a.a_ip,"ip_b":a.b_ip,"controller_port":ports["b"]["host"][-1],"registrations":registrations,
              "stl_sha256":a.stl_sha256,"before":before,"pairs":{}}
        for i,name in enumerate(a.modes.split(",")):
            plan["pairs"][name]=pair_plan(name,i,a.a_ip,a.b_ip,ports,plan["pairs"])
        write_private(evidence/"plan.json",plan)
        for side in ("b","a"):call(side,"setup",body=plan)
        saved=[];samples=[]
    enrolled=call("b","ready")
    resources={}
    def job(side,name,action,label,resource=None,**fields):
        if resource is None:
            st=call(side,"state",name)
            require(st["managed"] and not st["pending"] and not st["local_authority"] and st["fence"]==0,"central ownership missing")
            resource=st["spec"]
        command={"id":label+"-"+side+"-"+name,"node":enrolled[side]["node"],"action":action,"fence":0,"resource":resource,**fields}
        j=call("b","job",body=command);call(side,"ack",body=j);saved.append(j)
        write_private(evidence/"jobs.json",saved)
        return j["receipt"]
    def selected(r,native_state=False):
        x={"native_identity":r["native_instance_identity"],"native_revision":r["native_instance_revision"]}
        if r.get("lifecycle_revision"):x["revision"]=r["lifecycle_revision"]
        if native_state:x["native_state"]=r["native_lifecycle"]
        return x
    def probe(name):
        # A listener may have lost the remote dial association during stop/start.
        # Exercise the native dial direction first, then verify reverse traffic.
        sides=(("b","a"),("a","b")) if plan["pairs"][name]["mode"]!="ipsec" else (("a","b"),("b","a"))
        for side,peer in sides:
            batch=call(side,"probe",name);logs=set(call(peer,"receiver-logs"))
            for v in batch:
                require(f"RECEIVER {name} {v['transport']} {v['bytes']} {v['sha256']}" in logs,"receiver hash missing")
            samples.extend(batch)
            write_private(evidence/"samples.json",samples)
    if not resume:
        for name,p in plan["pairs"].items():
            create=call("a","create",name)
            path=root/"private"/(name+".offer")
            # Native guest-to-guest protected bytes never enter stdout or the
            # Controller; read only the newly created selected fixture file.
            src=subprocess.Popen(["incus","exec",a.a,"--","cat",str(path)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,stdin=subprocess.DEVNULL)
            try:
                subprocess.run(["incus","exec",a.b,"--","sh","-c",'umask 077; set -C; cat > "$1"',"sh",str(path)],stdin=src.stdout,check=True,timeout=60,capture_output=True)
            finally:
                src.stdout.close()
                require(src.wait(timeout=60)==0,"original handoff transfer failed")
            require(run("incus","exec",a.b,"--","sha256sum",str(path)).split()[0]==create["offer"]["sha256"],"protected transfer digest differs")
            resources[name]={"b":call("b","import",name),"a":call("a","resource",name)}
            if p["mode"]=="ipsec": call("a","connect",name)
            for side in hosts:
                v=resources[name][side]
                r=job(side,name,"inspect","initial-read",resource=v,instance_lifecycle={})
                require(r["native_lifecycle"]=="active","native activation unverified")
                job(side,name,"adopt","initial-adopt",resource=v,instance_lifecycle=selected(r,True))
        for side in hosts:call(side,"receiver-start")
    for name,p in plan["pairs"].items():
        if resume and list(plan["pairs"]).index(name)<list(plan["pairs"]).index(resume):
            continue
        if name==a.resume_probe:
            probe(name)
            print("STL_MANAGED_PAIR_LIFECYCLE_PASS",name,flush=True)
            continue
        probe(name)
        st=call("a","state",name)
        job("a",name,"repair","repair",repair_revision=st["repair_revision"])
        if p["mode"]=="ipsec":call("a","connect",name)
        r=job("a",name,"inspect","tune-read",instance_lifecycle={})
        job("a",name,"stl_tune","tune",stl_tuning={"selection":selected(r,True),"activation":r["desired_lifecycle"],"tx_queue":{"managed":True,"packets":256}})
        r=job("a",name,"inspect","stop-read",instance_lifecycle={})
        job("a",name,"stop","stop",instance_lifecycle=selected(r))
        r=job("a",name,"inspect","start-read",instance_lifecycle={})
        require(r["native_lifecycle"]=="stopped","selected stop unverified")
        job("a",name,"start","start",instance_lifecycle=selected(r))
        if p["mode"]=="ipsec":call("a","connect",name)
        probe(name)
        print("STL_MANAGED_PAIR_LIFECYCLE_PASS",name,flush=True)
    for name in plan["pairs"]:
        for side in ("b","a"):
            job(side,name,"remove","final");call(side,"retire",name)
    for side in ("a","b"):call(side,"cleanup")
    print("NATIVE_TWO_VM_MANAGED_STL_PASS",len(saved),len(samples),str(evidence),flush=True)

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="role",required=True)
    h=sub.add_parser("host")
    for k in ("bundle","manifest-sha256","label","a","a-uuid","a-ip","b","b-uuid","b-ip","stl-sha256"):
        h.add_argument("--"+k,required=True)
    h.add_argument("--modes",default=",".join(DEFAULT_MODES),help="select native fixture modes; ipsec=ESP, ipsec-nat-t=NAT-T")
    resume=h.add_mutually_exclusive_group()
    resume.add_argument("--resume-probe",choices=MODES,help="continue exact retained post-start probe checkpoint; --bundle selects retained guest inputs")
    resume.add_argument("--resume-initial-probe",choices=MODES,help="continue before first payload probe of the selected adopted pair")
    g=sub.add_parser("guest");g.add_argument("action")
    for k in ("label","host","side","ip","name"):g.add_argument("--"+k,required=True)
    a=p.parse_args()
    if a.role=="host":
        names=a.modes.split(",")
        require(names and len(names)==len(set(names)) and all(n in MODES for n in names),"select unique fixture modes")
        orchestrate(a)
    else:print("RESULT",json.dumps(guest(a)),flush=True)
if __name__=="__main__":main()
