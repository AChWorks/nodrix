#!/usr/bin/env python3
"""Opt-in installed FRP registration through actual NODRIX management.

Reuse the existing native connected lifecycle, protected local material,
owner-local API and pinned artifacts. All resources are task-owned in one
explicitly scoped guest. This is not inter-host or fleet acceptance.
Failure retains the printed fixture root and units for reconciliation.
"""
import argparse
import base64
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
from urllib.parse import urlencode

spec = importlib.util.spec_from_file_location("connected", Path(__file__).with_name("native-connected-lifecycle.py"))
connected = importlib.util.module_from_spec(spec)
spec.loader.exec_module(connected)

run, identity, require, native_state = connected.run, connected.identity, connected.require, connected.native_state
request, wait, sha = connected.request, connected.wait, connected.sha
write_private, owned_dir = connected.write_private, connected.owned_dir


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("candidate", "candidate-sha256", "frps", "frps-sha256",
                "frpc", "frpc-sha256", "assessor", "assessor-sha256", "expected-host"):
        parser.add_argument("--" + key, required=True)
    parser.add_argument("--preserve-service", required=True, action="append")
    args = parser.parse_args()
    require(os.environ.get("NODRIX_TEST_NATIVE_SYSTEMD") == "1" and os.geteuid() == 0
            and socket.gethostname() == args.expected_host
            and Path("/root/nodrix-lab/SCOPE").read_text().strip() == "AChWorks/nodrix#1 dedicated lab",
            "explicit dedicated guest required")
    candidate, current = connected.selected_artifact(args.candidate, args.candidate_sha256)
    assessor, _ = connected.selected_artifact(args.assessor, args.assessor_sha256)
    artifacts = {r: connected.selected_artifact(getattr(args, b), getattr(args, b + "_sha256"))
                 for r, b in (("server", "frps"), ("client", "frpc"))}
    preserved = {name: native_state(name) for name in args.preserve_service}
    require(all(s["ActiveState"] == "active" and int(s["MainPID"]) > 0 for s in preserved.values()),
            "existing service unavailable")

    def unchanged():
        require(all(native_state(name) == state for name, state in preserved.items()), "existing service changed")

    root = Path(tempfile.mkdtemp(prefix="nodrix-r1-reg-", dir="/opt"))
    root.chmod(0o755)
    print("FRP_REGISTRATION_FIXTURE_ROOT", root, flush=True)
    lifecycle = connected.NativeLifecycle(candidate, root, current, current)
    postgres, controller_owner, root_owner = (pwd.getpwnam("postgres"), pwd.getpwnam("nodrix-controller"), pwd.getpwuid(0))
    engine_owner = pwd.getpwnam("nobody")  # reuse an existing fixture-compatible unprivileged account
    pg = Path(run("pg_config", "--bindir").strip())
    pg_data = owned_dir(root / "pg", postgres, 0o700)
    pg_socket = owned_dir(root / "pgsocket", postgres, 0o700)
    os.chown(pg_socket, postgres.pw_uid, controller_owner.pw_gid)
    pg_socket.chmod(0o770)
    ctl_root = owned_dir(root / "controller", controller_owner, 0o700)
    agent_root = owned_dir(root / "agent", root_owner, 0o700)
    credentials = owned_dir(root / "credentials", root_owner, 0o700)
    certs = connected.certificates(root, ("controller", "agent"), controller_owner)
    frp_pki = owned_dir(root / "frp-pki", root_owner, 0o700)
    frp_tls = connected.certificates(frp_pki, ("controller",), root_owner)["controller"]
    for k, ref in (("cert", "engine-cert"), ("key", "engine-key"), ("ca", "engine-ca")):
        target = credentials / ref
        shutil.copyfile(frp_tls[k], target)
        target.chmod(0o600)
    token, password = secrets.token_hex(32), secrets.token_hex(32)
    write_private(credentials / "engine-token", token)
    write_private(credentials / "registry-admin", {"user": "fixture-reader", "password": password})

    def as_pg(*cmd):
        return run("runuser", "-u", "postgres", "--", *map(str, cmd))

    as_pg(pg / "initdb", "-D", pg_data, "-U", "postgres", "--auth-local=peer", "--auth-host=reject",
          "--no-locale", "--encoding=UTF8")
    as_pg(pg / "pg_ctl", "-D", pg_data, "-l", pg_data / "fixture.log", "-o",
          f"-k {pg_socket} -c listen_addresses='' -c unix_socket_permissions=0777 -p 5432", "-w", "start")
    admin = [pg / "psql", "-X", "-v", "ON_ERROR_STOP=1", "-h", pg_socket, "-p", "5432", "-U", "postgres", "-d", "postgres"]
    as_pg(*admin, "-c", 'CREATE ROLE "nodrix-controller" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE')
    as_pg(*admin, "-c", 'CREATE DATABASE nodrix_registration_fixture OWNER "nodrix-controller"')
    print("PRIVATE_POSTGRES_STARTED", pg_data, flush=True)

    sockets = [socket.socket(socket.AF_INET, socket.SOCK_STREAM) for _ in range(4)]
    for s in sockets:
        s.bind(("127.0.0.1", 0))
    ctl_port, control_port, admin_port, static_port = (s.getsockname()[1] for s in sockets)
    for s in sockets:
        s.close()
    backend = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    backend.bind(("127.0.0.1", 0))
    backend.listen()
    backend_addr = "127.0.0.1:" + str(backend.getsockname()[1])

    def receiver():
        while True:
            try:
                conn, _ = backend.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(2)
                try:
                    while data := conn.recv(65536):
                        conn.sendall(data)
                except OSError:
                    pass

    threading.Thread(target=receiver, daemon=True).start()

    lifecycle.local("store-init")
    lifecycle.artifact(candidate, current)
    roles, templates, instance_roots = {}, {}, {}
    for role, (source, artifact) in artifacts.items():
        engine_path = lifecycle.artifact(source, artifact)["path"]
        path = owned_dir(root / role, root_owner, 0o755)
        instance_roots[role] = path
        name = root.name + "-frp-" + role + "@.service"
        template, _ = lifecycle.unit("", name, f"""[Unit]
Description=NODRIX disposable registration {role}
[Service]
Type=simple
User={engine_owner.pw_uid}
Group={engine_owner.pw_gid}
ExecStart={engine_path} -c {path}/%i/config.json
Restart=on-failure
RestartSec=1
UMask=0077
[Install]
WantedBy=multi-user.target
""")
        templates[role] = template
        roles[role] = {"binary": engine_path, "digest": artifact["sha256"], "root": str(path),
                       "credentials": str(credentials), "systemctl": shutil.which("systemctl"),
                       "ss": shutil.which("ss"), "template": template["fragment"]["path"],
                       "template_digest": template["fragment"]["identity"]["sha256"],
                       "engine_uid": engine_owner.pw_uid, "engine_gid": engine_owner.pw_gid,
                       "observe_interval": "100ms"}

    epoch, node = "native-registration", root.name + "-agent"
    ctl_config, ctl_socket = ctl_root / "config.json", ctl_root / "api.sock"
    write_private(ctl_config, {"dsn": f"host={pg_socket} port=5432 user=nodrix-controller dbname=nodrix_registration_fixture sslmode=disable",
                              "epoch": epoch, "socket": str(ctl_socket), "listen": f"127.0.0.1:{ctl_port}",
                              "tls": certs["controller"], "local_owners": [0, controller_owner.pw_uid],
                              "request_bytes": 1048576, "request_timeout": "3s"}, controller_owner)
    controller = lifecycle.app("controller", controller_owner, ctl_config)
    lifecycle.activation(controller, "controller-start", current)
    join = secrets.token_urlsafe(32)
    join_path = agent_root / "join"
    write_private(join_path, join)
    der = subprocess.run(["openssl", "x509", "-in", certs["agent"]["cert"], "-outform", "DER"],
                         check=True, capture_output=True).stdout
    request(ctl_socket, "/v1/nodes/register", "POST", {"node": node, "certificate_sha256": sha(der),
            "join_sha256": sha(join.encode()), "expires_at": (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=30)).isoformat()}, 201)
    agent_config, journal = agent_root / "config.json", agent_root / "agent.db"
    write_private(agent_config, {"node": node, "epoch": epoch, "journal": str(journal),
                  "socket": str(agent_root / "api.sock"), "controller_url": f"https://127.0.0.1:{ctl_port}",
                  "tls": certs["agent"], "join_file": str(join_path), "request_bytes": 1048576,
                  "request_timeout": "3s", "effect_timeout": "15s", "poll_interval": "250ms", "parallelism": 2,
                  "frp": roles, "telemetry": {"sample_delay": "200ms", "sample_timeout": "3s",
                  "buffer_bytes": 1048576, "stl_links": False, "frp_runtime": True}}, root_owner)
    agent = lifecycle.app("agent", root_owner, agent_config)
    lifecycle.activation(agent, "agent-start", current)

    def enrolled():
        i = request(ctl_socket, "/v1/nodes/" + node + "/inventory")
        return i["enrolled"] and i["last_seen"] and "frp" in (i.get("configured_adapters") or [])

    wait("authenticated registration fixture enrollment", enrolled)
    resources = [{"engine": "frp", "instance": "registration-server", "frp": {"credential": "engine-token",
                  "server": {"control": f"127.0.0.1:{control_port}", "proxy_bind": "127.0.0.1", "force_tls": True,
                             "tls": {"certificate": "engine-cert", "key": "engine-key"},
                             "registration": {"bind": f"127.0.0.1:{admin_port}", "credential": "registry-admin"}}}}]
    for name, port in (("explicit", static_port), ("implicit", 0)):
        c = {"server": f"127.0.0.1:{control_port}", "enable_tls": True, "server_name": "127.0.0.1",
             "tls": {"trusted_ca": "engine-ca"}, "user": name,
             "proxies": [{"name": "echo", "protocol": "tcp", "backend": backend_addr, "remote_port": port}]}
        if name == "explicit":
            c["client_id"] = "fixture-stable-id"
        resources.append({"engine": "frp", "instance": "registration-" + name,
                          "frp": {"credential": "engine-token", "client": c}})

    def job(op, action, index):
        resource = resources[index]
        command = {"id": op, "node": node, "action": action, "fence": 0, "resource": resource}
        if action == "repair":
            status = request(agent_root / "api.sock", "/v1/resources?" + urlencode({"key": "frp:" + resource["instance"]}))
            require(status["managed"] and status["fence"] == 0 and not status["local_authority"] and not status["pending"]
                    and status["spec"] == receipts[index]["command"]["resource"], "exact current repair intent unavailable")
            command["repair_revision"] = status["repair_revision"]
        request(ctl_socket, "/v1/jobs", "POST", command, 202)

        def terminal():
            j = request(ctl_socket, "/v1/jobs/" + op)
            if j["state"] in ("verified", "rejected", "uncertain"):
                require(j["state"] == "verified" and j["receipt"]["resource"] == "frp:" + resource["instance"],
                        op + " not verified: " + j["state"])
                return j

        result = wait(op, terminal, seconds=45)
        print("FRP_REGISTRATION_JOB_VERIFIED", op, flush=True)
        unchanged()
        return result

    units = []
    for i, resource in enumerate(resources):
        role = "server" if i == 0 else "client"
        units.append(root.name + "-frp-" + role + "@" + sha(("frp:" + resource["instance"] + ":" + role).encode()) + ".service")
    now = lambda: dt.datetime.now(dt.timezone.utc).isoformat()
    saved = root / "evidence"
    saved.mkdir(mode=0o700)
    key = "frp:" + resources[0]["instance"]

    def snapshot(after, condition):
        query = {"resource": key, "from": after, "until": now(), "limit": 32}
        while True:
            page = request(ctl_socket, f"/v1/nodes/{node}/telemetry/history?" + urlencode(query))
            require(page["node"] == node and page["epoch"] == epoch, "wrong history scope")
            for row in page["observations"]:
                raw = base64.b64decode(row["payload_base64"], validate=True)
                require(row["payload_sha256"] == sha(raw) and token.encode() not in raw and password.encode() not in raw,
                        "history integrity or protected material failure")
                s = json.loads(raw)
                reg = (s.get("reading") or {}).get("registration") or {}
                if dt.datetime.fromisoformat(s["started_at"]) < dt.datetime.fromisoformat(after) or reg.get("state") != "observed":
                    continue
                require(s["resource"] == key and s["node"] == node and s["epoch"] == epoch
                        and s["peer_state"] == s["service_state"] == "unmeasured"
                        and s["reading"]["main_pid"] == int(native_state(units[0])["MainPID"]), "incorrect observation provenance")
                if condition(reg):
                    return row, reg
            if not page.get("next_cursor"):
                return None
            query["cursor"] = page["next_cursor"]

    def correlate(label, row, client, expected, port=None):
        payload = {"server": receipts[0], "client": client, "row": row, "proxy": "echo"}
        p = subprocess.run([assessor], input=json.dumps(payload), text=True, capture_output=True, timeout=10)
        require(p.returncode == 0, "production assessor fixture failed")
        result = json.loads(p.stdout)
        require(result["State"] == expected and result["RemotePort"] == port
                and result["PeerState"] == result["ServiceState"] == "unmeasured",
                "incorrect registration correlation: " + result["State"])
        write_private(saved / (label + ".json"), {"input": payload, "assessment": result})
        print("FRP_REGISTRATION_CORRELATION", label, result["State"], result["RemotePort"], flush=True)

    def echo(port):
        sent = secrets.token_bytes(65536)
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as c:
                c.settimeout(3)
                c.sendall(sent)
                got = b""
                while len(got) < len(sent):
                    part = c.recv(len(sent) - len(got))
                    if not part:
                        return False
                    got += part
                return got == sent
        except OSError:
            return False

    def online(reg):
        rows = {p["name"]: p for p in reg["proxies"]}
        return len(rows) == 2 and all(rows.get(x + ".echo", {}).get("phase") == "online" for x in ("explicit", "implicit"))

    after = now()
    receipts = [job("create-server", "ensure", 0)]
    empty, _ = wait("owned empty native registry history", lambda: snapshot(after, lambda r: not r["clients"] and not r["proxies"]))
    write_private(saved / "empty.json", empty)
    receipts.append(job("create-explicit", "ensure", 1))
    receipts.append(job("create-implicit", "ensure", 2))
    row, reg = wait("both independent registrations", lambda: snapshot(after, online))
    clients = {c.get("user", ""): c for c in reg["clients"]}
    proxies = {p["name"]: p for p in reg["proxies"]}
    require(clients["explicit"]["client_id"] == "fixture-stable-id"
            and proxies["explicit.echo"]["remote_port"] == static_port, "wrong explicit identity/port")
    dynamic = proxies["implicit.echo"]["remote_port"]
    correlate("explicit-online", row, receipts[1], "matched", static_port)
    correlate("implicit-online", row, receipts[2], "ambiguous")
    wait("explicit receiver bytes", lambda: echo(static_port))
    wait("implicit dynamic receiver bytes", lambda: echo(dynamic))
    before_run = clients["explicit"]["run_id"]
    sibling_pid = native_state(units[2])["MainPID"]
    after = now()
    run("systemctl", "stop", units[1])  # exact fixture-owned client, not a production service
    def offline(r):
        rows = {p["name"]: p for p in r["proxies"]}
        return rows.get("explicit.echo", {}).get("phase") == "offline" and rows.get("implicit.echo", {}).get("phase") == "online"
    row, reg = wait("retained offline registration and independent sibling", lambda: snapshot(after, offline))
    correlate("explicit-offline", row, receipts[1], "historical")
    wait("sibling receiver bytes during client stop", lambda: echo(dynamic))
    after = now()
    job("repair-explicit", "repair", 1)
    def reconnected(r):
        return online(r) and any(c.get("user") == "explicit" and c.get("run_id") != before_run and c["online"] for c in r["clients"])
    row, reg = wait("reconnected native session", lambda: snapshot(after, reconnected))
    correlate("explicit-reconnected", row, receipts[1], "matched", static_port)
    require(native_state(units[2])["MainPID"] == sibling_pid, "repair changed sibling")
    wait("reconnected receiver bytes", lambda: echo(static_port))
    wait("sibling receiver bytes after repair", lambda: echo(dynamic))
    unchanged()
    for i in (2, 1, 0):
        job("remove-" + str(i), "remove", i)
    for template in templates.values():
        result = lifecycle.local("unit-remove", {"unit": template})
        require(result["load_state"] == "not-found" and not Path(template["fragment"]["path"]).exists(),
                "fixture template retained")
    lifecycle.remove(agent)
    lifecycle.remove(controller)
    as_pg(pg / "pg_ctl", "-D", pg_data, "-m", "fast", "-w", "stop")
    status = subprocess.run(["runuser", "-u", "postgres", "--", str(pg / "pg_ctl"), "-D", str(pg_data), "status"],
                            capture_output=True, timeout=10)
    require(status.returncode == 3 and not (pg_data / "postmaster.pid").exists(), "private PG shutdown unverified")
    require(all(not list(path.iterdir()) for path in instance_roots.values()), "fixture engine instances remain")
    for unit in [*units, agent["binding"]["Unit"], controller["binding"]["Unit"]]:
        s = native_state(unit)
        require(s["MainPID"] == "0" and s["ActiveState"] == "inactive", "fixture still active: " + unit)
    backend.close()
    unchanged()
    print("FRP_REGISTRATION_INSTALLED_PASS", root, flush=True)


if __name__ == "__main__":
    main()
