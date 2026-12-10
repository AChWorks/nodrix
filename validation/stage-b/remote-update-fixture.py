#!/usr/bin/env python3
"""Private process qualification: exact manager shim, real Agent and worker.

The shim never talks to systemd or another host process. Its only mutable
effects are the fixture supervisor's own Agent A and deployment worker.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import socketserver
import subprocess
import sys
import threading
import time


def identity(path):
    with open(path, "rb") as f:
        return {"bytes": os.fstat(f.fileno()).st_size,
                "sha256": hashlib.file_digest(f, "sha256").hexdigest()}


class RemoteFixture:
    def __init__(self, life, binary, node, checked_run):
        self.life, self.node, self.binary = life, node, binary
        self.root = life.root
        self.config = self.root / f"{node}.json"
        self.store = self.root / "update-store"
        self.selector = self.store / "agent/nodrix"
        self.backups = self.root / "update-backups"
        self.backups.mkdir()
        helper = self.root / "update-artifact"
        checked_run("go", "build", "-o", str(helper), "validation/stage-b/deployment-artifact.go")
        self.old = identity(binary)
        checked_run(str(helper), "store-create", "-store", str(self.store))
        checked_run(str(helper), "store-install", "-store", str(self.store), "-path", str(binary),
                    "-sha256", self.old["sha256"], "-bytes", str(self.old["bytes"]))
        checked_run(str(helper), "store-select", "-store", str(self.store), "-role", "agent",
                    "-sha256", self.old["sha256"], "-bytes", str(self.old["bytes"]))
        self.target = self.root / "update-target"
        checked_run("go", "build", "-ldflags", "-buildid=nodrix-private-update-target",
                    "-o", str(self.target), "./cmd/nodrix")
        self.new = identity(self.target)
        assert self.new != self.old
        self.unit = "nodrix-private-fixture.service"
        self.unit_bytes = b"[Service]\n# Private remote-update fixture\n"
        self.manager_socket = self.root / "update-manager.sock"
        self.calls = []
        self.errors = []
        self.submissions = 0
        self.argv = [str(self.selector), "agent", "-config", str(self.config)]
        self.create_clients()
        self.companion = Path(str(self.config) + ".remote-update.json")
        self.profile = {
            "store": str(self.store),
            "binding": {"Role": "agent", "Unit": self.unit, "Config": str(self.config),
                        "EffectiveUnit": {"bytes": len(self.unit_bytes),
                            "sha256": hashlib.sha256(self.unit_bytes).hexdigest()},
                        "UID": os.getuid(), "GID": os.getgid(),
                        "Systemctl": str(self.root / "fixture-systemctl"),
                        "Busctl": str(self.root / "fixture-busctl")},
            "preparation": {"backup_directory": str(self.backups), "readiness_timeout": 5000000000},
            "sources": {"accepted": {"release": {"component": "nodrix", "version": "fixture-v2",
                "os": "linux", "arch": checked_run("go", "env", "GOARCH").decode().strip(),
                "identity": self.new}, "sources": [
                    {"Kind": "local", "Locator": str(self.root / "absent-source")},
                    {"Kind": "local", "Locator": str(self.target)}]}}}
        self.companion.write_text(json.dumps(self.profile))

    def create_clients(self):
        for name in ("fixture-systemctl", "fixture-busctl"):
            p = self.root / name
            # Local fixture clients carry only their native argv. The
            # supervisor checks exact calls before touching owned children.
            p.write_text("#!" + sys.executable + "\n" +
                "import json,os,socket,sys\n"
                "s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\n"
                "s.connect(" + repr(str(self.manager_socket)) + ")\n"
                "s.sendall((json.dumps([os.path.basename(sys.argv[0]),sys.argv[1:]])+'\\n').encode())\n"
                "reply=json.load(s.makefile('r')); s.close()\n"
                "sys.stdout.write(reply['out']); sys.exit(reply['code'])\n")
            p.chmod(0o700)

    def start_agent(self):
        self.life.start(self.node, self.argv)

    def handle(self, client, args):
        if client == "fixture-systemctl":
            assert args[:3] == ["--system", "--no-pager", "--full"] and args[-2:] == ["--", self.unit]
            action = args[3]
            if action == "cat":
                return 0, self.unit_bytes.decode()
            if action == "show":
                p = self.life.children.get(self.node)
                pid = p.pid if p is not None and p.poll() is None else 0
                values = {"Id": self.unit, "LoadState": "loaded", "ActiveState": "active" if pid else "inactive",
                          "SubState": "running" if pid else "dead", "MainPID": str(pid), "Job": "",
                          "NeedDaemonReload": "no", "User": str(os.getuid()), "Group": str(os.getgid())}
                return 0, "".join(f"{k}={v}\n" for k,v in values.items())
            if action == "stop":
                self.calls.append("stop")
                self.life.stop(self.node)
                return 0, ""
            if action == "restart":
                assert self.node not in self.life.children
                self.calls.append("restart")
                self.start_agent()
                p = self.life.children[self.node]
                deadline = time.monotonic()+5
                while time.monotonic()<deadline:
                    if p.poll() is not None:
                        raise RuntimeError("fixture target exited")
                    try:
                        cmdline = Path(f"/proc/{p.pid}/cmdline").read_bytes().split(b"\0")[:-1]
                        if cmdline == [v.encode() for v in self.argv]:
                            return 0, ""
                    except FileNotFoundError:
                        pass
                    time.sleep(.02)
                raise RuntimeError("fixture target invocation not established")
            raise AssertionError("unexpected fixture native action")
        assert client == "fixture-busctl"
        if "LoadUnit" in args:
            assert args[-2:] == ["s", self.unit]
            return 0, json.dumps({"type":"o","data":["/org/freedesktop/systemd1/unit/fixture"]})
        if "get-property" in args:
            assert args[-1] == "ExecStart"
            return 0, json.dumps({"type":"a(sasbttttuii)","data":[[str(self.selector),self.argv,False,0,0,0,0,0,0,0]]})
        assert "StartTransientUnit" in args and self.submissions == 0
        i = args.index("ExecStart")
        executable = str(self.store / "versions" / self.old["sha256"] / "nodrix")
        assert args[i+1:i+7] == ["a(sasb)","1",executable,"6",executable,"deployment-worker"]
        assert args[i+7] == "-plan" and args[i+9] == "-plan-sha256" and args[i+11:] == ["false","0"]
        plan = Path(args[i+8])
        assert plan.parent.parent == self.store and plan.name == "plan.json"
        raw = plan.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == args[i+10]
        p = json.loads(raw)
        assert p["store"] == str(self.store) and p["target"] == self.new and p["previous"] == self.old
        assert p["binding"]["Config"] == str(self.config) and p["binding"]["Unit"] == self.unit
        assert p["operation"].startswith("agent-update-") and p["quiesce"]
        self.plan = p
        self.plan_path = plan
        self.submissions += 1
        self.life.start("remote-update-worker", [executable,"deployment-worker","-plan",str(plan),
                                                  "-plan-sha256",args[i+10]])
        # The independent worker actually started, but the caller lost
        # the manager acknowledgement. No production manager is called.
        return 1, ""

    @contextmanager
    def serve(self):
        fixture = self
        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                try:
                    code,out = fixture.handle(*json.loads(self.rfile.readline()))
                except Exception as exc:
                    fixture.errors.append(repr(exc))
                    code,out=1,""
                self.wfile.write(json.dumps({"code":code,"out":out}).encode())
        with socketserver.UnixStreamServer(str(self.manager_socket), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                yield
            finally:
                server.shutdown()
                thread.join()
        assert not self.errors, self.errors


class FirstInstallFixture(RemoteFixture):
    """Exercise the actual local installation consumer and immutable worker.

    Reuse the private supervisor and exact manager client protocol. It
    owns a fresh fragment and foreground child only, never a host unit.
    """
    def __init__(self, life, binary, name, role, checked_run, config=None, panel_config=None):
        self.life, self.node, self.binary = life, name, binary
        self.role = role
        self.root = life.root / ("first-" + name)
        self.root.mkdir(mode=0o700)
        self.config = config or life.root / f"{name}.json"
        self.store = self.root / "store"
        self.selector = self.store / role / "nodrix"
        self.unit = "nodrix-private-first-" + name + ".service"
        self.fragment = self.root / self.unit
        self.source = self.root / "unit-source"
        self.argv = [str(self.selector), role, "-config", str(self.config)]
        if panel_config is not None:
            self.argv += ["-panel-config", str(panel_config)]
        self.source.write_text("[Service]\nUser=" + str(os.getuid()) +
            "\nGroup=" + str(os.getgid()) + "\nExecStart=" +
            " ".join(self.argv) + "\n")
        self.unit_bytes = (f"# {self.fragment}\n" + self.source.read_text()).encode()
        self.manager_socket = self.root / "manager.sock"
        self.loaded = False
        self.enabled = False
        self.calls, self.errors, self.submissions = [], [], 0
        self.new = identity(binary)
        self.arch = checked_run("go", "env", "GOARCH").decode().strip()
        self.create_clients()
        self.plan_path = self.root / "install.json"
        self.operation = "first-install-" + name

    def handle(self, client, args):
        if client == "fixture-systemctl":
            assert args[:3] == ["--system", "--no-pager", "--full"]
            action = args[3]
            if action == "daemon-reload":
                assert args[4:] == [] and self.fragment.is_file()
                assert self.fragment.read_bytes() == self.source.read_bytes()
                self.loaded = True
                self.calls.append("reload")
                return 0, ""
            assert args[-2:] == ["--", self.unit]
            if action == "show":
                p = self.life.children.get(self.node)
                pid = p.pid if p is not None and p.poll() is None else 0
                assert not pid or self.loaded
                values = {"Id": self.unit, "LoadState": "loaded" if self.loaded else "not-found",
                          "ActiveState": "active" if pid else "inactive",
                          "SubState": "running" if pid else "dead", "MainPID": str(pid),
                          "Job": "", "NeedDaemonReload": "no",
                          "User": str(os.getuid()), "Group": str(os.getgid()),
                          "FragmentPath": str(self.fragment) if self.loaded else "",
                          "UnitFileState": ("enabled" if self.enabled else "disabled") if self.loaded else "", "DropInPaths": ""}
                return 0, "".join(f"{k}={v}\n" for k, v in values.items())
            if action == "enable":
                assert self.loaded
                self.enabled = True
                self.calls.append("enable")
                return 0, ""
            if action == "cat":
                assert self.loaded
                return 0, (f"# {self.fragment}\n" + self.fragment.read_text())
        if client == "fixture-busctl" and "StartTransientUnit" in args:
            assert self.submissions == 0 and self.loaded
            i = args.index("ExecStart")
            executable = str(self.store / "versions" / self.new["sha256"] / "nodrix")
            assert args[i+1:i+7] == ["a(sasb)", "1", executable, "6", executable, "deployment-worker"]
            assert args[i+7] == "-plan" and args[i+9] == "-plan-sha256" and args[i+11:] == ["false", "0"]
            plan = Path(args[i+8])
            assert plan.parent.parent == self.store and plan.name == "plan.json"
            raw = plan.read_bytes()
            assert hashlib.sha256(raw).hexdigest() == args[i+10]
            p = json.loads(raw)
            assert p["store"] == str(self.store) and p["target"] == self.new
            assert not p.get("previous", {}).get("sha256") and p["operation"] == self.operation
            assert p["binding"]["Config"] == str(self.config) and p["binding"]["Unit"] == self.unit
            assert p["owned_unit"]["fragment"]["path"] == str(self.fragment)
            assert p["expected_request"]["target"] == self.new
            self.submissions += 1
            self.life.start(self.node + "-first-worker", [executable, "deployment-worker",
                            "-plan", str(plan), "-plan-sha256", args[i+10]])
            # The Controller's first submission response is intentionally
            # lost after the worker starts. Observe durable state instead
            # of inferring failure or asking the manager to launch again.
            if self.role == "controller":
                return 1, ""
            return 0, json.dumps({"type": "o", "data": ["/org/freedesktop/systemd1/job/12"]})
        return super().handle(client, args)

    def composed_selection(self):
        return {"store": str(self.store),
                "unit": {"fragment": {"role": self.role, "path": str(self.fragment),
                                      "identity": identity(self.source)}},
                "unit_source": str(self.source),
                "artifact": self.new, "source": str(self.binary),
                "activation": {"operation": self.operation, "binding": {
                    "Role": self.role, "Unit": self.unit, "Config": str(self.config),
                    "UID": os.getuid(), "GID": os.getgid(),
                    "Systemctl": str(self.root / "fixture-systemctl"),
                    "Busctl": str(self.root / "fixture-busctl"),
                    "Arguments": self.argv[1:]},
                    "preparation": {"readiness_timeout": 10_000_000_000}},
                "expected_configuration": identity(self.config), "enable_on_boot": True}

    def install(self, checked_run, wait, artifact_origin, native_ip=None):
        def local(action, selection):
            self.plan_path.write_text(json.dumps({"store": str(self.store), **selection}))
            return json.loads(checked_run(str(self.binary), "deployment-local", "-plan",
                                          str(self.plan_path), "-action", action))

        selection = {"unit": {"fragment": {"role": self.role, "path": str(self.fragment),
                                            "identity": identity(self.source)}},
                     "unit_source": str(self.source), "retain_worker_plan": True,
                     "activation": {"operation": self.operation, "binding": {
                        "Role": self.role, "Unit": self.unit, "Config": str(self.config),
                        "UID": os.getuid(), "GID": os.getgid(),
                        "Systemctl": str(self.root / "fixture-systemctl"),
                        "Busctl": str(self.root / "fixture-busctl")},
                        "preparation": {"readiness_timeout": 10_000_000_000}},
                     "release": {"component": "nodrix", "version": "private-first-install",
                                 "os": "linux", "arch": self.arch, "identity": self.new},
                     "source_timeout": "20s"}

        # A genuinely absent *selected location* is not proof the host
        # lacks an OS package. Deliberately choose a private immutable
        # fixture copy of the actual installed native ip executable.
        # Existing installs remain untouched; the same S2 consumer
        # provisions the explicitly selected bytes, without a new
        # component installer, package manager or configuration mutation.
        if native_ip is not None:
            native_identity = identity(native_ip)
            components = self.root / "components"
            selected_ip = components / "versions" / native_identity["sha256"] / "nodrix"
            config = json.loads(self.config.read_text())
            config["logical_address_ip"] = str(selected_ip)
            self.config.write_text(json.dumps(config))
            assert not selected_ip.exists()

        with artifact_origin(self.binary, False) as (official, blocked), \
             artifact_origin(self.binary, True) as (mirror, reachable):
            selection["sources"] = [{"Kind": "official", "Locator": official},
                                    {"Kind": "mirror", "Locator": mirror}]
            with self.serve():
                preview = local("install-preview", selection)
                assert preview["inspection"]["store_state"] == "absent"
                assert not preview.get("worker") and not self.store.exists()
                assert not self.fragment.exists() and not self.calls
                assert blocked.calls == 0 and reachable.calls == 0
                if native_ip is not None:
                    checks = {c["name"]: c for c in preview["prerequisites"]["application"]["checks"]}
                    assert checks["address_ip"]["state"] == "missing"
                    release = {"component": "iproute2-ip", "version": "selected-native-copy",
                               "os": "linux", "arch": self.arch, "identity": native_identity}
                    def component_action(action, extra):
                        p = self.root / "component-plan.json"
                        p.write_text(json.dumps({"store": str(components), **extra}))
                        return json.loads(checked_run(str(self.binary), "deployment-local",
                                          "-plan", str(p), "-action", action))
                    component_action("store-init", {})
                    acquired = component_action("release-acquire", {"release": release, "sources": [
                        {"Kind": "local", "Locator": str(self.root / "absent-ip-source")},
                        {"Kind": "local", "Locator": str(native_ip)}]})
                    assert acquired["installed"]["durable"] and not acquired["installed"]["reused"]
                    assert acquired["installed"]["path"] == str(selected_ip)
                    assert [a["state"] for a in acquired["attempts"]] == ["failed", "verified_bytes"]
                    assert identity(selected_ip) == native_identity and identity(native_ip) == native_identity
                    reused = component_action("release-acquire", {"release": release})
                    assert reused["installed"]["reused"] and not reused.get("attempts")
                    preview = local("install-preview", selection)
                    app = preview["prerequisites"]["application"]
                    checks = {c["name"]: c for c in app["checks"]}
                    assert checks["address_ip"]["state"] == "present"
                    assert len(app["configured_adapters"]) == 1
                    adapter = app["configured_adapters"][0]
                    assert adapter["adapter"] == "address"
                    assert adapter["checks"][0]["state"] == "observed"
                    assert blocked.calls == 0 and reachable.calls == 0
                    print("FIRST_INSTALL_SELECTED_NATIVE_ACQUISITION_PASS", native_identity["sha256"],
                          "missing selected path, exact local fallback, reuse, actual native inventory", flush=True)
                prepared = local("install-prepare", selection)
                assert prepared["activation"]["preview"]["state"] == "preflight_passed"
                assert prepared["worker"]["state"] == "not_submitted"
                assert prepared["worker"]["worker"] == self.new
                assert [a["state"] for a in prepared["activation"]["acquisition"]["attempts"]] == ["failed", "verified_bytes"]
                assert blocked.calls == 1 and reachable.calls == 1
                assert self.calls == ["reload"] and self.submissions == 0
                assert self.node not in self.life.children and not self.selector.exists()
                # Before activation, no journal/DB initialization or
                # process start can be inferred from plan retention.
                self.plan_path.unlink()
                retained = json.loads(checked_run(str(self.binary), "deployment-worker", "-store",
                                      str(self.store), "-prepared", self.operation))
                assert retained["state"] == "plan_retained" and retained["plan"] == prepared["worker"]["plan"]
                assert retained["worker"] == self.new and not retained.get("job")
                self.plan_path = Path(retained["plan"])
                print("FIRST_INSTALL_PREPARED_INTENT_PASS", self.node, self.new["sha256"], flush=True)
        # Both acquisition servers have stopped; the exact worker and
        # retained plan are sufficient for first activation.
        with self.serve_again():
            result = subprocess.run([str(self.binary), "deployment-worker",
                "-plan", str(self.plan_path), "-schedule", "-worker-sha256", self.new["sha256"],
                "-worker-bytes", str(self.new["bytes"])], capture_output=True, timeout=30)
            admission = json.loads(result.stdout)
            assert admission["state"] == ("submission_unconfirmed" if self.role == "controller" else "submitted")
            assert (result.returncode != 0) == (self.role == "controller")
            worker_name = self.node + "-first-worker"
            worker = self.life.children[worker_name]
            wait("first installation worker terminal " + self.node, lambda: worker.poll() is not None, seconds=45)
            assert (worker.returncode != 0) == (self.role == "agent")
            # Verify the actual diagnostic, not just a nonzero process
            # exit and incomplete activation phase.
            if self.role == "agent":
                error = json.loads((self.life.root / (worker_name + ".log")).read_text().splitlines()[-1])
                assert error["class"] == "authorization"
                assert error["stage"].endswith("deployment.application_readiness")
                assert error["cause"] == "existing local management grant denied readiness observation"
            del self.life.children[worker_name]
            record = json.loads(checked_run(str(self.binary), "deployment-worker", "-store",
                                  str(self.store), "-status", self.operation))
            expected = "verified" if self.role == "controller" else "restart_requested"
            assert record["phase"] == expected and record["request"]["target"] == self.new
            assert self.calls == ["reload", "restart"] and self.submissions == 1
            pid = self.life.children[self.node].pid
            assert identity(Path(f"/proc/{pid}/exe")) == self.new
            if self.role == "controller":
                # Exact replay after the deliberately lost reply returns
                # the existing verified receipt, never a second start.
                replay = json.loads(checked_run(str(self.binary), "deployment-worker", "-plan",
                    str(self.plan_path), "-schedule", "-worker-sha256", self.new["sha256"],
                    "-worker-bytes", str(self.new["bytes"])))
                assert replay == record and self.submissions == 1
                assert self.life.children[self.node].pid == pid
            print("FIRST_INSTALL_ACTIVATION_PASS", self.node, json.dumps({
                "phase": expected, "worker_exit": worker.returncode, "pid": pid,
                "artifact": self.new, "manager_submissions": self.submissions,
                "native_restarts": 1, "systemd_scope": "fixture-manager",
                "local_readiness": "verified" if self.role == "controller" else "denied"
            }), flush=True)

    @contextmanager
    def serve_again(self):
        # The fixture alone owns its Unix socket. UnixStreamServer does
        # not unlink its address when closed.
        self.manager_socket.unlink()
        with self.serve():
            yield
