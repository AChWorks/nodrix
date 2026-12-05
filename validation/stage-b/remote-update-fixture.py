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
