#!/usr/bin/env python3
"""Opt-in, unprivileged process acceptance. All endpoints and data are disposable."""
import argparse
import base64
import concurrent.futures
from contextlib import closing, contextmanager
import datetime as dt
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import sqlite3
import ssl
import statistics
import sys
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlencode
import zipfile

NODES = ("process-a", "process-b")
EPOCH = "process-fixture"
os.umask(0o077)


def run(*args, **kw):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=180, **kw).stdout


def wait_for(description, fn, seconds=25, *, check=lambda: None):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        check()
        try:
            value = fn()
            check()
            if value:
                return value
        except (OSError, http.client.HTTPException, sqlite3.OperationalError) as exc:
            last = type(exc).__name__
        time.sleep(.1)
    raise RuntimeError(f"{description} did not converge; last transient={last}")


class FixtureInterrupted(RuntimeError):
    def __init__(self, signum):
        super().__init__(f"fixture interrupted by {signal.Signals(signum).name}")
        self.signum = signum


class Lifetime:
    """Own only this fixture's children and private temporary directory."""

    def __init__(self, root):
        self.root = root
        self.children = {}
        self.postgres = None
        self.pg_ctl = None
        self.pg_data = None
        self.interrupted = None

    def interrupt(self, signum, _frame):
        # Never raise asynchronously between Popen and recording ownership,
        # or during shutdown. Check at bounded, ordinary work boundaries.
        if self.interrupted is None:
            self.interrupted = signum

    def check(self):
        if self.interrupted is not None:
            raise FixtureInterrupted(self.interrupted)

    def start(self, name, argv):
        self.check()
        if name in self.children:
            raise RuntimeError(f"{name} already owned")
        with (self.root / f"{name}.log").open("ab") as log:
            self.children[name] = subprocess.Popen(argv, stdout=log, stderr=log)
        self.check()

    def start_postgres(self, pg, data, pg_socket, *, host="", port=5432, options=()):
        self.check()
        self.pg_ctl = pg / "pg_ctl"
        self.pg_data = data
        # Foreground postmaster is an exact owned child, not an indirectly
        # launched daemon whose identity/startup might be uncertain.
        with (self.root / "pg.log").open("ab") as log:
            self.postgres = subprocess.Popen(
                [str(pg / "postgres"), "-D", str(data), "-h", host,
                 "-p", str(port), "-k", str(pg_socket), *options], stdout=log, stderr=log)
        self.check()

    def stop(self, name):
        p = self.children[name]
        if p.poll() is not None:
            raise RuntimeError(f"{name} exited unexpectedly: {p.returncode}")
        p.terminate()
        if p.wait(timeout=15) != 0:
            raise RuntimeError(f"{name} did not exit cleanly")
        del self.children[name]
        print(f"FIXTURE_REAPED {name} pid={p.pid} exit={p.returncode}", flush=True)
        self.check()

    def ready_record(self):
        children = {name: p.pid for name, p in self.children.items()}
        children["postgres"] = self.postgres.pid
        print("FIXTURE_READY", json.dumps({"root": str(self.root), "pids": children}), flush=True)

    def close(self):
        errors = []
        for name, p in list(self.children.items()):
            try:
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait(timeout=15)
                del self.children[name]
                print(f"FIXTURE_REAPED {name} pid={p.pid} exit={p.returncode}", flush=True)
            except Exception as exc:
                errors.append(f"{name} pid={p.pid}: {exc}")

        if self.postgres is not None:
            p = self.postgres
            try:
                if p.poll() is None:
                    # PostgreSQL fast shutdown terminates its own backend
                    # processes and checkpoints; never SIGKILL a postmaster.
                    p.send_signal(signal.SIGINT)
                    p.wait(timeout=30)
                if p.returncode != 0:
                    raise RuntimeError(f"postmaster exit={p.returncode}; clean shutdown unverified")
                data = self.pg_data
                status = subprocess.run([str(self.pg_ctl), "-D", str(data), "status"],
                                        capture_output=True, timeout=15)
                if status.returncode != 3 or (data / "postmaster.pid").exists():
                    raise RuntimeError(f"pg_ctl status={status.returncode}; shutdown unverified")
                print(f"FIXTURE_POSTGRES_STOPPED pid={p.pid} status=3", flush=True)
            except Exception as exc:
                errors.append(f"postgres pid={p.pid}: {exc}")

        if errors:
            # Retain the entire private state, including diagnostics and
            # credential material, for the fixture owner to reconcile.
            raise RuntimeError(f"FIXTURE_RETAINED {self.root}: " + "; ".join(errors))
        try:
            shutil.rmtree(self.root)
        except Exception as exc:
            raise RuntimeError(f"FIXTURE_RETAINED {self.root}: directory cleanup failed") from exc
        print(f"FIXTURE_REMOVED {self.root}", flush=True)


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=2)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def request(path, route, method="GET", body=None, expected=200):
    conn = UnixHTTP(path)
    try:
        conn.request(method, route, body=None if body is None else json.dumps(body),
                     headers={"Content-Type": "application/json"})
        res = conn.getresponse()
        raw = res.read()
        if res.status != expected:
            raise RuntimeError(f"{method} {route}: HTTP {res.status}, expected {expected}")
        return json.loads(raw)
    finally:
        conn.close()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()



@contextmanager
def artifact_origin(payload, available):
    """Owned private HTTP source. No DNS, external Internet or host changes."""
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.calls += 1
            if not available or self.path != "/selected":
                self.send_error(451)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(payload.stat().st_size))
            self.end_headers()
            with payload.open("rb") as f:
                shutil.copyfileobj(f, self.wfile)

        def log_message(self, *_args):
            pass

    with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.calls = 0
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/selected", server
        finally:
            server.shutdown()
            worker.join()


def fixture(life, upgrade_from=None, baseline_sha256=None, path_only=False, artifact_lifecycle=False, incompatible_rollback_only=False, enrollment_only=False, remote_update_only=False, migration_only=False, candidate_from=None, candidate_sha256=None, first_install_only=False, lifecycle_only=False):
    root = life.root

    def checked_run(*args, **kw):
        life.check()
        result = run(*args, **kw)
        life.check()
        return result

    def wait(description, fn, seconds=25):
        return wait_for(description, fn, seconds, check=life.check)

    artifact_tool = None
    artifact_digests = {}

    def digest_file(path):
        with path.open("rb") as f:
            return hashlib.file_digest(f, "sha256").hexdigest()

    def prepare_candidate(destination):
        if candidate_from is None:
            checked_run("go", "build", "-o", str(destination), "./cmd/nodrix")
            return
        # The test must execute the exact selected packaged bytes, not a
        # new build or the mutable source path. Check before any execution.
        shutil.copyfile(candidate_from, destination)
        destination.chmod(0o700)
        actual = digest_file(destination)
        if actual != candidate_sha256:
            raise RuntimeError("selected candidate executable digest mismatch")
        revision = checked_run("git", "rev-parse", "HEAD").decode().strip()
        if checked_run("git", "status", "--porcelain"):
            raise RuntimeError("packaged candidate qualification requires its clean fixture checkout")
        info = checked_run("go", "version", "-m", "-json", str(destination))
        metadata = {s["Key"]: s["Value"] for s in json.loads(info)["Settings"]}
        if metadata.get("vcs.revision") != revision or metadata.get("vcs.modified") != "false":
            raise RuntimeError("selected candidate executable differs from clean fixture revision")
        print("PACKAGED_CANDIDATE_VERIFIED", revision, actual, destination.stat().st_size, flush=True)

    if artifact_lifecycle:
        artifact_tool = root / "deployment-artifact"
        checked_run("go", "build", "-o", str(artifact_tool),
                    "validation/stage-b/deployment-artifact.go")
        candidate = root / "candidate-build"
        prepare_candidate(candidate)
        candidate_digest = digest_file(candidate)

        def stage(source, destination, expected, version):
            args = ("-stage", str(destination), "-sha256", expected,
                    "-bytes", str(source.stat().st_size), "-version", version)
            result = json.loads(checked_run(str(artifact_tool), "stage", "-path", str(source), *args))
            assert result["published"] and result["durable"]
            checked_run(str(artifact_tool), "inspect", *args)
            staged = destination / "nodrix"
            assert digest_file(staged) == expected
            artifact_digests[staged] = expected
            return staged

        # A selected digest is independent of the transported bytes.
        # Reproduce a same-length modified candidate; never execute it.
        bad = root / "modified-candidate"
        shutil.copyfile(candidate, bad)
        with bad.open("r+b") as f:
            first = f.read(1)
            f.seek(0)
            f.write(bytes([first[0] ^ 1]))
        invalid = root / "invalid-stage"
        failed = subprocess.run([str(artifact_tool), "stage", "-path", str(bad),
            "-stage", str(invalid), "-sha256", candidate_digest,
            "-bytes", str(candidate.stat().st_size), "-version", "current-fixture"],
            capture_output=True, timeout=30)
        assert failed.returncode != 0 and not invalid.exists()
        bad.unlink()
        baseline = stage(upgrade_from, root / "baseline-stage", baseline_sha256, "selected-baseline")
        binary = stage(candidate, root / "current-stage", candidate_digest, "current-fixture")
        candidate.unlink()
        print("ARTIFACT_PRIVATE_STAGE_PASS altered source rejected; exact independent candidate and rollback bytes retained", flush=True)
    else:
        binary = root / "nodrix"
        baseline = binary
        if upgrade_from is not None:
            # Copy the selected, previously verified artifact into our private
            # fixture. Never launch or change a mutable installed executable.
            baseline = root / "baseline-nodrix"
            shutil.copyfile(upgrade_from, baseline)
            baseline.chmod(0o700)
            with baseline.open("rb") as f:
                digest = hashlib.file_digest(f, "sha256").hexdigest()
            if digest != baseline_sha256:
                raise RuntimeError("selected baseline executable digest mismatch")
        prepare_candidate(binary)
    if upgrade_from is not None:
        revisions = []
        for label, artifact in (("baseline", baseline), ("current", binary)):
            info = checked_run("go", "version", "-m", str(artifact)).decode()
            metadata = dict(line.strip().split("\t", 1)[1].split("=", 1)
                            for line in info.splitlines()
                            if line.strip().startswith("build\t") and "=" in line)
            if not metadata.get("vcs.revision") or metadata.get("vcs.modified") != "false":
                raise RuntimeError(label + " executable lacks clean VCS identity")
            with artifact.open("rb") as f:
                actual_digest = hashlib.file_digest(f, "sha256").hexdigest()
            revisions.append(metadata["vcs.revision"])
            print("MIXED_VERSION_BINARY", label, json.dumps({
                "revision": metadata["vcs.revision"], "sha256": actual_digest,
            }), flush=True)
        if revisions[0] == revisions[1]:
            raise RuntimeError("mixed-version fixture requires distinct baseline and current revisions")
    # Controller and Agent A share a host-local immutable artifact store;
    # Agent B has an independent store. All role pointers are separate.
    role_stores = {}
    role_selected = {}
    role_artifacts = {}
    if artifact_lifecycle:
        host_a, host_b = root / "host-a-versions", root / "host-b-versions"
        role_stores = {"controller": (host_a, "controller"),
                       NODES[0]: (host_a, "agent"), NODES[1]: (host_b, "agent")}
        # Use the actual local deployment command for the complete S2
        # installation workflow, rather than a validation-only consumer.
        plan_path = root / "release-install.json"
        platform_os, platform_arch = checked_run("go", "env", "GOOS", "GOARCH").decode().split()
        def local_install(host, action, **selection):
            plan_path.write_text(json.dumps({"store": str(host), **selection}))
            return json.loads(checked_run(str(binary), "deployment-local",
                                          "-plan", str(plan_path), "-action", action))
        with artifact_origin(binary, False) as (official, blocked), \
             artifact_origin(binary, True) as (mirror, reachable):
            for host in (host_a, host_b):
                local_install(host, "store-init")
                for selected in (baseline, binary):
                    expected = artifact_digests[selected]
                    version = "selected-baseline" if selected == baseline else "current-fixture"
                    metadata = root / f"{host.name}-{version}.json"
                    metadata.write_text(json.dumps({
                        "tag_name": version, "draft": False, "prerelease": True,
                        "assets": [{"name": "fixture-nodrix", "state": "uploaded",
                                    "size": selected.stat().st_size,
                                    "digest": "sha256:" + expected,
                                    "browser_download_url": official}],
                    }))
                    meta_sources = [{"Kind": "local", "Locator": str(metadata)}]
                    if selected == baseline:
                        sources = [{"Kind": "local", "Locator": str(selected)}]
                        want = [("local", "verified_bytes")]
                    else:
                        meta_sources.insert(0, {"Kind": "official", "Locator": official})
                        sources = [{"Kind": "official", "advertised": True}]
                        if host == host_a:
                            sources.append({"Kind": "mirror", "Locator": mirror})
                            want = [("official", "failed"), ("mirror", "verified_bytes")]
                        else:
                            sources.extend([{"Kind": "mirror", "Locator": official},
                                            {"Kind": "local", "Locator": str(selected)}])
                            want = [("official", "failed"), ("mirror", "failed"), ("local", "verified_bytes")]
                    result = local_install(host, "release-install", source_timeout="30s", release_install={
                        "request": {"Component": "nodrix", "Version": version,
                                    "OS": platform_os, "Arch": platform_arch, "Asset": "fixture-nodrix"},
                        "channel": "preview", "metadata_sources": meta_sources, "sources": sources,
                    })
                    if selected == binary:
                        assert [a["state"] for a in result["metadata_attempts"]] == ["failed", "resolved_metadata"]
                    acquired = result["acquisition"]
                    assert acquired["release"]["identity"]["sha256"] == expected
                    assert acquired["release"]["identity"]["bytes"] == selected.stat().st_size
                    installed = acquired["installed"]
                    assert [(a["kind"], a["state"]) for a in acquired["attempts"]] == want, acquired
                    assert installed["published"] and installed["durable"] and not installed["reused"]
                    actual = Path(installed["path"])
                    assert digest_file(actual) == expected and actual.stat().st_mode & 0o777 == 0o555
                    role_artifacts[host, expected] = actual
                    # The earlier exact accepted resolution is sufficient
                    # for reuse; no origin/metadata freshness is asserted.
                    reuse = local_install(host, "release-acquire", release=acquired["release"])
                    assert reuse["installed"]["reused"] and reuse["installed"]["durable"]
                    assert reuse["installed"]["path"] == installed["path"] and not reuse.get("attempts")
                assert len(list((host / "versions").iterdir())) == 2
            assert blocked.calls == 5 and reachable.calls == 1, (blocked.calls, reachable.calls)
        print("ARTIFACT_S2_ACQUISITION_PASS actual deployment-local metadata/asset fallback; actual candidate mirror and local fallback; blocked origin; no sources needed for verified reuse", flush=True)
        print("ARTIFACT_ROLE_STORE_PASS exact versions reused without original source; no duplicate host-local binaries", flush=True)

        def select_role(name, target):
            host, role = role_stores[name]
            expected = artifact_digests[target]
            previous = role_selected.get(name, "")
            selected = json.loads(checked_run(str(artifact_tool), "store-select",
                "-store", str(host), "-role", role, "-expected", previous,
                "-sha256", expected, "-bytes", str(target.stat().st_size)))
            assert selected.get("previous", "") == previous
            assert selected["selected"] == expected and selected["durable"]
            assert selected["changed"] == (previous != expected)
            executable = Path(selected["executable"])
            assert executable == host / role / "nodrix"
            assert executable.resolve() == role_artifacts[host, expected]
            role_selected[name] = expected
            # Reobserve all sibling role pointers and exact artifact paths.
            for other, digest in role_selected.items():
                other_host, other_role = role_stores[other]
                actual = json.loads(checked_run(str(artifact_tool), "store-selected",
                    "-store", str(other_host), "-role", other_role))
                assert actual == digest
                assert (other_host / other_role / "nodrix").resolve() == role_artifacts[other_host, digest]
            return executable

        if incompatible_rollback_only:
            host, role = role_stores[NODES[0]]
            select_role(NODES[0], binary)
            configuration = root / "typed-local.json"
            backups = root / "typed-backups"
            backups.mkdir(mode=0o700)
            configuration.write_text(json.dumps({
                "node": "typed-local", "epoch": EPOCH,
                "journal": str(root / "typed-local.db"),
                "socket": str(root / "typed-local.sock"),
                "request_bytes": 1048576, "effect_timeout": "2s",
            }))
            operation = "incompatible-rollback"
            try:
                result = json.loads(checked_run(str(artifact_tool), "store-application-cycle",
                    "-store", str(host), "-role", role, "-config", str(configuration),
                    "-backup-directory", str(backups), "-operation", operation,
                    "-expected", artifact_digests[binary], "-expected-bytes", str(binary.stat().st_size),
                    "-sha256", artifact_digests[baseline], "-bytes", str(baseline.stat().st_size),
                    "-expect-local-denial", "-expect-incompatible-rollback"))
            except subprocess.CalledProcessError as exc:
                raise RuntimeError("incompatible rollback cycle failed: " +
                                   exc.stderr.decode(errors="replace")) from None
            record = result["record"]
            assert record["phase"] == "preparing" and record["stop_requested"]
            assert not record["restart_requested"] and not record.get("backup")
            assert result["stops"] == 1 and result["restarts"] == 1
            assert result["actual"]["running"]["file"]["sha256"] == artifact_digests[binary]
            assert result["local_readiness"] == "denied"
            selected = json.loads(checked_run(str(artifact_tool), "store-selected", "-store", str(host), "-role", role))
            assert selected == artifact_digests[binary]
            durable = json.loads(checked_run(str(binary), "deployment-worker", "-store", str(host), "-status", operation))
            assert durable == record
            resumed = json.loads(checked_run(str(binary), "deployment-worker", "-store", str(host), "-status", operation+"-resume"))
            assert resumed["phase"] == "restart_requested"
            assert resumed["request"]["target"]["sha256"] == artifact_digests[binary]
            print("ARTIFACT_INCOMPATIBLE_ROLLBACK_PASS actual legacy recovery reader refused typed journal; "
                  "selector and exact receipt preserved, no repeated stop or incompatible start; "
                  "explicit known-good resume, local grant denial retained", flush=True)
            return

    pg = Path(checked_run("pg_config", "--bindir").decode().strip())
    data = root / "pg"
    pg_socket = root / "pgsock"
    pg_socket.mkdir(mode=0o700)
    # The temporary cluster is Unix-socket-only, inside a 0700 directory.
    # Local trust is confined to the fixture owner; the application role
    # is not a PostgreSQL superuser. No shared PostgreSQL instance is used.
    checked_run(str(pg / "initdb"), "-D", str(data), "-U", "fixture_admin",
        "--auth-local=trust", "--auth-host=reject", "--no-locale", "--encoding=UTF8")
    procs = life.children
    try:
        life.start_postgres(pg, data, pg_socket)

        def pg_ready():
            if life.postgres.poll() is not None:
                raise RuntimeError(f"postmaster exited: {life.postgres.returncode}")
            return subprocess.run([str(pg / "pg_isready"), "-h", str(pg_socket),
                                   "-p", "5432", "-U", "fixture_admin", "-d", "postgres"],
                                  capture_output=True, timeout=3).returncode == 0

        wait("private PostgreSQL readiness", pg_ready)
        admin = [str(pg / "psql"), "-X", "-v", "ON_ERROR_STOP=1",
                 "-h", str(pg_socket), "-p", "5432", "-U", "fixture_admin", "-d", "postgres"]
        checked_run(*admin, "-c", "CREATE ROLE fixture_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE")
        checked_run(*admin, "-c", "CREATE DATABASE nodrix_process_fixture OWNER fixture_app")
        ca = root / "ca.pem"
        checked_run("openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1",
            "-subj", "/CN=Disposable NODRIX fixture CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash", "-keyout", str(root / "ca.key"),
            "-out", str(ca))
        certs = {}
        for name in ("controller", *NODES):
            cert, key, csr, ext = (root / f"{name}.{s}" for s in ("pem", "key", "csr", "ext"))
            ext.write_text("basicConstraints=critical,CA:FALSE\n"
                           "keyUsage=critical,digitalSignature\n"
                           "authorityKeyIdentifier=keyid,issuer\n"
                           "subjectKeyIdentifier=hash\n" +
                           ("extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n"
                            if name == "controller" else "extendedKeyUsage=clientAuth\n"))
            checked_run("openssl", "req", "-new", "-newkey", "ed25519", "-nodes",
                "-subj", f"/CN={name}", "-keyout", str(key), "-out", str(csr))
            checked_run("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca),
                "-CAkey", str(root / "ca.key"), "-set_serial", str(secrets.randbits(120)),
                "-days", "1", "-extfile", str(ext), "-out", str(cert))
            certs[name] = {"cert": str(cert), "key": str(key), "ca": str(ca)}
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        controller_socket = root / "controller.sock"
        controller_config = {
            "dsn": f"host={pg_socket} port=5432 user=fixture_app dbname=nodrix_process_fixture sslmode=disable",
            "epoch": EPOCH, "socket": str(controller_socket),
            "listen": f"127.0.0.1:{port}", "tls": certs["controller"],
            "local_owners": [os.getuid()], "request_bytes": 1048576,
            "request_timeout": "2s",
        }

        def config(name, value):
            (root / f"{name}.json").write_text(json.dumps(value))

        remote = None
        first_install = {}
        if remote_update_only or first_install_only:
            import importlib.util
            spec = importlib.util.spec_from_file_location("remote_update_fixture",
                Path(__file__).with_name("remote-update-fixture.py"))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            if remote_update_only:
                remote = module.RemoteFixture(life, binary, NODES[0], checked_run)

        def start(name, mode, executable=baseline):
            if first_install_only:
                assert name not in first_install
                manager = module.FirstInstallFixture(life, binary, name, mode, checked_run)
                first_install[name] = manager
                native_ip = None
                if name == NODES[0]:
                    native_ip = shutil.which("ip")
                    if native_ip is None:
                        raise RuntimeError("select a test environment with installed native ip")
                manager.install(checked_run, wait, artifact_origin, native_ip=native_ip)
                return
            if remote is not None and name == NODES[0]:
                remote.start_agent()
                return
            if artifact_lifecycle:
                expected = artifact_digests[executable]
                executable = select_role(name, executable)
            life.start(name, [str(executable), mode, "-config", str(root / f"{name}.json")])
            if artifact_lifecycle:
                def running_identity():
                    assert life.children[name].poll() is None, "selected process exited"
                    observed = json.loads(checked_run(str(artifact_tool), "observe",
                        "-path", str(executable), "-pid", str(life.children[name].pid)))
                    if observed["disk"]["state"] != "observed" or observed["running"]["state"] != "observed":
                        return None
                    assert observed["relation"] == "same_file", observed
                    assert observed["disk"]["file"]["sha256"] == expected
                    assert observed["running"]["file"]["sha256"] == expected
                    return observed

                observed = wait("exact running artifact " + name, running_identity)
                print("ARTIFACT_RUNNING_IDENTITY", name, json.dumps({
                    "pid": observed["running"]["pid"],
                    "start_ticks": observed["running"]["start_ticks"],
                    "sha256": expected,
                    "selected_path": str(executable),
                }), flush=True)

        stop = life.stop

        def inventory(node):
            return request(controller_socket, f"/v1/nodes/{node}/inventory")

        def history(node, **params):
            rows = []
            query = {"resource": "node:resources", "limit": 16,
                     "until": dt.datetime.now(dt.timezone.utc).isoformat(), **params}
            while True:
                life.check()
                page = request(controller_socket, f"/v1/nodes/{node}/telemetry/history?"
                               + urlencode(query))
                assert page["node"] == node and page["epoch"] == EPOCH
                rows.extend(page["observations"])
                if not page.get("next_cursor"):
                    return rows
                query["cursor"] = page["next_cursor"]

        def spool(node):
            path = root / f"{node}.db.telemetry"
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
                db.execute("BEGIN")
                stream, last, dropped = db.execute(
                    "SELECT stream,last_sequence,dropped FROM telemetry_identity").fetchone()
                rows = db.execute("SELECT seq,payload FROM telemetry_outbox ORDER BY seq").fetchall()
                return stream, last, dropped, {seq: sha(raw) for seq, raw in rows}

        # Prepare the existing Agent with a private journal and actual
        # offline acquisition before a Controller process is even present.
        # Keep the same exact node/epoch/journal when management is selected.
        def local_config(node):
            return {"node": node, "epoch": EPOCH,
                              "journal": str(root / f"{node}.db"),
                              "socket": str(root / f"{node}.sock"),
                              "request_bytes": 1048576, "effect_timeout": "2s",
                              "telemetry": {"sample_delay": "100ms", "sample_timeout": "1s",
                                            "buffer_bytes": 16777216, "stl_links": False,
                                            "node_resources": {"filesystem_paths": [str(root)]}}}
        offline_spool = None
        if enrollment_only:
            node = NODES[0]
            config(node, local_config(node))
            start(node, "agent", binary)
            wait("existing local-only Agent socket", lambda: (root / f"{node}.sock").exists())
            wait("existing Agent offline samples", lambda: len(spool(node)[3]) >= 5)
            stop(node)
            offline_spool = spool(node)
            assert offline_spool[1] >= 5 and offline_spool[2] == 0 and offline_spool[3]
            print("ENROLLMENT_OFFLINE_JOURNAL_READY", json.dumps({
                "stream": offline_spool[0], "last_sequence": offline_spool[1],
                "retained": len(offline_spool[3]), "drops": offline_spool[2],
            }), flush=True)

        config("controller", controller_config)
        start("controller", "controller", binary if path_only or migration_only or lifecycle_only else baseline)
        wait("Controller socket", lambda: controller_socket.exists())
        for node in NODES:
            join = secrets.token_urlsafe(32)
            join_path = root / f"{node}.join"
            join_path.write_text(join)
            registration = {"node": node,
                            "certificate_sha256": sha(checked_run("openssl", "x509", "-in",
                                                           certs[node]["cert"], "-outform", "DER")),
                            "join_sha256": sha(join.encode()),
                            "expires_at": (dt.datetime.now(dt.timezone.utc) +
                                           dt.timedelta(minutes=20)).isoformat()}
            if first_install_only:
                # Derive the exact registration from the selected Agent
                # configuration, before installing it or starting a local
                # journal. Independently compare the native DER digest and
                # the trimmed join secret to the original fixture values.
                join_path.write_text(" \n" + join + "\r\n")
                config(node, dict(local_config(node),
                                  controller_url=f"https://127.0.0.1:{port}",
                                  tls=certs[node], join_file=str(join_path),
                                  request_timeout="2s", poll_interval="100ms", parallelism=1))
                enrollment_plan = root / f"{node}-enrollment.json"
                enrollment_plan.write_text(json.dumps({"binding": {
                    "Role": "agent", "Config": str(root / f"{node}.json"),
                    "UID": os.getuid(), "GID": os.getgid()},
                    "registration_expires_at": registration["expires_at"]}))
                prepared = checked_run(str(binary), "deployment-local", "-plan",
                                       str(enrollment_plan), "-action", "enrollment-prepare")
                assert json.loads(prepared) == registration
                assert join.encode() not in prepared and b"PRIVATE KEY" not in prepared
                assert not (root / f"{node}.db").exists()
                admitted = json.loads(checked_run(str(binary), "ops", "-socket",
                                                 str(controller_socket), "register", input=prepared))
                assert admitted["node"] == node and not inventory(node)["enrolled"]
                print("FIRST_INSTALL_EXACT_REGISTRATION_PASS", node, flush=True)
            elif enrollment_only:
                # Actual structured CLI over the existing authorized
                # owner socket, including exact registration retry.
                raw = json.dumps(registration).encode()
                for _ in range(2):
                    admitted = json.loads(checked_run(str(binary), "ops", "-socket",
                        str(controller_socket), "register", input=raw))
                    assert admitted["node"] == node
                pending = inventory(node)
                assert not pending["enrolled"] and not pending["revoked"]
                assert pending["last_seen"] is None
            else:
                wait("register " + node, lambda: request(controller_socket,
                         "/v1/nodes/register", "POST", registration, 201))
            if not first_install_only:
                config(node, dict(local_config(node),
                                  controller_url=f"https://127.0.0.1:{port}",
                                  tls=certs[node], join_file=str(join_path),
                                  request_timeout="2s", poll_interval="100ms", parallelism=1))
            start(node, "agent", binary if remote_update_only or (path_only and node == NODES[0]) else baseline)
        for node in NODES:
            def ready():
                inv = inventory(node)
                expected_adapters = ["address"] if first_install_only and node == NODES[0] else []
                return inv["enrolled"] and inv["last_seen"] and inv["configured_adapters"] == expected_adapters
            wait("enrollment " + node, ready)
            wait("native history " + node, lambda: len(history(node)) >= 5)

        if first_install_only:
            for node in NODES:
                def authenticated():
                    inv = inventory(node)
                    report = inv.get("last_runtime")
                    if not report:
                        return None
                    ident = report["identity"]
                    if ident["pid"] != life.children[node].pid:
                        return None
                    assert ident["artifact"] == first_install[node].new
                    assert report["received_at"] == inv["last_seen"]
                    return inv
                wait("authenticated first-installed runtime " + node, authenticated)
            node, sibling = NODES
            before = inventory(node)["last_seen"]
            sibling_pid = life.children[sibling].pid
            sibling_seen = inventory(sibling)["last_seen"]
            stream = spool(node)[0]
            saved = {(r["stream"], r["sequence"]): r["payload_sha256"] for r in history(node)}
            stop(node)
            (root / f"{node}.join").unlink()
            life.start(node, first_install[node].argv)
            wait("first-installed certificate reconnect", lambda: inventory(node)["last_seen"] > before)
            wait("independent sibling contact", lambda: inventory(sibling)["last_seen"] > sibling_seen)
            assert life.children[sibling].pid == sibling_pid and spool(node)[0] == stream
            after = {(r["stream"], r["sequence"]): r["payload_sha256"] for r in history(node)}
            assert all(after.get(k) == v for k, v in saved.items())
            print("FIRST_INSTALL_ENROLLMENT_RECONNECT_PASS", "two actual enrolled Agents, exact runtime,"
                  " reconnect without join file, retained journal/spool/history and sibling continuity", flush=True)
            for name in NODES:
                stop(name)
            stop("controller")
            return

        if remote_update_only:
            node, sibling = NODES
            prior = life.children[node].pid
            peer_pid = life.children[sibling].pid
            before = inventory(sibling)["last_seen"]
            arch = remote.profile["sources"]["accepted"]["release"]["arch"]
            selection = {"id": "private-update", "node": node, "release": "fixture-v2",
                         "os": "linux", "arch": arch, "artifact": remote.new, "source": "accepted"}
            def submit(v):
                return json.loads(checked_run(str(binary), "ops", "-socket", str(controller_socket),
                                              "agent-update", input=json.dumps(v).encode()))
            def status(v):
                return json.loads(checked_run(str(binary), "ops", "-socket", str(controller_socket),
                                              "-id", v, "agent-update-status"))
            with remote.serve():
                rejected = dict(selection, id="private-rejected", source="unaccepted")
                submit(rejected)
                wait("unaccepted local source rejected", lambda: status(rejected["id"])["state"] == "rejected")
                assert remote.submissions == 0
                submit(selection)
                submit(selection)
                wait("independent native fixture worker submitted", lambda: remote.submissions == 1, seconds=30)
                worker = life.children["remote-update-worker"]
                wait("fixture worker exited", lambda: worker.poll() is not None, seconds=45)
                if remote.errors:
                    raise RuntimeError(str(remote.errors))
                assert remote.calls == ["stop", "restart"], (remote.calls, (root/"remote-update-worker.log").read_text())
                assert life.children[node].pid != prior and life.children[sibling].pid == peer_pid
                assert remote.selector.resolve() == remote.store / "versions" / remote.new["sha256"] / "nodrix"
                def observed():
                    r = inventory(node).get("last_runtime")
                    return r and r["identity"]["artifact"] == remote.new
                wait("actual target reconnect", observed)
                # The private unprivileged fixture has no root-owned local
                # inspect grant: running new bytes alone MUST NOT verify.
                wait("unverified restart retained", lambda: status(selection["id"])["state"] == "restart_requested")
                assert worker.returncode != 0
                assert len(list(remote.backups.iterdir())) == 1
                remote.companion.unlink()
                stop(node)
                start(node, "agent")
                wait("restarted target runtime", observed)
                time.sleep(.5)
                assert status(selection["id"])["state"] == "restart_requested"
                assert remote.submissions == 1 and remote.calls == ["stop", "restart"]
                wait("sibling contact continued", lambda: inventory(sibling)["last_seen"] > before)
                # Record the operator's exact local decision only after
                # the fixture owns a terminal worker and reconciled state.
                pending = status(selection["id"])
                original_report = pending["report"]
                selected_request = root / "update-request.json"
                selected_request.write_text(json.dumps(pending["request"]))
                command = [str(binary), "recovery", "node", "resolve-update",
                           "-config", str(root / f"{node}.json"), "-request", str(selected_request),
                           "-note", "fixture worker terminal; native target retained"]
                refused = subprocess.run(command + ["-confirm"], capture_output=True, timeout=10)
                assert refused.returncode != 0, "active Agent journal allowed offline closure"
                successor = dict(selection, id="private-update-successor", source="unaccepted")
                submit(successor)
                time.sleep(.4)
                assert status(successor["id"])["state"] == "queued"
                native = pending["native_operation"]
                record = remote.store / (".nodrix-activation-" + sha(native.encode()) + ".json")
                record_digest = digest_file(record)
                plan_digest = digest_file(remote.plan_path)
                stop(node)
                stop("controller")
                unconfirmed = subprocess.run(command, capture_output=True, timeout=10)
                assert unconfirmed.returncode != 0
                resolution = json.loads(checked_run(*command, "-confirm"))
                assert resolution == json.loads(checked_run(*command, "-confirm"))
                assert resolution["operation"] == selection["id"]
                assert digest_file(record) == record_digest and digest_file(remote.plan_path) == plan_digest
                if upgrade_from is not None:
                    # Actual prior resolution-unaware Controller and Agent
                    # keep normal management working on the same populated
                    # PG and SQLite state. Never substitute mock negotiation.
                    start("controller", "controller", baseline)
                    wait("prior Controller socket", lambda: controller_socket.exists())
                    contact = inventory(node)["last_seen"]
                    start(node, "agent")
                    wait("current Agent on prior Controller", lambda: observed() and inventory(node)["last_seen"] > contact)
                    time.sleep(.5)
                    assert status(selection["id"])["state"] == "restart_requested"
                    assert status(successor["id"])["state"] == "queued"
                    stop(node)
                    # Explicit private compatible process rollback; no
                    # installed unit/selector change. Old Agent sees the
                    # original admission and must not launch a new worker.
                    life.start(node, [str(baseline), "agent", "-config", str(root / f"{node}.json")])
                    old_digest = digest_file(baseline)
                    def old_runtime():
                        r=inventory(node).get("last_runtime")
                        return r and r["identity"]["artifact"]["sha256"] == old_digest
                    wait("prior Agent runtime on populated journal", old_runtime)
                    time.sleep(.5)
                    assert status(selection["id"])["state"] == "restart_requested"
                    assert remote.submissions == 1 and remote.calls == ["stop", "restart"]
                    stop(node)
                    stop("controller")
                    print("REMOTE_UPDATE_MIXED_PEER_PASS old Controller/new Agent and old Agent retained durable admission; no replay or unsupported closure", flush=True)
                start("controller", "controller", binary)
                wait("current Controller socket", lambda: controller_socket.exists())
                start(node, "agent")
                def locally_resolved():
                    result=status(selection["id"])
                    return result if result["state"] == "resolved_locally_unverified" else None
                closed=wait("authenticated local resolution", locally_resolved)
                assert closed["report"] == original_report
                assert closed["resolution"] == resolution
                assert not closed.get("reconnect")
                wait("successor dispatched without native effect", lambda: status(successor["id"])["state"] == "rejected")
                assert remote.submissions == 1 and remote.calls == ["stop", "restart"]
                assert digest_file(record) == record_digest and digest_file(remote.plan_path) == plan_digest
                assert life.children[sibling].pid == peer_pid
                if upgrade_from is not None:
                    # Roll back the Controller reader once more after the
                    # new terminal metadata is populated. Ordinary
                    # management remains compatible and a completed row
                    # is not dispatched; return to the new reader for
                    # the exact local resolution representation.
                    stop("controller")
                    start("controller","controller",baseline)
                    wait("prior Controller on populated closure schema",lambda: controller_socket.exists())
                    contact=inventory(node)["last_seen"]
                    wait("ordinary management after reader rollback",lambda: inventory(node)["last_seen"]>contact)
                    assert status(successor["id"])["state"]=="rejected"
                    assert remote.submissions==1
                    stop("controller")
                    start("controller","controller",binary)
                    wait("current Controller reader restored",lambda: controller_socket.exists())
                    assert status(selection["id"])==closed
                    print("REMOTE_UPDATE_READER_ROLLBACK_PASS retained resolution and ordinary management across prior Controller",flush=True)
                print("REMOTE_UPDATE_LOCAL_RESOLUTION_PASS",json.dumps({"state":closed["state"],
                     "original_native_phase":closed["report"]["phase"],
                     "next":status(successor["id"])["state"],"native_effect_count":remote.submissions,
                     "mixed_peer":upgrade_from is not None,"retained_plan_and_receipt":True}),flush=True)
                print("REMOTE_UPDATE_PROCESS_PASS", json.dumps({"previous": remote.old,
                    "target": remote.new, "submissions": remote.submissions, "native_fixture_actions": remote.calls,
                    "local_readiness": "denied", "controller_state": closed["state"],
                    "sibling_pid_unchanged": True, "native_systemd": False}), flush=True)
            stop(node)
            stop(sibling)
            stop("controller")
            return

        if enrollment_only:
            node, sibling = NODES
            # Verify original offline bytes independently from received
            # history, not merely a live contact or successful join.
            stream, last, dropped, pending = offline_spool

            def original_history():
                rows = history(node)
                by_seq = {row["sequence"]: row for row in rows if row["stream"] == stream}
                if not all(seq in by_seq for seq in pending):
                    return None
                for seq, digest in pending.items():
                    row = by_seq[seq]
                    assert sha(base64.b64decode(row["payload_base64"], validate=True)) == digest
                    assert row["payload_sha256"] == digest
                return by_seq

            wait("exact original offline publications", original_history)
            current = spool(node)
            assert current[0] == stream and current[1] >= last and current[2] == dropped
            def acknowledged():
                path = root / f"{node}.db.telemetry"
                with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
                    db.execute("BEGIN")
                    identity, drops = db.execute(
                        "SELECT stream,dropped FROM telemetry_identity").fetchone()
                    assert identity == stream and drops == dropped
                    remaining = {seq for (seq,) in db.execute("SELECT seq FROM telemetry_outbox")}
                    for (raw,) in db.execute("SELECT publication FROM telemetry_delivery"):
                        publication = json.loads(raw)
                        assert publication["stream"] == stream
                        remaining.add(publication["sequence"])
                    return not remaining.intersection(pending)

            wait("offline payloads acknowledged", acknowledged)
            before = inventory(node)
            sibling_before = inventory(sibling)["last_seen"]
            assert before["last_seen"] and sibling_before
            # Existing enrolled identity reconnects with its private
            # certificate alone; the test-only one-use file is removed.
            stop(node)
            (root / f"{node}.join").unlink()
            start(node, "agent", binary)
            wait("existing enrolled node reconnects without join file",
                 lambda: inventory(node)["last_seen"] > before["last_seen"])
            wait("independent sibling remains active",
                 lambda: inventory(sibling)["last_seen"] > sibling_before)
            wait("original offline evidence after reconnect", original_history)
            assert spool(node)[0] == stream
            print("ENROLLMENT_EXISTING_AGENT_PASS actual local-only journal, exact offline history,"
                  " structured registration replay, authenticated reconnect without join file,"
                  " independent fresh sibling", flush=True)
            for name in NODES:
                stop(name)
            stop("controller")
            return

        if artifact_lifecycle:
            # Native parser verification of disposable unit copies only.
            # No systemctl start/install/reload or real host unit mutation.
            units = root / "units"
            units.mkdir()
            names = ("nodrix-controller.service", "nodrix-agent.service",
                     "nodrix-network-restore.service")
            host_a = role_stores["controller"][0]
            for name in names:
                template = (Path("packaging/systemd") / name).read_text()
                role = "controller" if name == names[0] else "agent"
                original = f"/usr/local/libexec/nodrix/{role}/nodrix"
                assert original in template
                rendered = template.replace("/usr/local/libexec/nodrix", str(host_a))
                assert str(host_a / role / "nodrix") in rendered
                (units / name).write_text(rendered)
            checked_run("systemd-analyze", "verify", "--man=no",
                        *(str(units / name) for name in names))
            print("ARTIFACT_SYSTEMD_TEMPLATE_VERIFY_PASS Controller and Agent select independent paths; boot restore shares Agent selector", flush=True)
            # Both current role selections on host A intentionally share
            # the exact baseline inode, but can move separately later.
            assert os.path.samefile(host_a / "agent" / "nodrix", host_a / "controller" / "nodrix")

        life.ready_record()

        if migration_only or lifecycle_only:
            def db_query(command):
                return checked_run(*admin, "-d", "nodrix_process_fixture", "-At", "-c",
                                   command).decode().strip()
            qualify_native_migration_processes(life, binary, baseline, controller_socket,
                                               start, stop, inventory, wait,
                                               db_query if lifecycle_only else None)
            return

        if path_only:
            qualify_path_processes(life, binary, baseline, controller_socket, config, start, stop,
                                   inventory, wait, controller_config)
            return

        def validate_rows(node, rows):
            identities = set()
            for row in rows:
                raw = base64.b64decode(row["payload_base64"], validate=True)
                value = json.loads(raw)
                identity = (row["stream"], row["sequence"])
                assert identity not in identities and sha(raw) == row["payload_sha256"]
                identities.add(identity)
                assert value["node"] == node and value["epoch"] == EPOCH
                assert value["resource"] == row["resource"] == "node:resources"
                assert value["cpu"]["value"]["logical_cpus"] > 0
                assert value["memory"]["value"]["total_bytes"] > 0
                assert len(value["filesystems"]) == 1
            assert len({stream for stream, _ in identities}) == 1
            sequences = sorted(seq for _, seq in identities)
            assert sequences == list(range(1, sequences[-1] + 1)), "unexpected retained sequence gap"
            return len(identities)

        def remote_get(node, route, expected, method="GET", body=None):
            context = ssl.create_default_context(cafile=str(ca))
            if node:
                context.load_cert_chain(certs[node]["cert"], certs[node]["key"])
            conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=2, context=context)
            try:
                conn.request(method, route, body=None if body is None else json.dumps(body),
                             headers={"Content-Type": "application/json"})
                res = conn.getresponse()
                raw = res.read()
                if expected is None:
                    raise RuntimeError("client without certificate admitted")
                assert res.status == expected
                return json.loads(raw) if expected == 200 else None
            except ssl.SSLError as exc:
                if expected is not None or exc.reason not in (
                    "TLSV13_ALERT_CERTIFICATE_REQUIRED", "SSLV3_ALERT_HANDSHAKE_FAILURE"
                ):
                    raise
            finally:
                conn.close()

        assert remote_get(NODES[0], "/v1/session", 200)["node"] == NODES[0]
        remote_get(None, "/v1/session", None)
        remote_get(NODES[0], f"/v1/nodes/{NODES[0]}/telemetry/history", 404)

        def confirm_delivery(node, snapshot, prior):
            stream, _, dropped, queued = snapshot
            assert dropped == 0
            def delivered():
                rows = history(node, stream=stream)
                got = {r["sequence"]: r["payload_sha256"] for r in rows}
                if all(got.get(seq) == digest for seq, digest in queued.items()):
                    return rows
            recovered = wait("exact pending delivery " + node, delivered)
            def reported():
                streams = request(controller_socket, f"/v1/nodes/{node}/telemetry/streams")["streams"]
                return next((s for s in streams if s["stream"] == stream
                             and s["accepted_sequence"] >= max(queued, default=0)), None)
            match = wait("stream status " + node, reported)
            validate_rows(node, recovered)
            original = {(r["stream"], r["sequence"]): r for r in prior}
            after = {(r["stream"], r["sequence"]): r for r in recovered}
            assert all(after.get(k) == v for k, v in original.items())
            assert match["dropped"] == 0
            def acknowledged():
                path = root / f"{node}.db.telemetry"
                with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
                    db.execute("BEGIN")
                    identity, drops = db.execute(
                        "SELECT stream,dropped FROM telemetry_identity").fetchone()
                    assert identity == stream and drops == 0
                    remaining = {seq for (seq,) in db.execute("SELECT seq FROM telemetry_outbox")}
                    for (raw,) in db.execute("SELECT publication FROM telemetry_delivery"):
                        publication = json.loads(raw)
                        assert publication["stream"] == stream
                        remaining.add(publication["sequence"])
                    return not remaining.intersection(queued)
            wait("exact pending acknowledgement " + node, acknowledged)
            return recovered, match

        def pending(node):
            def queued():
                state = spool(node)
                return state if len(state[3]) >= 5 else None
            return wait("offline spool " + node, queued)

        if artifact_lifecycle:
            # The fixture supervisor owns foreground children only. Use
            # the product's real preparation/activation/receipt code for
            # every role switch without mutating host service units.
            activation_backups = root / "activation-backups"
            activation_backups.mkdir(mode=0o700)

            def activate_role(name, target, label):
                host, role = role_stores[name]
                previous = role_selected[name]
                expected = artifact_digests[target]
                old = role_artifacts[host, previous]
                operation = name + "-" + label
                args = ["store-application-cycle", "-store", str(host),
                        "-role", role, "-config", str(root / f"{name}.json"),
                        "-backup-directory", str(activation_backups), "-operation", operation,
                        "-expected", previous, "-expected-bytes", str(old.stat().st_size),
                        "-sha256", expected, "-bytes", str(target.stat().st_size)]
                if role == "agent":
                    # This deliberately unprivileged test lacks a root-owned
                    # local inspect grant. Reconnect is verified separately
                    # via the authenticated Controller, never fake local ready.
                    args.append("-expect-local-denial")
                try:
                    result = json.loads(checked_run(str(artifact_tool), *args))
                except subprocess.CalledProcessError as exc:
                    raise RuntimeError(f"application cycle {operation} failed: exit={exc.returncode}; " +
                                       exc.stderr.decode(errors="replace")) from None
                receipt = result["record"]
                assert receipt["request"]["id"] == operation
                assert receipt["request"]["target"]["sha256"] == expected
                assert receipt["backup"]["identity"]["sha256"]
                assert Path(receipt["backup"]["path"]).exists()
                assert result["actual"]["running"]["file"]["sha256"] == expected
                assert result["restarts"] == 1
                assert result["local_readiness"] == ("denied" if role == "agent" else "verified")
                assert receipt["phase"] == ("restart_requested" if role == "agent" else "verified")
                assert result["stops"] == (1 if role == "agent" else 0)
                # Exercise the product's actual independent worker status
                # entry point after the fixture's activation worker exits.
                durable = json.loads(checked_run(str(binary), "deployment-worker",
                    "-store", str(host), "-status", operation))
                assert durable == receipt
                role_selected[name] = expected
                print("ARTIFACT_APPLICATION_ACTIVATION", name, label, json.dumps({
                    "phase": receipt["phase"], "local_readiness": result["local_readiness"],
                    "backup_kind": receipt["backup"]["kind"],
                    "backup_sha256": receipt["backup"]["identity"]["sha256"],
                    "target": expected, "native_stops": result["stops"],
                    "native_restarts": result["restarts"],
                    "actual_pid": result["actual"]["running"]["pid"],
                }), flush=True)

            def switch_controller(target, label):
                before = {node: history(node) for node in NODES}
                pids = {node: procs[node].pid for node in NODES}
                stop("controller")
                offline = {node: pending(node) for node in NODES}
                activate_role("controller", target, label)
                start("controller", "controller", target)
                wait("Controller socket after " + label, lambda: controller_socket.exists())
                for node in NODES:
                    confirm_delivery(node, offline[node], before[node])
                    assert procs[node].pid == pids[node] and procs[node].poll() is None
                    assert remote_get(node, "/v1/session", 200)["epoch"] == EPOCH
                print("ARTIFACT_CONTROLLER_SWITCH_PASS", label, flush=True)

            switch_controller(binary, "upgrade")
            switch_controller(baseline, "rollback")
            switch_controller(binary, "reupgrade")

            a, b = NODES
            def switch_agent(node, sibling, target, label):
                before = history(node)
                other_pid, controller_pid = procs[sibling].pid, procs["controller"].pid
                seen = inventory(sibling)["last_seen"]
                stop(node)
                saved = spool(node)
                activate_role(node, target, label)
                start(node, "agent", target)
                confirm_delivery(node, saved, before)
                wait("new Agent native sample " + node, lambda:
                     any(row["sequence"] > saved[1] for row in history(node, stream=saved[0])))
                wait("sibling management " + sibling, lambda: inventory(sibling)["last_seen"] > seen)
                assert procs[sibling].pid == other_pid and procs[sibling].poll() is None
                assert procs["controller"].pid == controller_pid and procs["controller"].poll() is None
                assert remote_get(node, "/v1/session", 200)["epoch"] == EPOCH
                assert spool(node)[0] == saved[0] and spool(node)[2] == 0
                if target == binary:
                    def runtime_report():
                        inv = inventory(node)
                        report = inv.get("last_runtime")
                        if not report:
                            return None
                        ident = report["identity"]
                        pid = procs[node].pid
                        if ident["pid"] != pid:
                            return None
                        exe = Path(f"/proc/{pid}/exe")
                        ticks = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
                        assert ident["artifact"] == {"sha256": digest_file(exe), "bytes": exe.stat().st_size}
                        assert ident["artifact"]["sha256"] == artifact_digests[target]
                        assert ident["start_ticks"] == ticks and ident["boot_id"] == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
                        assert report["received_at"] == inv["last_seen"] and report["management_path"] == 0
                        return report
                    print("ARTIFACT_AUTHENTICATED_RUNTIME_PASS", node, label,
                          json.dumps(wait("actual authenticated runtime " + node, runtime_report)), flush=True)
                else:
                    wait("legacy Agent contact without runtime evidence " + node,
                         lambda: not inventory(node).get("last_runtime"))
                    print("ARTIFACT_LEGACY_RUNTIME_UNKNOWN_PASS", node, label, flush=True)
                print("ARTIFACT_AGENT_SWITCH_PASS", node, label, flush=True)

            switch_agent(a, b, binary, "upgrade")
            # No new incompatible persisted shapes activated in this
            # fixture. The data-dependent downgrade guards remain intact.
            switch_agent(a, b, baseline, "compatible-rollback")
            switch_agent(a, b, binary, "reupgrade")
            switch_agent(b, a, binary, "upgrade")
            for name, (host, role) in role_stores.items():
                assert role_selected[name] == artifact_digests[binary]
                assert (host / role / "nodrix").resolve() == role_artifacts[host, artifact_digests[binary]]
                assert len(list((host / "versions").iterdir())) == 2
                for selected in (baseline, binary):
                    digest = artifact_digests[selected]
                    assert digest_file(role_artifacts[host, digest]) == digest
            for node in NODES:
                validate_rows(node, history(node))
                stop(node)
            stop("controller")
            print("ARTIFACT_LIFECYCLE_ACCEPTANCE_PASS", flush=True)
            return

        def qualify_mixed_version():
            # Same ordinary epoch only. This is not reactivation of a
            # retired recovered writer; no selected writer transition.
            def db_query(command):
                return checked_run(*admin, "-d", "nodrix_process_fixture", "-At", "-c",
                                   command).decode().strip()

            def schema():
                return db_query("""SELECT epoch,schema_version,
EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public'
AND table_name='controller_identity' AND column_name='writer_generation')
FROM public.controller_identity WHERE singleton""")

            def inconsistent_heads():
                return int(db_query("""SELECT count(*) FROM telemetry_streams s
JOIN telemetry_observations o ON o.node=s.node AND o.epoch=s.epoch
AND o.stream=s.stream AND o.sequence=s.accepted_sequence
WHERE s.retained_head_sequence IS DISTINCT FROM o.sequence
OR s.retained_head_sha256 IS DISTINCT FROM o.payload_sha256"""))

            def compact_backup(name, expect_conflict=False):
                archive = root / (name + ".zip")
                args = [str(binary), "recovery", "backup", "-config", str(root / "controller.json"),
                        "-archive", str(archive), "-history-scope", "without_telemetry_history"]
                if not expect_conflict:
                    checked_run(*args)
                    checked_run(str(binary), "recovery", "plan", "-archive", str(archive))
                    return
                # The old writer did not know the newer proof metadata.
                # Preserve the existing full-backup alternative; do not
                # silently manufacture independent proof or rewrite data.
                failed = subprocess.run(args, capture_output=True, timeout=90)
                assert failed.returncode != 0 and not archive.exists()
                diagnostics = [json.loads(line) for line in failed.stderr.decode().splitlines()]
                assert any("recovery.history.head_proof" in d.get("stage", "")
                           and d.get("class") == "conflict"
                           and "use a full backup" in d.get("cause", "") for d in diagnostics)

            initial_schema = schema()
            assert initial_schema.startswith(EPOCH + "|1|")
            before = {node: history(node) for node in NODES}
            for node in NODES:
                validate_rows(node, before[node])
            # Use the new CLI on an actual old running Controller without
            # forcing a source migration. Keep the exact rollback archive
            # inside the private fixture until teardown.
            archive = root / "pre-upgrade.zip"
            old_controller = procs["controller"].pid
            result = json.loads(checked_run(str(binary), "recovery", "backup",
                "-config", str(root / "controller.json"), "-archive", str(archive)))
            assert result["snapshot"]["epoch"] == EPOCH and result["snapshot"]["schema_version"] == 1
            checked_run(str(binary), "recovery", "plan", "-archive", str(archive))
            assert schema() == initial_schema and procs["controller"].pid == old_controller
            print("MIXED_VERSION_PREUPGRADE_BACKUP", json.dumps({
                "schema": initial_schema, "archive_bytes": archive.stat().st_size,
                "old_runtime_unchanged": True,
            }), flush=True)

            stop("controller")
            offline = {node: pending(node) for node in NODES}
            # Keep one exact old Agent process running across upgrade;
            # hold the other stopped to verify independent delayed return.
            a, b = NODES
            a_pid = procs[a].pid
            stop(b)
            offline[b] = spool(b)
            start("controller", "controller", binary)
            wait("upgraded Controller ready", lambda: controller_socket.exists())
            wait("ordinary schema migration", lambda: schema() == EPOCH + "|1|t")
            assert procs[a].pid == a_pid and procs[a].poll() is None
            after_a, _ = confirm_delivery(a, offline[a], before[a])
            assert not procs.get(b)
            old_b = {(r["stream"], r["sequence"]): r for r in history(b)}
            assert all(old_b.get((r["stream"], r["sequence"])) == r for r in before[b])
            assert max(offline[b][3]) > max(sequence for _, sequence in old_b)
            start(b, "agent", baseline)
            after_b, _ = confirm_delivery(b, offline[b], before[b])
            assert remote_get(a, "/v1/session", 200)["epoch"] == EPOCH
            assert remote_get(b, "/v1/session", 200)["epoch"] == EPOCH
            print("MIXED_VERSION_OLD_AGENTS_PASS", json.dumps({
                "continuous_old_agent_pid": a_pid, "delayed_old_agent_pid": procs[b].pid,
                "pending_delivered": {n: len(offline[n][3]) for n in NODES},
                "retained_rows": {a: len(after_a), b: len(after_b)},
                "same_epoch": True,
            }), flush=True)

            # Roll back just the ordinary Controller binary while both
            # Agents are still old. Leave additive database state intact.
            # Never test this as a recovered-writer rollback.
            before = {node: history(node) for node in NODES}
            pids = {node: procs[node].pid for node in NODES}
            stop("controller")
            offline = {node: pending(node) for node in NODES}
            start("controller", "controller", baseline)
            wait("ordinary rollback Controller ready", lambda: controller_socket.exists())
            for node in NODES:
                confirm_delivery(node, offline[node], before[node])
                assert procs[node].pid == pids[node]
            assert schema() == EPOCH + "|1|t"
            print("MIXED_VERSION_ORDINARY_ROLLBACK_PASS", flush=True)

            # No writes while observing the legacy writer's proof state.
            # Old binaries may not maintain later compact-history metadata.
            before = {node: history(node) for node in NODES}
            stop("controller")
            stale = inconsistent_heads()
            compact_backup("after-rollback-compact", expect_conflict=stale > 0)
            archive = root / "after-rollback-full.zip"
            checked_run(str(binary), "recovery", "backup", "-config",
                        str(root / "controller.json"), "-archive", str(archive))
            checked_run(str(binary), "recovery", "plan", "-archive", str(archive))
            assert inconsistent_heads() == stale
            print("MIXED_VERSION_ROLLBACK_BACKUP_PASS", json.dumps({
                "inconsistent_retained_heads": stale,
                "compact_conflict": stale > 0, "full_backup_verified": True,
            }), flush=True)

            # Re-upgrade Controller, then replace each Agent separately.
            offline = {node: pending(node) for node in NODES}
            start("controller", "controller", binary)
            wait("re-upgraded Controller ready", lambda: controller_socket.exists())
            for node in NODES:
                confirm_delivery(node, offline[node], before[node])
            wait("fresh independent head evidence", lambda: inconsistent_heads() == 0)
            compact_backup("after-reupgrade-compact")
            print("MIXED_VERSION_COMPACT_RECONCILIATION_PASS", flush=True)
            # Queue a new monitoring definition while this Agent is still
            # the old actual executable. Negotiation must keep it queued
            # without preventing normal contact/native telemetry.
            probe_id = "installed-managed"
            managed = {"spec": {"id": probe_id, "kind": "tcp", "layer": "endpoint",
                                "address": "127.0.0.1", "port": 1,
                                "dependencies": [{"node": a, "epoch": EPOCH,
                                    "resource": "route:fixture-unrecorded", "fence": 0,
                                    "spec_sha256": sha(b"fixture-unrecorded")}]},
                       "interval": "200ms", "paused": True}

            def probe_job(job_id):
                return request(controller_socket, "/v1/jobs/" + job_id)

            def enqueue_probe(job_id, action, definition, revision=""):
                command = {"id": job_id, "node": a, "action": action, "fence": 0,
                           "resource": {"engine": "probe", "instance": probe_id, "probe": definition}}
                if revision:
                    command["previous_probe_revision"] = revision
                assert request(controller_socket, "/v1/jobs", "POST", command, 202)["id"] == job_id

            def terminal_probe(job_id, state="verified"):
                def observed():
                    job = probe_job(job_id)
                    if job["state"] in ("verified", "rejected", "uncertain"):
                        assert job["state"] == state, (job_id, job)
                        return job
                return wait("probe terminal receipt " + job_id, observed)

            def definition(probe=probe_id):
                return request(controller_socket, f"/v1/nodes/{a}/probe-definitions/{probe}")

            def applied(revision):
                def observed():
                    row = definition()
                    actual = row.get("actual")
                    if actual and actual.get("revision") == revision:
                        return actual
                return wait("exact applied definition " + revision, observed)

            enqueue_probe("installed-probe-setup", "ensure", managed)
            seen = inventory(a)["last_seen"]
            wait("old Agent continues management", lambda: inventory(a)["last_seen"] > seen)
            assert probe_job("installed-probe-setup")["state"] == "queued"
            print("MIXED_VERSION_PROBE_CAPABILITY_PASS old Agent remains usable; new command queued", flush=True)
            for node, sibling in ((a, b), (b, a)):
                prior = history(node)
                sibling_seen = inventory(sibling)["last_seen"]
                sibling_pid = procs[sibling].pid
                stop(node)
                snapshot = spool(node)
                start(node, "agent", binary)
                confirm_delivery(node, snapshot, prior)
                wait("new Agent native publication " + node, lambda:
                     any(row["sequence"] > snapshot[1] for row in history(node, stream=snapshot[0])))
                wait("independent sibling management " + sibling, lambda:
                     inventory(sibling)["last_seen"] > sibling_seen)
                assert procs[sibling].pid == sibling_pid and procs[sibling].poll() is None
                assert spool(node)[0] == snapshot[0] and spool(node)[2] == 0
                assert remote_get(node, "/v1/session", 200)["epoch"] == EPOCH
                print("MIXED_VERSION_AGENT_UPGRADE_PASS", node, flush=True)
            assert schema() == EPOCH + "|1|t"
            for node in NODES:
                validate_rows(node, history(node))
            setup = terminal_probe("installed-probe-setup")
            revision = setup["receipt"]["probe_revision"]
            assert applied(revision)["effective"]["paused"]
            # Real loopback native TCP target, no provider or host network
            # mutation. Test a paused definition with explicit Run now,
            # then actual periodic collection and retirement.
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                listener.settimeout(3)
                managed["spec"]["port"] = listener.getsockname()[1]
                enqueue_probe("installed-probe-edit", "ensure", managed, revision)
                revision = terminal_probe("installed-probe-edit")["receipt"]["probe_revision"]
                assert applied(revision)["effective"]["paused"]
                enqueue_probe("installed-probe-run", "measure", managed, revision)
                result = terminal_probe("installed-probe-run")["receipt"]
                with listener.accept()[0]:
                    pass
                assert result["probe_result"]["outcome"] == "success"
                assert result["probe_result"]["configuration_revision"] == revision
                assert result["probe_revision"] == revision
                # Pause remains the setting after Run now. Stop the
                # Agent, record cancellation and verify native backup.
                assert applied(revision)["effective"]["paused"]
                stop(a)
                node_archive = root / "monitoring-node-snapshot"
                checked_run(str(binary), "recovery", "node", "backup", "-config",
                            str(root / f"{a}.json"), "-artifact", str(node_archive))
                enqueue_probe("installed-probe-cancel", "measure", managed, revision)
                cancellation = request(controller_socket, "/v1/jobs/installed-probe-cancel/cancel-measurement", "POST")
                assert cancellation["state"] == "queued" and cancellation["cancel_requested"]
                # A valid local file definition and an invalid sibling
                # exercise optional-source isolation in actual startup.
                cfg = json.loads((root / f"{a}.json").read_text())
                local = {"spec": {"id": "installed-local", "kind": "tcp", "layer": "endpoint",
                                   "address": "127.0.0.1", "port": managed["spec"]["port"]},
                         "interval": "1m", "paused": True}
                invalid = json.loads(json.dumps(local))
                invalid["spec"]["id"], invalid["spec"]["port"] = "installed-invalid", 0
                cfg["telemetry"]["reachability"] = {"probes": [local, invalid]}
                config(a, cfg)
                start(a, "agent", binary)
                canceled = terminal_probe("installed-probe-cancel", "rejected")
                assert canceled["cancel_requested"] and not canceled["receipt"].get("probe_result")
                wait("local-only definition", lambda: definition("installed-local").get("actual", {}).get("state") == "local")
                wait("invalid sibling declaration", lambda: definition("installed-invalid").get("actual", {}).get("state") == "conflict")
                assert applied(revision)["effective"]["paused"]
                before_native = len(history(a))
                wait("healthy source after optional config failure", lambda: len(history(a)) > before_native)
                # Old Controller with current Agents and persisted
                # monitoring configuration. No pending new operations
                # and no scheduled new-format probe publications yet.
                stop("controller")
                start("controller", "controller", baseline)
                wait("old controller with current agents", lambda: controller_socket.exists())
                seen = inventory(a)["last_seen"]
                wait("current Agent polls old Controller", lambda: inventory(a)["last_seen"] > seen)
                assert not remote_get(a, "/v1/session", 200).get("probe_control")
                assert procs[a].poll() is None and procs[b].poll() is None
                stop("controller")
                start("controller", "controller", binary)
                wait("current controller restored", lambda: controller_socket.exists())
                assert applied(revision)["effective"]["paused"]
                print("MIXED_VERSION_MANAGED_PROBE_PASS installed exact receipt, paused Run now, restart, cancel, optional isolation, current Agent with old Controller and reupgrade", flush=True)
                managed["paused"] = False
                enqueue_probe("installed-probe-resume", "ensure", managed, revision)
                revision = terminal_probe("installed-probe-resume")["receipt"]["probe_revision"]
                def measured():
                    for row in history(a, resource="probe:"+probe_id):
                        v = json.loads(base64.b64decode(row["payload_base64"]))
                        if v.get("configuration_revision") == revision:
                            assert v["outcome"] == "success" and v["spec"]["dependencies"] == managed["spec"]["dependencies"]
                            return row
                retained = wait("native scheduled composed observation", measured)

                # Exercise the ordinary Controller downgrade AFTER the
                # extended shape is already retained and another exact
                # composed observation has been queued while disconnected.
                # No test-only queue mutation or digest rewriting.
                def advertised(node):
                    version = remote_get(node, "/v1/session", 200)["version"]
                    return remote_get(node, "/v1/poll", 200, method="POST", body={
                        "version": version, "node": node, "epoch": EPOCH, "configured_adapters": []})

                current = advertised(b)
                assert "probe" in current["telemetry_kinds"]
                assert "probe_dependencies" in current["telemetry_features"]

                def queued_composed():
                    path = root / f"{a}.db.telemetry"
                    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
                        db.execute("BEGIN")
                        stream, last, dropped = db.execute(
                            "SELECT stream,last_sequence,dropped FROM telemetry_identity").fetchone()
                        rows = dict(db.execute("SELECT seq,payload FROM telemetry_outbox ORDER BY seq"))
                        assert dropped == 0
                        for seq, raw in rows.items():
                            v = json.loads(raw)
                            if v["resource"] != "probe:"+probe_id or not v["spec"].get("dependencies"):
                                continue
                            later = next(((n, data) for n, data in rows.items()
                                          if n > seq and json.loads(data)["resource"] == "node:resources"), None)
                            if later:
                                return stream, seq, raw, later, rows

                def pending_publication(path):
                    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
                        row = db.execute("SELECT publication,conflicted_at FROM telemetry_delivery").fetchone()
                        if row:
                            assert row[1] is None, "compatibility rejection became conflict latch"
                            return row[0]

                def frontier():
                    return next(v for v in request(controller_socket, f"/v1/nodes/{a}/telemetry/streams")["streams"]
                                if v["stream"] == pending_stream)

                def log_after(name, offset):
                    for line in (root / f"{name}.log").read_bytes()[offset:].splitlines():
                        try:
                            yield json.loads(line)
                        except (ValueError, UnicodeError):
                            # An append can still be in progress.
                            continue

                stop("controller")
                pending_stream, head_seq, head_raw, successor, queued_rows = wait(
                    "offline composed head and compatible successor", queued_composed)
                successor_seq, successor_raw = successor
                head_sha = sha(head_raw)
                agent_offset = (root / f"{a}.log").stat().st_size
                controller_offset = (root / "controller.log").stat().st_size
                start("controller", "controller", baseline)
                wait("old controller ready with extended history", lambda: controller_socket.exists())
                old = advertised(b)
                assert "probe" in old["telemetry_kinds"] and "probe_dependencies" not in old.get("telemetry_features", [])
                # The earlier retained extended observation remains
                # byte-for-byte available via raw history; the old typed
                # reader cannot decode it and must not report success.
                request(controller_socket, f"/v1/nodes/{a}/probes/{probe_id}", expected=422)
                assert retained in history(a, resource="probe:"+probe_id)

                def diagnosed(offset):
                    for record in log_after(a, offset):
                        message = record.get("error", "")
                        if ("advertised probe=true, did not advertise probe_dependencies" in message
                                and f"sequence {head_seq}:" in message and head_sha in message
                                and "exact FIFO snapshot retained" in message and record.get("status") == 422):
                            return record.get("request_id")
                rejected_id = wait("actual same-kind rejection diagnostic", lambda: diagnosed(agent_offset))
                assert any(record.get("request_id") == rejected_id and record.get("status") == 422 and
                           record.get("stage", "").split("/", 1)[0] == "telemetry.validate_observation" and
                           record.get("route") == "POST /v1/telemetry" and
                           record.get("node") == a and record.get("stream") == pending_stream and
                           record.get("sequence") == head_seq
                           for record in log_after("controller", controller_offset))
                pending_path = root / f"{a}.db.telemetry"
                exact_pending = pending_publication(pending_path)
                assert exact_pending
                pending_value = json.loads(exact_pending)
                assert pending_value["stream"] == pending_stream and pending_value["sequence"] == head_seq
                assert pending_value["payload_sha256"] == head_sha and pending_value["observation"] == json.loads(head_raw)
                blocked_frontier = frontier()
                assert blocked_frontier["accepted_sequence"] == head_seq-1 and blocked_frontier["dropped"] == 0
                old_sibling_seen = inventory(b)["last_seen"]
                sibling_before = len(history(b))
                seen = inventory(a)["last_seen"]
                wait("blocked node management continuity", lambda: inventory(a)["last_seen"] > seen)
                wait("sibling management and telemetry continuity", lambda:
                     inventory(b)["last_seen"] > old_sibling_seen and len(history(b)) > sibling_before)
                assert frontier() == blocked_frontier and pending_publication(pending_path) == exact_pending
                assert any(seq == successor_seq and digest == sha(successor_raw)
                           for seq, digest in spool(a)[3].items())
                assert not any(r["sequence"] == successor_seq for r in history(a, stream=pending_stream))

                # Preserve the exact prepared attempt through Agent
                # restart and the existing offline backup mechanism.
                stop(a)
                archived = root / "rollback-pending-node"
                checked_run(str(binary), "recovery", "node", "backup", "-config",
                            str(root / f"{a}.json"), "-artifact", str(archived))
                assert pending_publication(archived / "journal.db.telemetry") == exact_pending
                restart_offset = (root / f"{a}.log").stat().st_size
                start(a, "agent", binary)
                wait("same durable rejection after restart", lambda: diagnosed(restart_offset))
                assert pending_publication(pending_path) == exact_pending
                assert frontier() == blocked_frontier and spool(a)[2] == 0
                print("MIXED_VERSION_EXTENDED_PROBE_REJECTION_PASS", json.dumps({
                    "stream": pending_stream, "sequence": head_seq, "sha256": head_sha,
                    "compatible_successor": successor_seq, "accepted_frontier": blocked_frontier["accepted_sequence"],
                    "old_advertised_probe": True, "old_advertised_feature": False,
                    "status": 422, "request_id": rejected_id, "old_typed_read_status": 422,
                    "raw_retained_unchanged": True, "management_and_sibling": True,
                    "backup_and_restart_exact_pending": True}), flush=True)

                stop("controller")
                start("controller", "controller", binary)
                wait("compatible controller returns", lambda: controller_socket.exists())
                def all_exact():
                    got = {r["sequence"]: r for resource in ("probe:"+probe_id, "node:resources")
                           for r in history(a, stream=pending_stream, resource=resource)}
                    for seq, raw in queued_rows.items():
                        r = got.get(seq)
                        if not r:
                            return False
                        assert r["payload_sha256"] == sha(raw) and base64.b64decode(r["payload_base64"]) == raw
                    return True
                wait("exact mixed FIFO drain", all_exact)
                def acknowledged():
                    with closing(sqlite3.connect(pending_path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
                        db.execute("BEGIN")
                        rows = {seq for (seq,) in db.execute("SELECT seq FROM telemetry_outbox")}
                        for (raw,) in db.execute("SELECT publication FROM telemetry_delivery"):
                            rows.add(json.loads(raw)["sequence"])
                        return not rows.intersection(queued_rows)
                wait("exact local ACK cleanup", acknowledged)
                assert frontier()["accepted_sequence"] >= max(queued_rows) and frontier()["dropped"] == 0
                assert spool(a)[0] == pending_stream and spool(a)[2] == 0
                assert retained in history(a, resource="probe:"+probe_id)
                request(controller_socket, f"/v1/nodes/{a}/probes/{probe_id}")
                print("MIXED_VERSION_EXTENDED_PROBE_RECOVERY_PASS", json.dumps({
                    "stream": pending_stream, "sequence": head_seq, "sha256": head_sha,
                    "exact_queued_rows": len(queued_rows), "compatible_successor": successor_seq,
                    "accepted_frontier": frontier()["accepted_sequence"], "dropped": 0,
                    "retained_first_receipt_unchanged": True, "typed_reader_recovered": True}), flush=True)

                managed["paused"] = True
                enqueue_probe("installed-probe-pause", "ensure", managed, revision)
                revision = terminal_probe("installed-probe-pause")["receipt"]["probe_revision"]
                assert applied(revision)["effective"]["paused"]
                enqueue_probe("installed-probe-retire", "remove", managed, revision)
                revision = terminal_probe("installed-probe-retire")["receipt"]["probe_revision"]
                assert applied(revision)["state"] == "retired"
                assert any(row["payload_sha256"] == retained["payload_sha256"] for row in history(a, resource="probe:"+probe_id))
                # Native full and compact archives must preserve the
                # managed configuration, typed terminal result and cancel
                # intent. Restore into independent disposable databases;
                # do not activate another Controller from the copy.
                for mode in ("full_database", "without_telemetry_history"):
                    suffix = "full" if mode == "full_database" else "compact"
                    archive = root / ("monitoring-" + suffix + ".zip")
                    checked_run(str(binary), "recovery", "backup", "-config", str(root / "controller.json"),
                                "-archive", str(archive), "-history-scope", mode)
                    checked_run(str(binary), "recovery", "plan", "-archive", str(archive))
                    dbname = "nodrix_process_restore_" + suffix
                    checked_run(*admin, "-c", f"CREATE DATABASE {dbname} OWNER fixture_app")
                    payload = root / ("monitoring-" + suffix + ".dump")
                    with zipfile.ZipFile(archive) as z, z.open("database.dump") as src, payload.open("wb") as dest:
                        shutil.copyfileobj(src, dest)
                    checked_run(str(pg / "pg_restore"), "-h", str(pg_socket), "-U", "fixture_app",
                                "-d", dbname, "--exit-on-error", "--single-transaction", str(payload))
                    def restored(sql):
                        return checked_run(*admin, "-d", dbname, "-At", "-c", sql).decode().strip()
                    assert json.loads(restored("SELECT receipt::text FROM jobs WHERE id='installed-probe-run'")) == result
                    assert restored("SELECT cancel_requested FROM jobs WHERE id='installed-probe-cancel'") == "t"
                    assert restored("SELECT present FROM desired WHERE node='process-a' AND resource='probe:installed-managed'") == "f"
                    report = json.loads(restored("SELECT probe_catalog::text FROM nodes WHERE id='process-a'"))
                    assert any(d["id"] == probe_id and d.get("revision") == revision and d["state"] == "retired" for d in report["definitions"])
                    count = int(restored("SELECT count(*) FROM telemetry_observations WHERE resource='probe:installed-managed'"))
                    assert (count > 0) == (mode == "full_database")
                    if count:
                        assert restored("SELECT count(*) FROM telemetry_observations WHERE payload_sha256='" + retained["payload_sha256"] + "'") == "1"
                    print("INSTALLED_MONITORING_RESTORE_PASS", suffix, json.dumps({"retained_probe_rows": count, "typed_receipt": True, "retired_definition": True, "cancel_intent": True}), flush=True)
            for node in NODES:
                stop(node)
            stop("controller")
            print("MIXED_VERSION_ACCEPTANCE_PASS", flush=True)

        if upgrade_from is not None:
            qualify_mixed_version()
            return

        def proc_sample():
            result = {}
            for name, p in procs.items():
                # Field positions after the final parenthesis avoid parsing comm as fields.
                fields = Path(f"/proc/{p.pid}/stat").read_text().rsplit(")", 1)[1].split()
                cpu = (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
                rss = int(fields[21]) * os.sysconf("SC_PAGE_SIZE") / (1024 * 1024)
                result[name] = (cpu, rss)
            return result

        def load_phase(label):
            # Four paced local consumers, not a fleet-scale capacity claim.
            def reader(index):
                samples = {"inventory": [], "history": []}
                for _ in range(40):
                    life.check()
                    for kind, route in (
                        ("inventory", f"/v1/nodes/{NODES[index % 2]}/inventory"),
                        ("history", f"/v1/nodes/{NODES[index % 2]}/telemetry/history?limit=20"),
                    ):
                        started = time.monotonic()
                        value = request(controller_socket, route)
                        assert value["node"] == NODES[index % 2]
                        samples[kind].append((time.monotonic() - started) * 1000)
                    time.sleep(.15)
                return samples
            initial = proc_sample()
            seen = {node: inventory(node)["last_seen"] for node in NODES}
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(reader, range(4)))
            metrics = {}
            for key in ("inventory", "history"):
                values = sorted(v for result in results for v in result[key])
                metrics[key] = {"n": len(values), "p50_ms": round(statistics.median(values), 2),
                                "p95_ms": round(values[(95 * len(values) + 99) // 100 - 1], 2)}
            final = proc_sample()
            metrics["processes"] = {name: {"cpu_seconds": round(final[name][0] - initial[name][0], 3),
                                   "rss_mib_at_end": round(final[name][1], 2)} for name in final}
            for node in NODES:
                assert inventory(node)["last_seen"] > seen[node], "management stopped during reads"
            print(label, json.dumps(metrics), flush=True)

        def controller_clock():
            p = procs["controller"].pid
            ns = Path(f"/proc/{p}/ns")
            current, children = os.readlink(ns / "time"), os.readlink(ns / "time_for_children")
            assert current == children
            return {"pid": p, "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                    "offsets": Path(f"/proc/{p}/timens_offsets").read_text().strip()}

        def exact_source_query(rows):
            # Consume the existing owner-local compositional reader with
            # exact native node publications. The service intent is a
            # detached fixture scope: no Backhaul adapter/effect is used.
            ends = {}
            for side, node, role in zip(("Server", "Client"), NODES, ("server", "client")):
                spec = {"role": role, "transport": "tcp", "tunnel": "127.0.0.1:19000",
                        "credential": "fixture"}
                if role == "server":
                    spec.update(entry="127.0.0.1:19001", backend="127.0.0.1:19002")
                ends[side] = {"Node": {"Node": node, "Epoch": EPOCH}, "Fence": 0,
                              "Resource": {"engine": "backhaul", "instance": role, "backhaul": spec}}
            return {"Intent": {"ID": "source-clock-fixture", "Revision": 1, **ends},
                    "ManagementMaxAge": 120000000000, "SourceMaxAge": 120000000000,
                    "ReceiptMaxAge": 120000000000,
                    "NodeResources": [{"Node": node, "Epoch": EPOCH, "Resource": row["resource"],
                                       "Stream": row["stream"], "Sequence": row["sequence"],
                                       "PayloadSHA256": row["payload_sha256"]}
                                      for node, row in rows.items()]}

        def exact_sources(query, expected):
            report = request(controller_socket, "/v1/monitoring/backhaul", "POST", {"query": query})
            assert report["ContinuityState"] == "unmeasured" and report["Service"]["State"] == "unmeasured"
            result = {}
            for side, node in zip(("Server", "Client"), NODES):
                r = report[side]
                assert r["Management"]["State"] == "recent" and r["ResourceState"] == "exact_retained"
                obs = r["Resources"]
                assert obs["NodeEnrolled"] and not obs["NodeRevoked"]
                assert obs["Source"]["State"] == expected, (node, obs["Source"])
                assert obs["Receipt"]["State"] == "recent"
                if expected == "recent":
                    assert 0 <= obs["Source"]["LowerAge"] <= obs["Source"]["UpperAge"] <= query["SourceMaxAge"]
                result[node] = obs
            return result

        load_phase("baseline")
        before = {node: history(node) for node in NODES}
        for node in NODES:
            validate_rows(node, before[node])
        exact_query = exact_source_query({node: rows[-1] for node, rows in before.items()})
        exact_before = exact_sources(exact_query, "recent")
        clock_before = controller_clock()
        stop("controller")
        offline = {}
        for node in NODES:
            def queued():
                state = spool(node)
                return state if len(state[3]) >= 5 else None
            offline[node] = wait("offline spool " + node, queued)
            assert offline[node][2] == 0
            # Reachable local control plane, without weakening local grants.
            request(root / f"{node}.sock", "/v1/resources?key=node:resources", expected=403)
        stop(NODES[0])
        stopped = spool(NODES[0])
        assert stopped[0] == offline[NODES[0]][0]
        start(NODES[0], "agent")
        wait("agent restart preserved spool", lambda: spool(NODES[0])[1] > stopped[1])
        again = spool(NODES[0])
        assert again[0] == stopped[0] and again[2] == 0
        assert all(again[3].get(seq) == digest for seq, digest in stopped[3].items())
        # Preserve every sampled pending payload in the final pre-reconnect
        # snapshots, including the continued collection after Agent restart.
        offline = {node: spool(node) for node in NODES}
        assert all(state[2] == 0 and state[3] for state in offline.values())
        start("controller", "controller")
        delayed_rows = {}
        for node in NODES:
            stream, last, dropped, queued = offline[node]
            recovered, match = confirm_delivery(node, offline[node], before[node])
            original = {(r["stream"], r["sequence"]): r for r in before[node]}
            # These exact publications were queued while the Controller
            # was stopped. A nonempty captured anchor predates the new
            # Controller process; the original receipt is admitted there.
            delayed_rows[node] = next(r for r in recovered if r["sequence"] in queued
                                      and json.loads(base64.b64decode(r["payload_base64"])).get("source_anchor"))

            def acquisition_series(rows):
                return {json.loads(base64.b64decode(r["payload_base64"]))["counter_series"]
                        for r in rows}
            old_series, new_series = acquisition_series(before[node]), acquisition_series(recovered)
            assert len(old_series) == 1 and old_series <= new_series
            assert len(new_series) == (2 if node == NODES[0] else 1)
            print("recovered", node, json.dumps({"offline_samples": len(queued),
                   "acknowledged_samples": len(queued),
                   "retained_samples": len(recovered), "dropped": match["dropped"],
                   "first_receipts_unchanged": len(original),
                   "acquisition_series": len(new_series)}), flush=True)
        clock_after = controller_clock()
        assert clock_after["pid"] != clock_before["pid"]
        assert clock_after["boot_id"] == clock_before["boot_id"] and clock_after["offsets"] == clock_before["offsets"]
        exact_after = exact_sources(exact_query, "recent")
        for node in NODES:
            old, new = exact_before[node], exact_after[node]
            assert all(old[k] == new[k] for k in ("Query", "Reference", "Observation"))
            assert new["Source"]["LowerAge"] >= old["Source"]["LowerAge"]
            assert new["Source"]["UpperAge"] >= old["Source"]["UpperAge"]
        exact_sources({**exact_query, "SourceMaxAge": 1}, "stale")
        delayed = exact_sources(exact_source_query(delayed_rows), "recent")
        print("same_boot_source_clock", json.dumps({
            "old_controller_pid": clock_before["pid"], "new_controller_pid": clock_after["pid"],
            "before_lower_age_ns": {n: exact_before[n]["Source"]["LowerAge"] for n in NODES},
            "after_lower_age_ns": {n: exact_after[n]["Source"]["LowerAge"] for n in NODES},
            "delayed_pre_restart_anchor": {n: delayed[n]["Query"]["Sequence"] for n in NODES},
            "exact_original_receipts_preserved": True, "stale_policy_preserved": True,
        }), flush=True)
        load_phase("post_recovery")
        for name in NODES:
            stop(name)
        stop("controller")
        life.check()
    except FixtureInterrupted:
        raise
    except BaseException as exc:
        # All logs belong to this disposable fixture. Preserve nonsecret
        # diagnostic stages and the failing command's stderr on failure.
        if isinstance(exc, subprocess.CalledProcessError):
            print("fixture subprocess:", exc.stderr.decode(errors="replace")[-4000:], file=sys.stderr)
        for name in ("pg", "controller", *NODES):
            log = root / f"{name}.log"
            if log.exists():
                print(f"{name} log tail:", log.read_text(errors="replace")[-4000:], file=sys.stderr)
        raise


def qualify_native_migration_processes(life, binary, baseline, controller_socket, start, stop,
                                       inventory, wait, lifecycle_db=None):
    """Actual predecessor negotiation and data-dependent persisted-state refusal.

    All jobs refer to disposable private resources. No native adapter is
    configured here: rejection after the compatible Agent receives the
    exact migration is intentional. Real effects are qualified separately.
    """
    root = life.root
    a, b = NODES
    lifecycle = lifecycle_db is not None
    label = "INSTANCE_LIFECYCLE" if lifecycle else "NATIVE_MIGRATION"

    def digest(path):
        with path.open("rb") as f:
            return hashlib.file_digest(f, "sha256").hexdigest()

    def observed(node, executable):
        expected = digest(executable)
        process = life.children[node]
        def ready():
            assert process.poll() is None, (node, process.returncode)
            report = inventory(node).get("last_runtime")
            identity = report and report["identity"]
            if identity and identity["pid"] == process.pid:
                assert identity["artifact"]["sha256"] == expected
                assert digest(Path(f"/proc/{process.pid}/exe")) == expected
                return identity
        return wait("exact actual Agent identity " + node, ready)

    def job(id):
        return request(controller_socket, "/v1/jobs/" + id)

    def enqueue(id, node, action, resource, migration=None):
        c = {"id": id, "node": node, "action": action, "fence": 0, "resource": resource}
        if migration is not None:
            c["instance_lifecycle" if lifecycle else "engine_migration"] = migration
        assert request(controller_socket, "/v1/jobs", "POST", c, 202)["id"] == id
        return job(id)["command"]

    def terminal(id, expected):
        def done():
            result = job(id)
            if result["state"] in ("verified", "rejected", "uncertain"):
                assert result["state"] == expected, result
                return result
        return wait("exact terminal " + id, done)

    def local(node, id):
        with closing(sqlite3.connect((root / f"{node}.db").as_uri()+"?mode=ro",
                                     uri=True, timeout=1)) as db:
            return db.execute("SELECT command,state,receipt,sent FROM operations WHERE id=?",
                              ("remote:" + id,)).fetchone()

    def probe(node, id):
        definition = {"engine": "probe", "instance": id, "probe": {
            "spec": {"id": id, "kind": "tcp", "layer": "endpoint",
                     "address": "127.0.0.1", "port": 1},
            "interval": "200ms", "paused": True}}
        enqueue(id, node, "inspect", definition)
        got = terminal(id, "verified")
        assert got["receipt"]["observed"] == "absent", got
        return got

    def activation_refusal(name):
        helper = root / "lifecycle-deployment-artifact"
        store = root / "lifecycle-versions"
        backups = root / "lifecycle-activation-backups"
        if not helper.exists():
            run("go", "build", "-o", str(helper), "validation/stage-b/deployment-artifact.go")
            backups.mkdir(mode=0o700)
            run(str(helper), "store-create", "-store", str(store))
            for executable in (binary, baseline):
                run(str(helper), "store-install", "-store", str(store), "-path", str(executable),
                    "-sha256", digest(executable), "-bytes", str(executable.stat().st_size))
        role = "controller" if name == "controller" else "agent"
        selection = ["-store", str(store), "-role", role]
        run(str(helper), "store-select", *selection, "-expected", "",
            "-sha256", digest(binary), "-bytes", str(binary.stat().st_size))
        args = [str(helper), "store-application-cycle", *selection,
                "-config", str(root / f"{name}.json"), "-backup-directory", str(backups),
                "-operation", "lifecycle-incompatible-"+role,
                "-expected", digest(binary), "-expected-bytes", str(binary.stat().st_size),
                "-sha256", digest(baseline), "-bytes", str(baseline.stat().st_size),
                "-expect-populated-incompatible-rollback"]
        if role == "agent":
            args.append("-expect-local-denial")
        try:
            result = json.loads(run(*args))
        except subprocess.CalledProcessError as exc:
            raise RuntimeError("populated activation refusal: " + exc.stderr.decode(errors="replace")) from None
        assert result["record"]["phase"] == "preparing", result
        assert result["actual"]["running"]["file"]["sha256"] == digest(binary), result
        assert result["stops"] == (1 if role == "agent" else 0)
        assert result["restarts"] == (1 if role == "agent" else 0)
        assert result["local_readiness"] == ("denied" if role == "agent" else "verified")
        assert json.loads(run(str(helper), "store-selected", *selection)) == digest(binary)
        print(label + "_ACTIVATION_REFUSAL_PASS", role, "stops", result["stops"],
              "explicit-resume-restarts", result["restarts"], flush=True)

    old_a, old_b = observed(a, baseline), observed(b, baseline)
    # A newer binary may create additive metadata, but opening it alone
    # must not make a journal incompatible with the preceding reader.
    stop(a)
    start(a, "agent", binary)
    observed(a, binary)
    before = probe(a, "migration-before-record")
    stop(a)
    start(a, "agent", baseline)
    old_a = observed(a, baseline)
    assert job("migration-before-record") == before
    print(label + "_PRE_RECORD_ROLLBACK_PASS", flush=True)
    if lifecycle:
        # An additive schema migration alone must not retire the prior
        # Controller. The selected ordinary epoch remains unchanged.
        assert lifecycle_db("SELECT schema_version FROM controller_identity") == "1"
        stop("controller")
        start("controller", "controller", baseline)
        wait("compatible predecessor Controller", lambda: inventory(b))
        assert job("migration-before-record") == before
        probe(b, "lifecycle-pre-record-controller-rollback")
        stop("controller")
        start("controller", "controller", binary)
        wait("compatible current Controller", lambda: inventory(b))
        assert lifecycle_db("SELECT schema_version FROM controller_identity") == "1"
        print(label + "_CONTROLLER_PRE_RECORD_ROLLBACK_PASS", flush=True)

    specs = [
        {"engine": "frp", "instance": "migration-frp", "frp": {
            "credential": "fixture-unused", "server": {
                "control": "127.0.0.1:39722", "force_tls": False, "tls": {}}}},
        {"engine": "backhaul", "instance": "migration-backhaul", "backhaul": {
            "role": "server", "transport": "tcp", "tunnel": "127.0.0.1:39721",
            "entry": "127.0.0.1:39723", "backend": "127.0.0.1:39724",
            "credential": "fixture-unused", "udp": True}},
    ]
    exact = {}
    for v in specs:
        prefix = v["instance"]
        selected = {"from": sha((prefix+":old").encode()), "to": sha((prefix+":new").encode()),
                    "revision": sha((prefix+":unavailable-owned-revision").encode())}
        exact[prefix] = enqueue(prefix, a, "inspect" if lifecycle else "engine_migrate",
                                v, {} if lifecycle else selected)
        exact[prefix+"-successor"] = enqueue(prefix+"-successor", a, "inspect", v)
    # Wait for independent exact verified operations on both real old
    # processes AFTER submission, rather than rely on a timer/synthetic poll.
    old_contact = {n: inventory(n)["last_seen"] for n in NODES}
    probe(a, "migration-independent-old-a")
    probe(b, "migration-independent-old-b")
    wait("old processes continue authenticated contact",
         lambda: all(inventory(n)["last_seen"] > old_contact[n] for n in NODES))
    for id, cmd in exact.items():
        j = job(id)
        assert j["state"] == "queued" and j["command"] == cmd and not j.get("receipt"), j
        assert local(a, id) is None
    assert observed(a, baseline)["pid"] == old_a["pid"]
    assert observed(b, baseline)["pid"] == old_b["pid"]
    if lifecycle:
        assert lifecycle_db("SELECT schema_version FROM controller_identity") == "3"
    print(label + "_OLD_AGENT_QUEUE_PASS both engine heads and successors retained", flush=True)

    # Upgrade A alone. The absent adapter must produce an exact rejection
    # rather than an effect or silently altered command; the independent
    # old sibling continues on its previous binary.
    stop(a)
    start(a, "agent", binary)
    selected = observed(a, binary)
    saved = {}
    for id, cmd in exact.items():
        result = terminal(id, "rejected")
        assert result["command"] == cmd and result["receipt"]["id"] == id
        assert result["receipt"]["detail"] == "adapter " + cmd["resource"]["engine"] + " not configured", result
        def accepted():
            row = local(a, id)
            return row if row and row[3] == 1 else None
        row = wait("durable exact receipt " + id, accepted)
        assert json.loads(row[0]) == cmd and row[1] == "rejected"
        assert json.loads(row[2]) == result["receipt"]
        saved[id] = (result, row)
    probe(b, "migration-independent-old-b-after-upgrade")
    assert observed(b, baseline)["pid"] == old_b["pid"]
    print(label + "_CURRENT_AGENT_EXACT_REJECTION_PASS", flush=True)

    # Closed fixture journal: inspect immutable main bytes, not a new WAL
    # reader. A predecessor must refuse the actual incompatible schema.
    stop(a)
    journal = root / f"{a}.db"
    assert not Path(str(journal)+"-wal").exists(), "closed Journal still has WAL"
    with closing(sqlite3.connect(journal.as_uri()+"?mode=ro&immutable=1",uri=True)) as db:
        version = db.execute("PRAGMA user_version").fetchone()[0]
        assert version in ((10,) if lifecycle else (6, 7)), version
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert db.execute("SELECT count(*) FROM native_engine_selections").fetchone()[0] == 0
    journal_hash = digest(journal)
    rejected = subprocess.run([str(baseline),"agent","-config",str(root/f"{a}.json")],
                              capture_output=True,timeout=15)
    assert rejected.returncode != 0, "incompatible old Agent started"
    assert f"unsupported SQLite schema {version}".encode() in rejected.stderr+rejected.stdout, (
        rejected.stderr+rejected.stdout).decode(errors="replace")[-2000:]
    assert digest(journal) == journal_hash, "old reader changed selected Journal"
    assert not Path(str(journal)+"-wal").exists() or Path(str(journal)+"-wal").stat().st_size == 0
    print(label + "_OLD_AGENT_STORAGE_REFUSAL_PASS", version, journal_hash, flush=True)
    if lifecycle:
        failed_backup = root / "incompatible-agent-backup"
        failed = subprocess.run([str(baseline), "recovery", "node", "backup",
                                 "-config", str(root / f"{a}.json"), "-artifact", str(failed_backup)],
                                capture_output=True, timeout=30)
        assert failed.returncode != 0 and not failed_backup.exists(), failed
        assert digest(journal) == journal_hash
        print(label + "_OLD_AGENT_BACKUP_REFUSAL_PASS", flush=True)
        activation_refusal(a)
    start(a, "agent", binary)
    recovered = observed(a,binary)
    assert recovered["pid"] != selected["pid"]
    probe(a, "migration-compatible-recovered")
    for id, (result,row) in saved.items():
        assert job(id) == result and local(a,id) == row
    assert observed(b,baseline)["pid"] == old_b["pid"]
    if lifecycle:
        # Verify the actual older recovery reader against a real native
        # snapshot, then its startup refusal against the same persisted DB.
        archive = root / "lifecycle-controller.zip"
        run(str(binary), "recovery", "backup", "-config", str(root / "controller.json"),
            "-archive", str(archive))
        plan = json.loads(run(str(baseline), "recovery", "plan", "-archive", str(archive)))
        assert plan["state"] == "source_inspected", plan
        assert any(f["scope"] == "writer_preparation_schema" and f["state"] == "unsupported"
                   for f in plan["report"]["findings"]), plan
        stop("controller")
        query = """SELECT row_to_json(j)::text FROM jobs j ORDER BY id"""
        original = lifecycle_db(query)
        rejected = subprocess.run([str(baseline), "controller", "-config", str(root / "controller.json")],
                                  capture_output=True, timeout=15)
        assert rejected.returncode != 0 and b"unsupported Controller schema" in (
            rejected.stdout + rejected.stderr), rejected
        assert lifecycle_db("SELECT schema_version FROM controller_identity") == "3"
        assert lifecycle_db(query) == original
        assert not controller_socket.exists()
        activation_refusal("controller")
        assert lifecycle_db(query) == original
        start("controller", "controller", binary)
        wait("explicit compatible Controller recovery", lambda: inventory(a))
        probe(b, "lifecycle-compatible-controller-recovered")
        for id, (result, row) in saved.items():
            assert job(id) == result and local(a, id) == row
        assert observed(b, baseline)["pid"] == old_b["pid"]
        assert observed(a, binary)["pid"] == recovered["pid"]
        print(label + "_OLD_CONTROLLER_STORAGE_AND_PLAN_REFUSAL_PASS schema=3; compatible recovery preserved jobs and both Agents", flush=True)
    for n in NODES:
        stop(n)
    stop("controller")
    print(label + "_ACTUAL_PREDECESSOR_PROCESS_PASS",flush=True)


def qualify_path_processes(life, binary, baseline, controller_socket, config, start, stop,
                           inventory, wait, controller_config):
    """Actual binary process acceptance, using the existing private PG/PKI fixture.

    This does not replace or restart any installed lab service. Only fixture
    children and loopback sockets are affected; use no shared DB or credentials.
    """
    for name in ("iperf3", "ss"):
        if shutil.which(name) is None:
            raise RuntimeError(f"native fixture requires existing {name}")
    root = life.root
    a, b = NODES
    used_ports = set()

    def fresh_port(address):
        while True:
            with socket.socket() as sock:
                sock.bind((address, 0))
                port = sock.getsockname()[1]
            if port not in used_ports:
                used_ports.add(port)
                return port

    def direction(sender, receiver, name, protocol="udp", seconds=2, payload=1000, streams=1):
        addr = {a:"127.0.0.1", b:"127.0.0.2"}
        result = {"direction": name,
                  "sender": {"node":sender, "address":addr[sender], "interface":"lo"},
                  "receiver": {"node":receiver, "address":addr[receiver], "interface":"lo"},
                  "port":fresh_port(addr[receiver]),"protocol":protocol,
                  "duration_seconds":seconds,"streams":streams,"bitrate":1000000}
        if payload is not None:
            result["payload_bytes"] = payload
        return result

    def workload(name, *directions, window=35):
        return {"id":name,"plan_id":"process-path","revision":1,
                "window_seconds":window,"directions":list(directions)}

    def submit(spec):
        out=request(controller_socket,"/v1/path-runs","POST",spec,202)
        assert out["id"] == spec["id"]

    def read(spec):
        return request(controller_socket,"/v1/path-runs/"+spec["id"])

    def op_id(spec,d,role):
        return "path-"+sha((spec["id"]+":"+d["direction"]+":"+role).encode())

    def local(node, spec, d, role):
        path=root/f"{node}.db"
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=1)) as db:
            row=db.execute("SELECT state,receipt,sent FROM operations WHERE id=?",
                           ("remote:"+op_id(spec,d,role),)).fetchone()
            return row

    def native_children(node, d):
        # Inspect only descendants of the fixture process. Pdeathsig is
        # established by the actual Agent runner, not the test supervisor.
        p=life.children[node]
        if p.poll() is not None:
            raise RuntimeError(f"{node} fixture Agent unexpectedly exited")
        children=set()
        for task in Path(f"/proc/{p.pid}/task").iterdir():
            try:
                children.update(int(n) for n in (task/"children").read_text().split())
            except FileNotFoundError:
                pass
        result=[]
        for pid in children:
            try:
                args=Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
                if Path(os.fsdecode(args[0])).name=="iperf3" and b"-p" in args:
                    if args[args.index(b"-p")+1] == str(d["port"]).encode():
                        identity=Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()[19]
                        result.append((pid,identity))
            except (FileNotFoundError, ProcessLookupError, IndexError):
                pass
        return result

    def listener_absent(d):
        # A connect would consume one-off receiver state; query only
        # the native listener table, not an active test connection.
        return not run("ss","-H","-lnt","sport","=",":"+str(d["port"])).strip()

    def terminal(spec):
        def done():
            v=read(spec)
            return v if all(c["state"] in ("verified","rejected","uncertain") for c in v["children"]) else None
        return wait("terminal "+spec["id"],done,45)

    def verify_complete(spec,result):
        assert result["state"]=="complete", result["directions"]
        reports={}
        for child in result["children"]:
            command=child["command"]
            task=command["path_workload"]
            receipt=child["receipt"]["path_result"]
            raw=base64.b64decode(receipt["report"],validate=True)
            assert receipt["outcome"]=="completed" and receipt["cleanup"]=="reaped"
            assert sha(raw)==receipt["report_sha256"]
            native=receipt["native"]
            assert native["executor"]=="iperf3"
            before,after=native["interface_before"],native["interface_after"]
            assert before["name"]==after["name"]=="lo" and before["ifindex"]==after["ifindex"]
            assert before["mtu_bytes"]==after["mtu_bytes"]>0
            reports[(task["direction"]["direction"],task["role"])]=receipt
        result_summary=[]
        for selected, got in zip(spec["directions"],result["directions"]):
            name=selected["direction"]
            recv=got["receiver"]
            assert got["state"]=="observed" and recv["Bytes"]>0 and recv["GoodputBPS"]>0
            receiver=reports[(name,"receiver")]
            sender=reports[(name,"sender")]
            assert receiver["process"]==sender["receiver_process"]
            assert recv["ReportSHA256"]==receiver["report_sha256"]
            assert listener_absent(selected)
            result_summary.append({"direction":name,"bytes":recv["Bytes"],"goodput_bps":recv["GoodputBPS"],
                                   "report_sha256":recv["ReportSHA256"],
                                   "local_mtu":receiver["native"]["interface_after"]["mtu_bytes"]})
        print("PATH_PROCESS_RESULT",spec["id"],json.dumps(result_summary),flush=True)

    # A previous actual Agent binary without path capability must still
    # poll normally. Neither child may execute against an unready old peer.
    old=workload("process-path-old-agent",direction(a,b,"a_to_b"))
    submit(old)
    if baseline != binary:
        seen=inventory(b)["last_seen"]
        wait("old Agent independent contact",lambda: inventory(b)["last_seen"]>seen)
        v=read(old)
        assert all(c["state"]=="queued" for c in v["children"]),v
        assert local(b,old,old["directions"][0],"receiver") is None
        assert local(a,old,old["directions"][0],"sender") is None
        prior_pid=life.children[b].pid
        stop(b)
        start(b,"agent",binary)
        assert life.children[b].pid!=prior_pid
        print("PATH_OLD_AGENT_DEFERRED_PASS",flush=True)
    verify_complete(old,terminal(old))

    # Real independent bidirectional native processes. Overlap is measured
    # here only within one Linux host clock, not across unsynchronized nodes.
    pair=workload("process-path-reciprocal",
                  direction(a,b,"a_to_b",seconds=3,payload=1400),
                  direction(b,a,"b_to_a",protocol="tcp",seconds=3,payload=None,streams=2))
    submit(pair)
    def all_roles_running():
        return all(native_children(d[role]["node"],d) for d in pair["directions"] for role in ("sender","receiver"))
    wait("actual four concurrent native roles",all_roles_running)
    seen={node:inventory(node)["last_seen"] for node in NODES}
    wait("independent management under workload",lambda: all(inventory(n)["last_seen"]>seen[n] for n in NODES))
    verify_complete(pair,terminal(pair))

    # Actual Controller stop while both Agent-owned workload processes
    # exist. Retain and compare the exact durable local receipts, including
    # raw native bytes. No replayed traffic is needed after restart.
    offline=workload("process-path-offline",direction(a,b,"a_to_b",seconds=5))
    d=offline["directions"][0]
    submit(offline)
    wait("actual native pair started",lambda:native_children(a,d) and native_children(b,d))
    old_controller=life.children["controller"].pid
    stop("controller")
    def buffered(node,role):
        row=local(node,offline,d,role)
        return row if row and row[0]=="verified" and row[1] and row[2]==0 else None
    before={node:wait("offline native receipt "+node,lambda:buffered(node,role),30)
            for node,role in ((a,"sender"),(b,"receiver"))}
    for node in NODES:
        assert json.loads(before[node][1])["path_result"]["outcome"]=="completed"
        stop(node)
        start(node,"agent",binary)
    start("controller","controller",binary)
    assert life.children["controller"].pid!=old_controller
    wait("current fixture Controller",lambda:controller_socket.exists())
    recovered=terminal(offline)
    verify_complete(offline,recovered)
    for child in recovered["children"]:
        node=child["command"]["node"]
        assert child["receipt"]==json.loads(before[node][1])
        role=child["command"]["path_workload"]["role"]
        row=wait("exact native receipt acknowledged",lambda: local(node,offline,d,role) if (local(node,offline,d,role) or ("",None,0))[2]==1 else None)
        assert row[1]==before[node][1]
    submit(offline)
    assert read(offline)["children"]==recovered["children"]
    print("PATH_PROCESS_PARTITION_RESTART_PASS exact offline native receipts and replay",flush=True)

    # Prepare a receiver while the sender is intentionally offline. Kill
    # only the exact fixture Agent process. The actual native receiver
    # must relinquish its listener; startup reconciles the pending
    # operation as uncertain, never silently runs it a second time.
    stop(a)
    interrupted=workload("process-path-receiver-crash",direction(a,b,"a_to_b",protocol="tcp",payload=None))
    d=interrupted["directions"][0]
    submit(interrupted)
    children=wait("owned native listener",lambda:native_children(b,d) if not listener_absent(d) else None)
    assert len(children)==1
    assert local(b,interrupted,d,"receiver")[0]=="pending"
    proc=life.children[b]
    pid=proc.pid
    proc.kill()
    assert proc.wait(timeout=15)==-signal.SIGKILL
    del life.children[b]
    wait("owned receiver listener released",lambda:listener_absent(d))
    child_pid,child_identity=children[0]
    def child_gone():
        try:
            fields=Path(f"/proc/{child_pid}/stat").read_text().rsplit(")",1)[1].split()
            return fields[19]!=child_identity or fields[0]=="Z"
        except FileNotFoundError:
            return True
    wait("owned native child no longer running",child_gone)
    start(b,"agent",binary)
    assert life.children[b].pid!=pid
    def uncertain():
        c=next(c for c in read(interrupted)["children"] if c["command"]["node"]==b)
        return c if c["state"]=="uncertain" else None
    uncertain_child=wait("interrupted receiver reconciled",uncertain)
    assert not uncertain_child["receipt"].get("path_result")
    start(a,"agent",binary)
    interrupted_result=terminal(interrupted)
    assert interrupted_result["state"]=="partial"
    assert not interrupted_result["directions"][0].get("receiver")
    assert listener_absent(d)
    assert next(c for c in interrupted_result["children"] if c["command"]["node"]==a)["state"]=="rejected"
    print("PATH_PROCESS_AGENT_CRASH_PASS",json.dumps({"agent_pid":pid,"receiver_pid":child_pid,"listener_released":True,"no_repeat":True}),flush=True)

    # Exercise the native tool's intrinsic UDP datagram boundary. The
    # workload contract permits the request; an unsupported size is a
    # native failure, not a product-imposed cap or a successful result.
    too_large=workload("process-path-native-size",direction(a,b,"a_to_b",payload=65508))
    d=too_large["directions"][0]
    submit(too_large)
    def sender_terminal():
        c=next(c for c in read(too_large)["children"] if c["command"]["node"]==a)
        return c if c.get("receipt") else None
    failure=wait("native oversized datagram rejected",sender_terminal)
    assert failure["receipt"]["path_result"]["outcome"]!="completed",failure
    request(controller_socket,"/v1/path-runs/"+too_large["id"]+"/cancel","POST")
    v=terminal(too_large)
    assert v["state"]=="partial" and not v["directions"][0].get("receiver")
    assert listener_absent(d)
    print("PATH_PROCESS_NATIVE_SIZE_PASS native unsupported UDP payload retained without a fabricated result",flush=True)
    for node in NODES:
        stop(node)
    stop("controller")
    print("PATH_PROCESS_ACCEPTANCE_PASS",flush=True)


def main():
    if not __debug__:
        raise RuntimeError("fixture requires Python assertions enabled")
    if os.geteuid() == 0:
        raise RuntimeError("run as an unprivileged worker, not root")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upgrade-from", type=Path,
                        help="previously verified baseline executable for ordinary mixed-version process qualification")
    parser.add_argument("--baseline-sha256", help="independently verified SHA256 of the selected baseline")
    parser.add_argument("--candidate-from", type=Path,
                        help="selected packaged executable built from the fixture's exact source revision")
    parser.add_argument("--candidate-sha256", help="independently verified SHA256 of the selected candidate")
    parser.add_argument("--path-only",action="store_true",help="qualify actual coordinated native workload processes in the private fixture")
    parser.add_argument("--artifact-lifecycle", action="store_true", help="qualify private artifact staging and independent compatible process update/rollback")
    parser.add_argument("--incompatible-rollback-only", action="store_true",
                        help="qualify refusal of the actual pre-typed-state baseline and explicit known-good recovery")
    parser.add_argument("--enrollment-only", action="store_true",
                        help="qualify existing local-only Agent and fresh sibling manual enrollment, exact registration retry and offline replay")
    parser.add_argument("--remote-update-only", action="store_true", help="qualify authenticated update, real independent worker and fixture-manager restart")
    parser.add_argument("--migration-only", action="store_true",
                        help="qualify actual predecessor Agent migration negotiation and Journal compatibility")
    parser.add_argument("--lifecycle-compatibility-only", action="store_true",
                        help="qualify actual pre-lifecycle Agent/Controller refusal and compatible recovery")
    parser.add_argument("--first-install-only", action="store_true",
                        help="qualify exact preview, prepare, durable worker, first activation and enrollment in the private process fixture")
    args = parser.parse_args()
    if args.lifecycle_compatibility_only and (args.upgrade_from is None or args.path_only
            or args.artifact_lifecycle or args.enrollment_only or args.remote_update_only
            or args.incompatible_rollback_only or args.migration_only or args.first_install_only):
        parser.error("--lifecycle-compatibility-only needs an exact pre-lifecycle baseline and is separate")
    if args.first_install_only and (args.upgrade_from is not None or args.path_only or args.artifact_lifecycle
            or args.incompatible_rollback_only or args.enrollment_only or args.remote_update_only or args.migration_only):
        parser.error("--first-install-only is a separate current-candidate process qualification")
    if args.migration_only and (args.upgrade_from is None or args.path_only or args.artifact_lifecycle or args.enrollment_only or args.remote_update_only or args.incompatible_rollback_only):
        parser.error("--migration-only needs an exact baseline and is a separate process qualification")
    if args.remote_update_only and (args.path_only or args.artifact_lifecycle or args.enrollment_only):
        parser.error("--remote-update-only is separate from path, artifact and enrollment fixtures")
    if args.enrollment_only and (args.upgrade_from is not None or args.path_only or args.artifact_lifecycle or args.incompatible_rollback_only):
        parser.error("--enrollment-only is an independent current-candidate process qualification")
    if args.incompatible_rollback_only and not args.artifact_lifecycle:
        parser.error("--incompatible-rollback-only requires --artifact-lifecycle")
    if (args.upgrade_from is None) != (args.baseline_sha256 is None):
        parser.error("--upgrade-from and --baseline-sha256 must be supplied together")
    if args.upgrade_from is not None:
        if (not args.upgrade_from.is_absolute() or not args.upgrade_from.is_file()
                or len(args.baseline_sha256) != 64
                or any(c not in "0123456789abcdef" for c in args.baseline_sha256)):
            parser.error("select an absolute regular baseline executable and its lowercase SHA256")
    if (args.candidate_from is None) != (args.candidate_sha256 is None):
        parser.error("--candidate-from and --candidate-sha256 must be supplied together")
    if args.candidate_from is not None and (
            not args.candidate_from.is_absolute() or not args.candidate_from.is_file()
            or len(args.candidate_sha256) != 64
            or any(c not in "0123456789abcdef" for c in args.candidate_sha256)):
        parser.error("select an absolute regular candidate executable and its lowercase SHA256")
    if args.artifact_lifecycle and (args.upgrade_from is None or args.path_only):
        parser.error("--artifact-lifecycle needs an exact baseline and is separate from --path-only")
    life = Lifetime(None)
    signal.signal(signal.SIGTERM, life.interrupt)
    signal.signal(signal.SIGINT, life.interrupt)
    life.root = Path(tempfile.mkdtemp(prefix="nodrix-process-", dir="/tmp"))
    try:
        print(f"FIXTURE_ROOT {life.root}", flush=True)
        life.check()
        fixture(life, args.upgrade_from, args.baseline_sha256,args.path_only,args.artifact_lifecycle,args.incompatible_rollback_only,args.enrollment_only,args.remote_update_only,args.migration_only, candidate_from=args.candidate_from, candidate_sha256=args.candidate_sha256, first_install_only=args.first_install_only, lifecycle_only=args.lifecycle_compatibility_only)
    except FixtureInterrupted as exc:
        print(str(exc), file=sys.stderr, flush=True)
    finally:
        life.close()
    if life.interrupted is not None:
        return 128 + life.interrupted
    if args.first_install_only:
        print("PASS: actual first-install preparation, independent worker and enrollment; fixture manager, Agent readiness denial preserved")
    elif args.lifecycle_compatibility_only:
        print("PASS: actual pre-lifecycle Agent/Controller compatibility, refusal and explicit recovery")
    elif args.migration_only:
        print("PASS: actual predecessor Agent deferral and compatible Journal recovery")
    elif args.remote_update_only:
        print("PASS: actual authenticated update, independent fixture-manager activation and offline local resolution; denied readiness remains unverified")
    elif args.enrollment_only:
        print("PASS: actual existing Agent manual enrollment and exact offline replay")
    elif args.incompatible_rollback_only:
        print("PASS: incompatible rollback refused, explicit compatible process recovery")
    elif args.artifact_lifecycle:
        print("PASS: verified private artifact preparation and actual independently selected Controller/Agent process upgrade and compatible rollback", flush=True)
    elif args.path_only:
        print("PASS: actual coordinated path Controller/Agent process acceptance; private PG + SQLite + mTLS + native iperf3",flush=True)
    elif args.upgrade_from is None:
        print("PASS: actual Controller/Agent processes; private PG + SQLite + mTLS; "
              "native history, offline spool and exact recovery", flush=True)
    else:
        print("PASS: mixed-version ordinary Controller/Agent process upgrade and rollback; "
              "private PG + SQLite + mTLS; exact pending delivery and preserved history", flush=True)
    print("FIXTURE_COMPLETE", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
