#!/usr/bin/env python3
"""Opt-in, unprivileged process acceptance. All endpoints and data are disposable."""
import base64
import concurrent.futures
from contextlib import closing
import datetime as dt
import hashlib
import http.client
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
import time
from urllib.parse import urlencode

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

    def start_postgres(self, pg, data, pg_socket):
        self.check()
        self.pg_ctl = pg / "pg_ctl"
        # Foreground postmaster is an exact owned child, not an indirectly
        # launched daemon whose identity/startup might be uncertain.
        with (self.root / "pg.log").open("ab") as log:
            self.postgres = subprocess.Popen(
                [str(pg / "postgres"), "-D", str(data), "-h", "",
                 "-p", "5432", "-k", str(pg_socket)], stdout=log, stderr=log)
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
                data = self.root / "pg"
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


def fixture(life):
    root = life.root

    def checked_run(*args, **kw):
        life.check()
        result = run(*args, **kw)
        life.check()
        return result

    def wait(description, fn, seconds=25):
        return wait_for(description, fn, seconds, check=life.check)

    binary = root / "nodrix"
    checked_run("go", "build", "-o", str(binary), "./cmd/nodrix")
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

        def start(name, mode):
            life.start(name, [str(binary), mode, "-config", str(root / f"{name}.json")])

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

        config("controller", controller_config)
        start("controller", "controller")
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
            wait("register " + node, lambda: request(controller_socket,
                     "/v1/nodes/register", "POST", registration, 201))
            config(node, {"node": node, "epoch": EPOCH,
                          "journal": str(root / f"{node}.db"),
                          "socket": str(root / f"{node}.sock"),
                          "controller_url": f"https://127.0.0.1:{port}",
                          "tls": certs[node], "join_file": str(join_path),
                          "request_bytes": 1048576, "request_timeout": "2s",
                          "poll_interval": "100ms", "effect_timeout": "2s", "parallelism": 1,
                          "telemetry": {"sample_delay": "100ms", "sample_timeout": "1s",
                                        "buffer_bytes": 16777216, "stl_links": False,
                                        "node_resources": {"filesystem_paths": [str(root)]}}})
            start(node, "agent")
        for node in NODES:
            def ready():
                inv = inventory(node)
                return inv["enrolled"] and inv["last_seen"] and inv["configured_adapters"] == []
            wait("enrollment " + node, ready)
            wait("native history " + node, lambda: len(history(node)) >= 5)

        life.ready_record()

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

        def remote_get(node, route, expected):
            context = ssl.create_default_context(cafile=str(ca))
            if node:
                context.load_cert_chain(certs[node]["cert"], certs[node]["key"])
            conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=2, context=context)
            try:
                conn.request("GET", route)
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
            def delivered():
                rows = history(node, stream=stream)
                got = {r["sequence"]: r["payload_sha256"] for r in rows}
                if all(got.get(seq) == digest for seq, digest in queued.items()):
                    return rows
            recovered = wait("exact offline delivery " + node, delivered)
            def reported():
                streams = request(controller_socket, f"/v1/nodes/{node}/telemetry/streams")["streams"]
                return next((s for s in streams if s["stream"] == stream
                             and s["accepted_sequence"] >= max(queued)), None)
            match = wait("stream status " + node, reported)
            assert validate_rows(node, recovered) == len(recovered)
            original = {(r["stream"], r["sequence"]): r for r in before[node]}
            after = {(r["stream"], r["sequence"]): r for r in recovered}
            assert all(after.get(k) == v for k, v in original.items())
            assert match["accepted_sequence"] >= max(queued) and match["dropped"] == 0
            # These exact publications were queued while the Controller
            # was stopped. A nonempty captured anchor predates the new
            # Controller process; the original receipt is admitted there.
            delayed_rows[node] = next(r for r in recovered if r["sequence"] in queued
                                      and json.loads(base64.b64decode(r["payload_base64"])).get("source_anchor"))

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

            wait("exact offline acknowledgement " + node, acknowledged)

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


def main():
    if not __debug__:
        raise RuntimeError("fixture requires Python assertions enabled")
    if os.geteuid() == 0:
        raise RuntimeError("run as an unprivileged worker, not root")
    life = Lifetime(None)
    signal.signal(signal.SIGTERM, life.interrupt)
    signal.signal(signal.SIGINT, life.interrupt)
    life.root = Path(tempfile.mkdtemp(prefix="nodrix-process-", dir="/tmp"))
    try:
        print(f"FIXTURE_ROOT {life.root}", flush=True)
        life.check()
        fixture(life)
    except FixtureInterrupted as exc:
        print(str(exc), file=sys.stderr, flush=True)
    finally:
        life.close()
    if life.interrupted is not None:
        return 128 + life.interrupted
    print("PASS: actual Controller/Agent processes; private PG + SQLite + mTLS; "
          "native history, offline spool and exact recovery", flush=True)
    print("FIXTURE_COMPLETE", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
