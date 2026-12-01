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


def wait_for(description, fn, seconds=25):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            value = fn()
            if value:
                return value
        except (OSError, http.client.HTTPException, sqlite3.OperationalError) as exc:
            last = type(exc).__name__
        time.sleep(.1)
    raise RuntimeError(f"{description} did not converge; last transient={last}")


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


def fixture(root):
    if os.geteuid() == 0:
        raise RuntimeError("run as an unprivileged worker, not root")
    binary = root / "nodrix"
    run("go", "build", "-o", str(binary), "./cmd/nodrix")
    pg = Path(run("pg_config", "--bindir").decode().strip())
    data = root / "pg"
    pg_socket = root / "pgsock"
    pg_socket.mkdir(mode=0o700)
    # The temporary cluster is Unix-socket-only, inside a 0700 directory.
    # Local trust is confined to the fixture owner; the application role
    # is not a PostgreSQL superuser. No shared PostgreSQL instance is used.
    run(str(pg / "initdb"), "-D", str(data), "-U", "fixture_admin",
        "--auth-local=trust", "--auth-host=reject", "--no-locale", "--encoding=UTF8")
    procs = {}
    try:
        run(str(pg / "pg_ctl"), "-D", str(data), "-l", str(root / "pg.log"),
            "-o", f"-h '' -p 5432 -k {pg_socket}", "-w", "start")
        admin = [str(pg / "psql"), "-X", "-v", "ON_ERROR_STOP=1",
                 "-h", str(pg_socket), "-p", "5432", "-U", "fixture_admin", "-d", "postgres"]
        run(*admin, "-c", "CREATE ROLE fixture_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE")
        run(*admin, "-c", "CREATE DATABASE nodrix_process_fixture OWNER fixture_app")
        ca = root / "ca.pem"
        run("openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1",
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
            run("openssl", "req", "-new", "-newkey", "ed25519", "-nodes",
                "-subj", f"/CN={name}", "-keyout", str(key), "-out", str(csr))
            run("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca),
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
            with (root / f"{name}.log").open("ab") as log:
                procs[name] = subprocess.Popen(
                    [str(binary), mode, "-config", str(root / f"{name}.json")],
                    stdout=log, stderr=log)

        def stop(name):
            p = procs[name]
            if p.poll() is not None:
                raise RuntimeError(f"{name} exited unexpectedly: {p.returncode}")
            p.terminate()
            if p.wait(timeout=15) != 0:
                raise RuntimeError(f"{name} did not exit cleanly")
            del procs[name]

        def inventory(node):
            return request(controller_socket, f"/v1/nodes/{node}/inventory")

        def history(node, **params):
            rows = []
            query = {"resource": "node:resources", "limit": 16,
                     "until": dt.datetime.now(dt.timezone.utc).isoformat(), **params}
            while True:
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
        wait_for("Controller socket", lambda: controller_socket.exists())
        for node in NODES:
            join = secrets.token_urlsafe(32)
            join_path = root / f"{node}.join"
            join_path.write_text(join)
            registration = {"node": node,
                            "certificate_sha256": sha(run("openssl", "x509", "-in",
                                                           certs[node]["cert"], "-outform", "DER")),
                            "join_sha256": sha(join.encode()),
                            "expires_at": (dt.datetime.now(dt.timezone.utc) +
                                           dt.timedelta(minutes=20)).isoformat()}
            wait_for("register " + node, lambda: request(controller_socket,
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
            wait_for("enrollment " + node, ready)
            wait_for("native history " + node, lambda: len(history(node)) >= 5)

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

        load_phase("baseline")
        before = {node: history(node) for node in NODES}
        for node in NODES:
            validate_rows(node, before[node])
        stop("controller")
        offline = {}
        for node in NODES:
            def queued():
                state = spool(node)
                return state if len(state[3]) >= 5 else None
            offline[node] = wait_for("offline spool " + node, queued)
            assert offline[node][2] == 0
            # Reachable local control plane, without weakening local grants.
            request(root / f"{node}.sock", "/v1/resources?key=node:resources", expected=403)
        stop(NODES[0])
        stopped = spool(NODES[0])
        assert stopped[0] == offline[NODES[0]][0]
        start(NODES[0], "agent")
        wait_for("agent restart preserved spool", lambda: spool(NODES[0])[1] > stopped[1])
        again = spool(NODES[0])
        assert again[0] == stopped[0] and again[2] == 0
        assert all(again[3].get(seq) == digest for seq, digest in stopped[3].items())
        # Preserve every sampled pending payload in the final pre-reconnect
        # snapshots, including the continued collection after Agent restart.
        offline = {node: spool(node) for node in NODES}
        assert all(state[2] == 0 and state[3] for state in offline.values())
        start("controller", "controller")
        for node in NODES:
            stream, last, dropped, queued = offline[node]
            def delivered():
                rows = history(node, stream=stream)
                got = {r["sequence"]: r["payload_sha256"] for r in rows}
                if all(got.get(seq) == digest for seq, digest in queued.items()):
                    return rows
            recovered = wait_for("exact offline delivery " + node, delivered)
            def reported():
                streams = request(controller_socket, f"/v1/nodes/{node}/telemetry/streams")["streams"]
                return next((s for s in streams if s["stream"] == stream
                             and s["accepted_sequence"] >= max(queued)), None)
            match = wait_for("stream status " + node, reported)
            assert validate_rows(node, recovered) == len(recovered)
            original = {(r["stream"], r["sequence"]): r for r in before[node]}
            after = {(r["stream"], r["sequence"]): r for r in recovered}
            assert all(after.get(k) == v for k, v in original.items())
            assert match["accepted_sequence"] >= max(queued) and match["dropped"] == 0
            def acquisition_series(rows):
                return {json.loads(base64.b64decode(r["payload_base64"]))["counter_series"]
                        for r in rows}
            old_series, new_series = acquisition_series(before[node]), acquisition_series(recovered)
            assert len(old_series) == 1 and old_series <= new_series
            assert len(new_series) == (2 if node == NODES[0] else 1)
            print("recovered", node, json.dumps({"offline_samples": len(queued),
                   "retained_samples": len(recovered), "dropped": match["dropped"],
                   "first_receipts_unchanged": len(original),
                   "acquisition_series": len(new_series)}), flush=True)
        load_phase("post_recovery")
        for name in NODES:
            stop(name)
        stop("controller")
        print("PASS: actual Controller/Agent processes; private PG + SQLite + mTLS; "
              "native history, offline spool and exact recovery", flush=True)
    except BaseException as exc:
        # All logs belong to this disposable fixture. Preserve nonsecret
        # diagnostic stages and the failing command's stderr on failure.
        if isinstance(exc, subprocess.CalledProcessError):
            print("fixture subprocess:", exc.stderr.decode(errors="replace")[-4000:], file=sys.stderr)
        for name in ("controller", *NODES):
            log = root / f"{name}.log"
            if log.exists():
                print(f"{name} log tail:", log.read_text(errors="replace")[-4000:], file=sys.stderr)
        raise
    finally:
        for name, p in list(procs.items()):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
        pg_status = subprocess.run([str(pg / "pg_ctl"), "-D", str(data), "status"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   timeout=15)
        if pg_status.returncode == 0:
            run(str(pg / "pg_ctl"), "-D", str(data), "-m", "fast", "-w", "stop")
        elif pg_status.returncode != 3:
            raise RuntimeError(f"temporary PostgreSQL state uncertain: {pg_status.returncode}")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("fixture requires Python assertions enabled")
    with tempfile.TemporaryDirectory(prefix="nodrix-process-", dir="/tmp") as folder:
        fixture(Path(folder))
