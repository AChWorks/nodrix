#!/usr/bin/env python3
"""Opt-in lifecycle checks; run from the repository root as the fixture owner."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

FIXTURE = Path(__file__).with_name("installed-process.py").resolve()
SPEC = importlib.util.spec_from_file_location("installed_process", FIXTURE)
fixture = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fixture)


def process_identity(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    except FileNotFoundError:
        return None


def read_log(log):
    # pread does not move the shared file offset used by the child writer.
    return os.pread(log.fileno(), os.fstat(log.fileno()).st_size, 0).decode(errors="replace")


class AuthenticatedRuntimeTests(unittest.TestCase):
    def setUp(self):
        # Use independently observed real local process identity, without
        # starting or signaling any process in this predicate regression.
        self.child = Mock(spec=subprocess.Popen)
        self.child.pid = os.getpid()
        self.child.poll.return_value = None
        with Path("/proc/self/exe").open("rb") as executable:
            self.artifact = {"bytes": os.fstat(executable.fileno()).st_size,
                             "sha256": hashlib.file_digest(executable, "sha256").hexdigest()}
        self.frontier = "2026-01-01T00:00:00.1Z"
        received = "2026-01-01T00:00:00.2Z"
        self.inv = {"enrolled": True, "revoked": False, "last_seen": received,
                    "last_runtime": {"received_at": received, "management_path": 0,
                                     "identity": {"pid": self.child.pid,
                                                  "start_ticks": process_identity(self.child.pid),
                                                  "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                                                  "artifact": dict(self.artifact)}}}

    def test_fresh_exact_process_is_accepted(self):
        self.assertIs(fixture.authenticated_runtime(self.inv, self.child, self.artifact,
                                                   after=self.frontier), self.inv)

    def test_predecessor_contact_does_not_prove_reconnect(self):
        # This timestamp advances past the old process's stopped frontier.
        # The old predicate would succeed even though the report is from
        # the original PID, or from an earlier incarnation of the same PID.
        self.assertGreater(self.inv["last_seen"], self.frontier)
        ident = self.inv["last_runtime"]["identity"]
        original = dict(ident)
        for changed in ({"pid": self.child.pid + 1}, {"start_ticks": "0"}, {"boot_id": "old-boot"}):
            with self.subTest(changed=changed):
                ident.update(original, **changed)
                self.assertIsNone(fixture.authenticated_runtime(self.inv, self.child, self.artifact,
                                                                after=self.frontier))

    def test_missing_stale_or_unauthenticated_observation_is_rejected(self):
        self.assertIsNone(fixture.authenticated_runtime(self.inv, self.child, self.artifact,
                                                        after=self.inv["last_seen"]))
        for changed in ({"last_seen": self.frontier}, {"last_runtime": None},
                        {"enrolled": False}, {"revoked": True}):
            with self.subTest(changed=changed):
                inv = dict(self.inv, **changed)
                self.assertIsNone(fixture.authenticated_runtime(inv, self.child, self.artifact,
                                                                after=self.frontier))

    def test_report_cannot_substitute_for_independent_artifact_evidence(self):
        wrong = dict(self.artifact, sha256="0" * 64)
        self.inv["last_runtime"]["identity"]["artifact"] = wrong
        with self.assertRaisesRegex(AssertionError, "authenticated runtime artifact mismatch"):
            fixture.authenticated_runtime(self.inv, self.child, wrong, after=self.frontier)

    def test_exited_process_cannot_be_accepted(self):
        self.child.poll.return_value = 1
        self.child.returncode = 1
        with self.assertRaisesRegex(RuntimeError, "exited unexpectedly"):
            fixture.authenticated_runtime(self.inv, self.child, self.artifact, after=self.frontier)


class LifecycleTests(unittest.TestCase):
    def test_candidate_digest_mismatch_before_execution(self):
        with tempfile.TemporaryDirectory(prefix="nodrix-candidate-input-") as selected:
            artifact = Path(selected) / "candidate"
            original = b"selected fixture candidate"
            artifact.write_bytes(original)
            root = Path(tempfile.mkdtemp(prefix="nodrix-process-candidate-", dir="/tmp"))
            life = fixture.Lifetime(root)
            try:
                with patch.object(fixture, "run", side_effect=AssertionError("unexpected execution")) as run:
                    with self.assertRaisesRegex(RuntimeError, "candidate executable digest mismatch"):
                        fixture.fixture(life, candidate_from=artifact, candidate_sha256=fixture.sha(b"different"))
                    run.assert_not_called()
                self.assertEqual(life.children, {})
                self.assertIsNone(life.postgres)
                self.assertEqual(artifact.read_bytes(), original)
            finally:
                life.close()
            self.assertFalse(root.exists())

    def test_candidate_revision_mismatch_before_execution(self):
        with tempfile.TemporaryDirectory(prefix="nodrix-candidate-input-") as selected:
            artifact = Path(selected) / "candidate"
            artifact.write_bytes(b"selected candidate fixture bytes")
            root = Path(tempfile.mkdtemp(prefix="nodrix-process-candidate-", dir="/tmp"))
            life = fixture.Lifetime(root)
            try:
                def metadata_only(*args, **kwargs):
                    if args == ("git", "rev-parse", "HEAD"):
                        return b"expected-revision"
                    if args == ("git", "status", "--porcelain"):
                        return b""
                    if args == ("go", "version", "-m", "-json", str(root / "nodrix")):
                        return json.dumps({"Settings": [
                            {"Key": "vcs.revision", "Value": "other-revision"},
                            {"Key": "vcs.modified", "Value": "false"},
                        ]}).encode()
                    raise AssertionError(f"unexpected execution: {args}")
                with patch.object(fixture, "run", side_effect=metadata_only):
                    with self.assertRaisesRegex(RuntimeError, "differs from clean fixture revision"):
                        fixture.fixture(life, candidate_from=artifact,
                                        candidate_sha256=fixture.sha(artifact.read_bytes()))
                self.assertEqual(life.children, {})
                self.assertIsNone(life.postgres)
            finally:
                life.close()
            self.assertFalse(root.exists())

    def test_supervisor_sigterm(self):
        # Send a signal to the supervisor only, not the process group or an
        # external service manager. It must own shutdown of its actual children.
        with tempfile.TemporaryFile(mode="w+") as log:
            p = subprocess.Popen([sys.executable, "-u", str(FIXTURE)],
                                 stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 220
                ready = None
                output = ""
                while time.monotonic() < deadline and p.poll() is None:
                    output = read_log(log)
                    for line in output.splitlines(keepends=True):
                        if line.startswith("FIXTURE_READY ") and line.endswith("\n"):
                            ready = json.loads(line.split(" ", 1)[1])
                            break
                    if ready:
                        break
                    time.sleep(.05)
                self.assertIsNotNone(ready, output)
                root = Path(ready["root"])
                self.assertTrue(root.is_dir())
                self.assertEqual(set(ready["pids"]), {"controller", *fixture.NODES, "postgres"})
                identities = {name: (pid, process_identity(pid))
                              for name, pid in ready["pids"].items()}
                self.assertTrue(all(identity is not None for _, identity in identities.values()))
                p.send_signal(signal.SIGTERM)
                self.assertEqual(p.wait(timeout=125), 128 + signal.SIGTERM)
                output = read_log(log)
                for name, (pid, identity) in identities.items():
                    self.assertNotEqual(process_identity(pid), identity, name)
                    marker = (f"FIXTURE_POSTGRES_STOPPED pid={pid} status=3" if name == "postgres"
                              else f"FIXTURE_REAPED {name} pid={pid} exit=")
                    self.assertIn(marker, output)
                self.assertIn(f"FIXTURE_REMOVED {root}", output)
                self.assertFalse(root.exists())
                self.assertNotIn("FIXTURE_COMPLETE", output)
                print(output, end="", flush=True)
            finally:
                if p.poll() is None:
                    p.terminate()
                    # Do not force-kill the supervisor or remove its state on
                    # timeout: report its private recovery locator instead.
                    try:
                        p.wait(timeout=125)
                    except subprocess.TimeoutExpired:
                        print(read_log(log), file=sys.stderr)
                        raise

    def test_uncertain_postgres_status_retains_real_cluster(self):
        # A real disposable cluster is stopped, then only its status
        # verification is fault-injected. No other process/database is used.
        root = Path(tempfile.mkdtemp(prefix="nodrix-process-status-", dir="/tmp"))
        life = fixture.Lifetime(root)
        real_run = subprocess.run
        try:
            pg = Path(fixture.run("pg_config", "--bindir").decode().strip())
            data = root / "pg"
            sock = root / "pgsock"
            sock.mkdir()
            fixture.run(str(pg / "initdb"), "-D", str(data), "-U", "fixture_admin",
                        "--auth-local=trust", "--auth-host=reject", "--no-locale", "--encoding=UTF8")
            life.start_postgres(pg, data, sock)
            fixture.wait_for("private PostgreSQL readiness", lambda: real_run(
                [str(pg / "pg_isready"), "-h", str(sock), "-p", "5432",
                 "-U", "fixture_admin", "-d", "postgres"],
                capture_output=True, timeout=3).returncode == 0)
            pid = life.postgres.pid
            identity = process_identity(pid)
            self.assertIsNotNone(identity)

            with patch.object(fixture.subprocess, "run", return_value=subprocess.CompletedProcess(
                    [str(life.pg_ctl), "-D", str(data), "status"], 4)) as status:
                with self.assertRaisesRegex(RuntimeError, "FIXTURE_RETAINED .*status=4"):
                    life.close()
                status.assert_called_once_with([str(life.pg_ctl), "-D", str(data), "status"],
                                               capture_output=True, timeout=15)
            self.assertTrue(root.is_dir())
            self.assertTrue((data / "PG_VERSION").is_file())
            self.assertTrue((root / "pg.log").is_file())
            self.assertEqual(life.postgres.returncode, 0)
            self.assertNotEqual(process_identity(pid), identity)
            # Independent real status readback; only then may this test remove
            # the exact retained fixture directory.
            confirmed = real_run([str(life.pg_ctl), "-D", str(data), "status"],
                                 capture_output=True, timeout=15)
            self.assertEqual(confirmed.returncode, 3)
            self.assertFalse((data / "postmaster.pid").exists())
            print(f"UNCERTAIN_STATUS_RETAINED {root}; real shutdown status=3", flush=True)
        finally:
            # Reuse the actual lifecycle, with real readback restored. If it
            # cannot prove shutdown it must leave the directory for recovery.
            life.close()
        self.assertFalse(root.exists())

    def test_uncertain_postgres_wait_retains_state(self):
        # Deterministic failure of the shutdown wait, with no actual daemon.
        root = Path(tempfile.mkdtemp(prefix="nodrix-process-wait-", dir="/tmp"))
        marker = root / "diagnostic"
        marker.write_text("owned fixture evidence")
        life = fixture.Lifetime(root)
        life.postgres = Mock(spec=subprocess.Popen)
        life.postgres.pid = 123
        life.postgres.poll.return_value = None
        life.postgres.wait.side_effect = subprocess.TimeoutExpired("postgres", 30)
        try:
            with self.assertRaisesRegex(RuntimeError, "FIXTURE_RETAINED .*postgres pid=123"):
                life.close()
            life.postgres.send_signal.assert_called_once_with(signal.SIGINT)
            life.postgres.kill.assert_not_called()
            self.assertEqual(marker.read_text(), "owned fixture evidence")
        finally:
            # This test never starts a process; this root belongs only to it.
            shutil.rmtree(root)


if __name__ == "__main__":
    if not __debug__ or os.geteuid() == 0:
        raise RuntimeError("run unprivileged with Python assertions enabled")
    unittest.main(verbosity=2)
