#!/usr/bin/env python3
"""Opt-in lifecycle checks; run from the repository root as the fixture owner."""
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


class LifecycleTests(unittest.TestCase):
    def test_baseline_digest_mismatch_before_execution(self):
        with tempfile.TemporaryDirectory(prefix="nodrix-baseline-input-") as selected:
            artifact = Path(selected) / "baseline"
            original = b"selected fixture artifact"
            artifact.write_bytes(original)
            root = Path(tempfile.mkdtemp(prefix="nodrix-process-digest-", dir="/tmp"))
            life = fixture.Lifetime(root)
            try:
                with patch.object(fixture, "run", side_effect=AssertionError("unexpected execution")) as run:
                    with self.assertRaisesRegex(RuntimeError, "baseline executable digest mismatch"):
                        fixture.fixture(life, artifact, fixture.sha(b"different artifact"))
                    run.assert_not_called()
                self.assertEqual(life.children, {})
                self.assertIsNone(life.postgres)
                self.assertEqual(artifact.read_bytes(), original)
            finally:
                life.close()
            self.assertFalse(root.exists())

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
