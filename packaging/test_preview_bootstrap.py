"""Exercise the public bootstrap with a harmless launcher and no host setup."""
import hashlib
import os
from pathlib import Path
import pty
import select
import signal
import subprocess
import tempfile
import time
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/install-preview.sh"
LAUNCHER = b'#!/bin/sh\nprintf "LAUNCH %s\\n" "$@"\nexit "${FIXTURE_EXIT:-0}"\n'


class PreviewBootstrapTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="nodrix-preview-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.scratch = self.root / "scratch"
        self.scratch.mkdir()
        self.tools = self.root / "tools"
        self.tools.mkdir()
        self.launcher = self.root / "release.sh"
        self.launcher.write_bytes(LAUNCHER)
        self.log = self.root / "curl.log"
        self.script = self.root / "bootstrap.sh"
        source = SCRIPT.read_text()
        self.version = next(l.split("\x27")[1] for l in source.splitlines() if l.startswith("    local version="))
        # Bind the test to the actual pin declaration without relying on live
        # release download or a privileged installer in unit tests.
        prefix = "    local digest='"
        line = next(l for l in source.splitlines() if l.startswith(prefix))
        self.script.write_text(source.replace(line, prefix + hashlib.sha256(LAUNCHER).hexdigest() + "'"))
        self.tool("curl", """#!/bin/sh
set -eu
printf '%s\\n' "$@" > "$FIXTURE_LOG"
while [ "$#" -gt 0 ]; do
  if [ "$1" = --output ]; then
    cp "$FIXTURE_LAUNCHER" "$2"
    exit "${FIXTURE_CURL_EXIT:-0}"
  fi
  shift
done
exit 2
""")
        self.tool("sudo", '#!/bin/sh\nexec "$@"\n')
        self.tool("ip", """#!/bin/sh
printf '%s\\n' "${FIXTURE_ROUTE:-192.0.2.1 via 192.0.2.1 dev eth0 src 192.0.2.9}"
""")
        self.tool("hostname", """#!/bin/sh
printf '%s\\n' "${FIXTURE_ADDRESSES:-192.0.2.9 192.0.2.10}"
""")
        self.env = dict(os.environ, PATH=str(self.tools) + os.pathsep + os.environ["PATH"],
                        TMPDIR=str(self.scratch), FIXTURE_LOG=str(self.log),
                        FIXTURE_LAUNCHER=str(self.launcher), SSH_CONNECTION="")

    def tool(self, name, source):
        f = self.tools / name
        f.write_text(source)
        f.chmod(0o700)

    def invoke(self, *args, **overrides):
        # Simulate the copyable curl | bash command without a live network.
        p = subprocess.run(["bash", "-s", "--", *args], input=self.script.read_text(),
                           env=dict(self.env, **overrides), cwd=self.root,
                           capture_output=True, text=True, timeout=10, start_new_session=True)
        self.assertEqual(list(self.scratch.iterdir()), [])
        return p

    def test_help_does_not_download(self):
        p = self.invoke("--help")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("interactive first installation", p.stdout)
        self.assertFalse(self.log.exists())

    def test_noninteractive_preserves_native_flags(self):
        p = self.invoke("-ip", "192.0.2.8", "-owner", "Example Owner")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.splitlines(), ["LAUNCH -ip", "LAUNCH 192.0.2.8", "LAUNCH -owner", "LAUNCH Example Owner"])
        args = self.log.read_text().splitlines()
        self.assertIn("=https", args)
        self.assertIn("--disable", args)
        self.assertTrue(args[-1].endswith(f"/{self.version}/install-controller-linux-amd64.sh"))

    def test_mismatch_and_download_failure_never_execute(self):
        self.launcher.write_bytes(LAUNCHER + b"# altered\n")
        p = self.invoke("-ip", "192.0.2.8")
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("SHA-256 differs", p.stderr)
        self.assertEqual(p.stdout, "")
        self.launcher.write_bytes(LAUNCHER)
        p = self.invoke("-ip", "192.0.2.8", FIXTURE_CURL_EXIT="22")
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(p.stdout, "")

    def test_native_failure_and_help_preserved(self):
        p = self.invoke("-ip", "192.0.2.8", FIXTURE_EXIT="7")
        self.assertEqual(p.returncode, 7)
        p = self.invoke("--", "-help")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.splitlines(), ["LAUNCH --", "LAUNCH -help"])

    def test_no_terminal_without_args_is_actionable(self):
        p = self.invoke()
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("use -ip SERVER_IP", p.stderr)
        self.assertFalse(self.log.exists())

    def interactive(self, choices, expected, success=True, **overrides):
        pid, fd = pty.fork()
        if pid == 0:
            try:
                os.chdir(self.root)
                with self.script.open("rb") as f:
                    os.dup2(f.fileno(), 0)
                    os.execvpe("bash", ["bash", "-s", "--"], dict(self.env, **overrides))
            finally:
                os._exit(127)
        output = b""
        sent = 0
        status = None
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if not select.select([fd], [], [], 0.2)[0]:
                    continue
                try:
                    data = os.read(fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                output += data
                if sent < len(choices):
                    prompt, answer = choices[sent]
                    if prompt in output:
                        os.write(fd, answer + b"\n")
                        sent += 1
            # PTY EOF/EIO can arrive before the child has actually exited.
            # Wait only until the same deadline and always reap on failure.
            while time.monotonic() < deadline:
                end, child_status = os.waitpid(pid, os.WNOHANG)
                if end == pid:
                    status = child_status
                    break
                time.sleep(0.01)
            self.assertIsNotNone(status, output)
            self.assertEqual(os.waitstatus_to_exitcode(status) == 0, success, output)
            self.assertEqual(sent, len(choices), output)
            for line in expected:
                self.assertIn(line, output)
            self.assertEqual(list(self.scratch.iterdir()), [])
            return output
        finally:
            os.close(fd)
            if status is None:
                try:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
                except ProcessLookupError:
                    pass


    def test_piped_script_detects_ip_without_asking(self):
        out = self.interactive([(b"Dashboard domain", b"")],
                               [b"Detected local server IP: 192.0.2.9", b"LAUNCH 192.0.2.9"])
        self.assertNotIn(b"No unambiguous local IP", out)

    def test_existing_domain_ingress_and_custom_port(self):
        self.interactive([(b"Dashboard domain", b"panel.example.test"),
                          (b"Public HTTPS port", b"8443"),
                          (b"Use existing same-host HTTPS ingress", b"y")],
                         [b"LAUNCH 192.0.2.9", b"LAUNCH -panel-url",
                          b"LAUNCH https://panel.example.test:8443",
                          b"LAUNCH 127.0.0.1:7788"])

    def test_domain_requires_real_ingress_selection(self):
        out = self.interactive([(b"Dashboard domain", b"panel.example.test"),
                                (b"Public HTTPS port", b""),
                                (b"Use existing same-host HTTPS ingress", b"n")],
                               [b"Domain setup not applied"], success=False)
        self.assertNotIn(b"LAUNCH", out)
        self.assertFalse(self.log.exists())

    def test_ssh_ip_preferred_and_domain_default_port(self):
        self.interactive([(b"Dashboard domain", b"panel.example.test"),
                          (b"Public HTTPS port", b""),
                          (b"Use existing same-host HTTPS ingress", b"yes")],
                         [b"Detected local server IP: 2001:db8::7",
                          b"LAUNCH https://panel.example.test\r\n"],
                         SSH_CONNECTION="2001:db8::4 12345 2001:db8::7 22")

    def test_ambiguous_ip_prompts_only_when_needed(self):
        self.interactive([(b"Dashboard domain", b""),
                          (b"No unambiguous local IP", b"192.0.2.8")],
                         [b"LAUNCH 192.0.2.8"], FIXTURE_ROUTE="unavailable")

    def test_domain_tls_when_release_supports_it(self):
        # Qualify the next-release path without pretending the current
        # published release already implements these native flags.
        self.script.write_text(self.script.read_text().replace(
            "local native_domain_setup=false", "local native_domain_setup=true"))
        self.interactive([(b"Dashboard domain", b"panel.example.test"),
                          (b"Public HTTPS port", b""),
                          (b"Use existing same-host HTTPS ingress", b"n"),
                          (b"Accept CA terms", b"yes")],
                         [b"LAUNCH -acme-domain", b"LAUNCH panel.example.test",
                          b"LAUNCH -accept-acme-terms"])

    def test_invalid_domain_and_port_do_not_install(self):
        self.interactive([(b"Dashboard domain", b"https://panel.example.test")],
                         [b"Enter a DNS hostname"], success=False)
        self.interactive([(b"Dashboard domain", b"panel.example.test"),
                          (b"Public HTTPS port", b"99999")],
                         [b"Select a valid TCP port"], success=False)
        self.assertFalse(self.log.exists())


if __name__ == "__main__":
    unittest.main()
