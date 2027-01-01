"""Exercise the public bootstrap with a harmless launcher and no host setup."""
import hashlib
import os
from pathlib import Path
import pty
import select
import shlex
import signal
import subprocess
import tempfile
import time
import unittest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts/install-preview.sh"
BOOTSTRAP_URL = "https://raw.githubusercontent.com/AChWorks/nodrix/main/scripts/install-preview.sh"
# Exercise the actual documented command, not a second hardcoded equivalent.
ENTRYPOINT = shlex.split(next(line for line in (REPO / "README.md").read_text().splitlines()
                             if line.startswith("bash -c ") and BOOTSTRAP_URL in line))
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
        self.acquisition_log = self.root / "bootstrap-download.log"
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
for arg do
  if [ "$arg" = "$FIXTURE_BOOTSTRAP_URL" ]; then
    printf '%s\\n' "$@" > "$FIXTURE_BOOTSTRAP_LOG"
    case "${FIXTURE_BOOTSTRAP_MODE:-full}" in
      full) cat "$FIXTURE_BOOTSTRAP"; exit 0 ;;
      failed_empty) exit 22 ;;
      failed_partial) cat "$FIXTURE_BOOTSTRAP"; exit 18 ;;
      empty) exit 0 ;;
      *) exit 2 ;;
    esac
  fi
done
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
                        FIXTURE_LAUNCHER=str(self.launcher),
                        FIXTURE_BOOTSTRAP=str(self.script),
                        FIXTURE_BOOTSTRAP_URL=BOOTSTRAP_URL,
                        FIXTURE_BOOTSTRAP_LOG=str(self.acquisition_log),
                        SSH_CONNECTION="")

    def tool(self, name, source):
        f = self.tools / name
        f.write_text(source)
        f.chmod(0o700)

    def invoke(self, *args, **overrides):
        # The documented command uses the fixture curl for both downloads.
        p = subprocess.run([*ENTRYPOINT, *args], stdin=subprocess.DEVNULL,
                           env=dict(self.env, **overrides), cwd=self.root,
                           capture_output=True, text=True, timeout=10, start_new_session=True)
        self.assertEqual(list(self.scratch.iterdir()), [])
        return p

    def test_help_does_not_download_release(self):
        p = self.invoke("--help")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn(BOOTSTRAP_URL, self.acquisition_log.read_text().splitlines())
        self.assertIn("interactive first installation", p.stdout)
        self.assertFalse(self.log.exists())

    def test_bootstrap_acquisition_failure_never_executes(self):
        for mode, code in (("failed_empty", 22), ("failed_partial", 18), ("empty", 1)):
            with self.subTest(mode=mode):
                p = self.invoke("-ip", "192.0.2.8", FIXTURE_BOOTSTRAP_MODE=mode)
                self.assertEqual(p.returncode, code, p.stderr)
                self.assertIn(BOOTSTRAP_URL, self.acquisition_log.read_text().splitlines())
                self.assertEqual(p.stdout, "")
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
                os.execvpe(ENTRYPOINT[0], ENTRYPOINT, dict(self.env, **overrides))
            finally:
                os._exit(127)
        output = b""
        sent = consumed = 0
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
                    at = output.find(prompt, consumed)
                    if at != -1:
                        consumed = at + len(prompt)
                        os.write(fd, b"\x04" if answer is None else answer + b"\n")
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


    def test_documented_command_detects_ip_without_asking(self):
        out = self.interactive([(b"Dashboard domain", b"")],
                               [b"Detected local server IP: 192.0.2.9", b"LAUNCH 192.0.2.9"])
        self.assertNotIn(b"No unambiguous local IP", out)

    def test_correct_domain_before_tls(self):
        label = b"a" * 63
        invalid = [b"192.0.2.7", b"2001:db8::7", b"999.1.2.3", b"a..test",
                   b"a-.test", b"a.-test", b"_bad.test", b"panel.test:443",
                   b"panel", b"*.test", b"panel.test.", b"panel.test/path",
                   label + b"x.test", b".".join([label] * 3 + [b"z" * 62])]
        valid = b".".join([label] * 3 + [b"Z" * 61])
        out = self.interactive([(b"Dashboard domain", name) for name in invalid + [valid]] + [
            (b"Public HTTPS port", b""), (b"HTTPS method", b""), (b"Accept CA terms", b"y")],
            [b"LAUNCH -acme-domain", b"LAUNCH " + valid, b"LAUNCH -accept-acme-terms"])
        self.assertEqual(out.count(b"Enter a DNS hostname"), len(invalid))
        self.assertLess(out.rindex(b"Dashboard domain"), out.index(b"Detected local server IP"))
        self.assertEqual(out.count(b"Accept CA terms"), 1)

    def test_domain_retry_can_cancel_or_switch_to_direct_ip(self):
        choices = [(b"Dashboard domain", b"192.0.2.7")]
        out = self.interactive(choices + [(b"Dashboard domain", None)],
                               [b"Enter a DNS hostname"], success=False)
        self.assertNotIn(b"Public HTTPS port", out)
        self.assertNotIn(b"Accept CA terms", out)
        self.assertFalse(self.log.exists())
        out = self.interactive(choices + [(b"Dashboard domain", b"")],
                               [b"LAUNCH -ip", b"LAUNCH 192.0.2.9"])
        self.assertNotIn(b"HTTPS method", out)
        self.assertNotIn(b"LAUNCH -acme-domain", out)

    def test_existing_domain_ingress_and_custom_port(self):
        self.interactive([(b"Dashboard domain", b"panel.example.test"),
                          (b"Public HTTPS port", b"8443"),
                          (b"HTTPS method", b"2")],
                         [b"LAUNCH 192.0.2.9", b"LAUNCH -panel-url",
                          b"LAUNCH https://panel.example.test:8443",
                          b"LAUNCH 127.0.0.1:7788"])

    def test_nonstandard_port_requires_real_ingress_selection(self):
        out = self.interactive([(b"Dashboard domain", b"panel.example.test"),
                                (b"Public HTTPS port", b"8443"),
                                (b"HTTPS method", b"1"), (b"HTTPS method", None)],
                               [b"Automatic TLS requires public TCP 443"], success=False)
        self.assertNotIn(b"LAUNCH", out)
        self.assertFalse(self.log.exists())

    def test_correct_only_invalid_input(self):
        out = self.interactive([
            (b"Dashboard domain", b"https://wrong.example"),
            (b"Dashboard domain", b"panel.example.test"),
            (b"No unambiguous local IP", b"127.0.0.1"),
            (b"No unambiguous local IP", b"192.0.2.9"),
            (b"Public HTTPS port", b"65536"),
            (b"Public HTTPS port", b"8443"),
            (b"HTTPS method", b"1"),
            (b"HTTPS method", b"9"),
            (b"HTTPS method", b"3"),
            (b"Certificate (absolute file path)", b"cert.pem"),
            (b"Certificate (absolute file path)", b"/tmp/my cert.pem"),
            (b"Private key (absolute file path)", b"key.pem"),
            (b"Private key (absolute file path)", b"/tmp/key.pem")],
            [b"LAUNCH 192.0.2.9", b"LAUNCH https://panel.example.test:8443",
             b"LAUNCH /tmp/my cert.pem", b"LAUNCH /tmp/key.pem"],
            FIXTURE_ROUTE="unavailable")
        self.assertEqual(out.count(b"LAUNCH -ip"), 1)
        self.assertNotIn(b"LAUNCH -accept-acme-terms", out)

    def test_domain_tls_declined_never_installs(self):
        out = self.interactive([(b"Dashboard domain", b"a..test"),
                                (b"Dashboard domain", b"xn--bcher-kva.test"),
                                (b"Public HTTPS port", b""),
                                (b"HTTPS method", b"1"),
                                (b"Accept CA terms", b"no")],
                               [b"Automatic TLS not selected"], success=False)
        self.assertNotIn(b"LAUNCH", out)
        self.assertFalse(self.log.exists())

    def test_ssh_ip_preferred_and_domain_default_port(self):
        self.interactive([(b"Dashboard domain", b"panel.example.test"),
                          (b"Public HTTPS port", b""),
                          (b"HTTPS method", b"2")],
                         [b"Detected local server IP: 2001:db8::7",
                          b"LAUNCH https://panel.example.test\r\n"],
                         SSH_CONNECTION="2001:db8::4 12345 2001:db8::7 22")

    def test_ambiguous_ip_prompts_only_when_needed(self):
        self.interactive([(b"Dashboard domain", b""),
                          (b"No unambiguous local IP", b"192.0.2.8")],
                         [b"LAUNCH 192.0.2.8"], FIXTURE_ROUTE="unavailable")

    def test_domain_tls_with_current_published_pin(self):
        # Exercise the actual published pin's capability selection.
        self.interactive([(b"Dashboard domain", b"panel.example.test"),
                          (b"Public HTTPS port", b""),
                          (b"HTTPS method", b""),
                          (b"Accept CA terms", b"yes")],
                         [b"LAUNCH -acme-domain", b"LAUNCH panel.example.test",
                          b"LAUNCH -accept-acme-terms"])

    def test_existing_certificate_direct_https(self):
        self.interactive([(b"Dashboard domain", b"panel.example.test"),
                          (b"Public HTTPS port", b"8443"),
                          (b"HTTPS method", b"3"),
                          (b"Certificate (absolute file path)", b"/etc/example/cert.pem"),
                          (b"Private key (absolute file path)", b"/etc/example/key.pem")],
                         [b"LAUNCH -panel-url", b"LAUNCH https://panel.example.test:8443",
                          b"LAUNCH -panel-listen", b"LAUNCH :8443",
                          b"LAUNCH -panel-cert", b"LAUNCH /etc/example/cert.pem",
                          b"LAUNCH -panel-key", b"LAUNCH /etc/example/key.pem"])

    def test_unselected_or_invalid_method_never_installs(self):
        for method in (b"", b"9"):
            with self.subTest(method=method):
                out = self.interactive([(b"Dashboard domain", b"panel.example.test"),
                                        (b"Public HTTPS port", b"8443"),
                                        (b"HTTPS method", method), (b"HTTPS method", None)],
                                       [b"Select a listed HTTPS method"], success=False)
                self.assertNotIn(b"LAUNCH", out)
                self.assertFalse(self.log.exists())

    def test_invalid_certificate_path_never_installs(self):
        out = self.interactive([(b"Dashboard domain", b"panel.example.test"),
                                (b"Public HTTPS port", b"443"),
                                (b"HTTPS method", b"3"),
                                (b"Certificate (absolute file path)", b"cert.pem"),
                                (b"Certificate (absolute file path)", None)],
                               [b"Select absolute certificate and key paths"], success=False)
        self.assertNotIn(b"LAUNCH", out)
        self.assertFalse(self.log.exists())

    def test_invalid_domain_and_port_do_not_install(self):
        self.interactive([(b"Dashboard domain", b"https://panel.example.test"),
                          (b"Dashboard domain", None)],
                         [b"Enter a DNS hostname"], success=False)
        self.interactive([(b"Dashboard domain", b"panel.example.test"),
                          (b"Public HTTPS port", b"99999"), (b"Public HTTPS port", None)],
                         [b"Select a valid TCP port"], success=False)
        self.assertFalse(self.log.exists())


if __name__ == "__main__":
    unittest.main()
