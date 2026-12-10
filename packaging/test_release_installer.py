"""Qualify the release launcher without installing services or using external hosts."""
import hashlib
import http.server
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest

from release_installer import installer_assets, release_installer

TEMPLATE = Path(__file__).with_name("install-release.sh.in").read_text()
BINARY = b'#!/bin/sh\nprintf "%s\\n" "$@"\nexit 0\n'
VERSION = "private-candidate+' exact"
ASSET = "nodrix-linux-amd64"


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


class InstallerChecks:
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="nodrix-launcher-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bundle = self.root / "candidate bundle"
        self.bundle.mkdir()
        self.scratch = self.root / "private scratch"
        self.scratch.mkdir(mode=0o700)
        self.launcher = self.bundle / installer_assets("linux", "amd64")[self.role]
        self.artifact = self.bundle / ASSET
        self.artifact.write_bytes(BINARY)
        self.write_launcher()
        self.env = dict(os.environ, TMPDIR=str(self.scratch))

    def write_launcher(self, raw=BINARY):
        self.launcher.write_text(release_installer(self.role, VERSION, ASSET, identity(raw), TEMPLATE))

    def invoke(self, *args, success=True, env=None):
        p = subprocess.run(["sh", str(self.launcher), *args], cwd=self.root,
                           env=self.env if env is None else env,
                           capture_output=True, text=True, timeout=20)
        self.assertEqual(p.returncode == 0, success, (p.returncode, p.stdout, p.stderr))
        self.assertEqual(list(self.scratch.iterdir()), [])
        return p

    def check_identity(self, result, *args, raw=BINARY):
        self.assertEqual(result.stdout.splitlines(),
                         ["setup", self.role, *args, "-version", VERSION,
                          "-sha256", identity(raw)["sha256"]])

    def test_adjacent_exact_artifact_and_native_flags(self):
        # Deliberately run from another working directory. A selected
        # filename with spaces and quote-containing version stay literals.
        args = (("-ip", "192.0.2.7", "-owner", "test owner") if self.role == "controller"
                else ("-config", "/private/prepared agent.json"))
        args += ("-version", "operator-value")
        self.check_identity(self.invoke(*args), *args)
        self.assertEqual(self.artifact.read_bytes(), BINARY)

    def test_explicit_local_artifact_and_help(self):
        other = self.root / "other artifact"
        other.write_bytes(BINARY)
        self.artifact.unlink()
        self.check_identity(self.invoke("--artifact", str(other), "--", "-help"), "-help")
        help_text = self.invoke("--help").stdout
        self.assertIn(self.role.capitalize() + " installer", help_text)
        if self.role == "agent":
            self.assertIn("already prepared Agent configuration", help_text)
            self.assertIn("does not enroll", help_text)
        self.assertIn("select an artifact", self.invoke("--artifact", success=False).stderr)

    def test_mismatch_and_no_implicit_fallback(self):
        self.artifact.write_bytes(BINARY.replace(b"exit 0", b"exit 1"))
        r = self.invoke("-help", success=False)
        self.assertIn("SHA-256 differs", r.stderr)
        self.assertEqual(r.stdout, "")
        self.artifact.write_bytes(BINARY + b"\n")
        self.assertIn("length differs", self.invoke("-help", success=False).stderr)
        self.assertIn("not a regular file", self.invoke("--artifact", str(self.root / "missing"), success=False).stderr)
        self.assertIn("HTTPS artifact source", self.invoke("--artifact", "http://127.0.0.1:1/test", success=False).stderr)

    def test_native_failure_preserves_exit_and_cleans(self):
        raw = BINARY.replace(b"exit 0", b"exit 7")
        self.artifact.write_bytes(raw)
        self.write_launcher(raw)
        r = self.invoke("-help", success=False)
        self.assertEqual(r.returncode, 7)
        self.check_identity(r, "-help", raw=raw)

    @unittest.skipUnless(shutil.which("curl") and shutil.which("openssl"),
                         "HTTPS qualification requires curl and openssl")
    def test_selected_https_source(self):
        cert, key = self.root / "cert.pem", self.root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                        "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
                        "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", str(key), "-out", str(cert)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=15)
        requests = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                requests.append(self.path)
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:1/unsupported")
                    self.end_headers()
                    return
                raw = BINARY if self.path == "/correct" else BINARY.replace(b"exit 0", b"exit 1")
                self.send_response(200)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            origin = "https://127.0.0.1:" + str(server.server_port)
            env = dict(self.env, CURL_CA_BUNDLE=str(cert), NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
            self.check_identity(self.invoke("--artifact", origin + "/correct", "--", "-help", env=env), "-help")
            result = self.invoke("--artifact", origin + "/wrong", success=False, env=env)
            self.assertIn("SHA-256 differs", result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertIn("acquisition failed", self.invoke("--artifact", origin + "/redirect", success=False, env=env).stderr)
            # Do not inherit a development-specific trust override here.
            untrusted = dict(env)
            untrusted.pop("CURL_CA_BUNDLE", None)
            untrusted.pop("SSL_CERT_FILE", None)
            untrusted.pop("SSL_CERT_DIR", None)
            self.assertIn("acquisition failed", self.invoke("--artifact", origin + "/correct", success=False, env=untrusted).stderr)
            self.assertEqual(requests, ["/correct", "/wrong", "/redirect"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_generated_shell_syntax(self):
        subprocess.run(["sh", "-n", str(self.launcher)], check=True)
        if shutil.which("shellcheck"):
            subprocess.run(["shellcheck", str(self.launcher)], check=True)


class ControllerInstallerTest(InstallerChecks, unittest.TestCase):
    role = "controller"


class AgentInstallerTest(InstallerChecks, unittest.TestCase):
    role = "agent"


if __name__ == "__main__":
    unittest.main()
