#!/usr/bin/env python3
"""Fresh Controller preparation and foreground install-run qualification.

Uses the existing private process/manager fixture, real PostgreSQL and
TLS. No host systemd, package, user, global trust or database is modified.
"""
import copy
import importlib.util
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(file))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


process = load("installed_process", "installed-process.py")
native = load("remote_update_fixture", "remote-update-fixture.py")


def available_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def qualify(life):
    root = life.root
    def run(*args, **kwargs):
        life.check()
        value = process.run(*args, **kwargs)
        life.check()
        return value

    binary = root / "nodrix"
    run("go", "build", "-o", str(binary), "./cmd/nodrix")
    identity = native.identity(binary)
    pg = Path(run("pg_config", "--bindir").decode().strip())
    data, pg_socket = root / "pg-data", root / "pg-socket"
    pg_socket.mkdir()
    run(str(pg / "initdb"), "-D", str(data), "-U", "fixture_admin",
        "--auth-local=trust", "--auth-host=reject", "--no-locale", "--encoding=UTF8")
    life.start_postgres(pg, data, pg_socket)
    def pg_ready():
        assert life.postgres.poll() is None
        return subprocess.run([str(pg / "pg_isready"), "-h", str(pg_socket), "-p", "5432",
                               "-U", "fixture_admin", "-d", "postgres"],
                              capture_output=True, timeout=3).returncode == 0
    process.wait_for("private PostgreSQL", pg_ready, check=life.check)
    admin = [str(pg / "psql"), "-X", "-v", "ON_ERROR_STOP=1", "-h", str(pg_socket),
             "-p", "5432", "-U", "fixture_admin", "-d", "postgres"]
    db_selection = {"socket": str(pg_socket), "port": "5432", "administrator": "fixture_admin",
                    "name": "nodrix_setup_fixture", "role": "fixture_app",
                    "epoch": "fixture-controller-setup"}
    def provision(selection, expect=True):
        result = subprocess.run([str(binary), "deployment-local", "-provision-local-database"],
                                input=json.dumps(selection).encode(), capture_output=True, timeout=30)
        assert (result.returncode == 0) == expect, result.stderr.decode()
    provision(db_selection)
    provision(db_selection)
    conflicting = dict(db_selection, epoch="unrelated-installation")
    provision(conflicting, expect=False)
    run(*admin, "-c", "CREATE ROLE fixture_foreign LOGIN")
    provision(dict(db_selection, role="fixture_foreign", name="foreign_database"), expect=False)
    assert run(*admin, "-Atc", "SELECT count(*) FROM pg_database WHERE datname='foreign_database'").strip() == b"0"
    print("CONTROLLER_SETUP_NATIVE_DATABASE_PROVISION_REPLAY_CONFLICT_PASS", flush=True)

    state = root / "state"
    state.mkdir()
    password = secrets.token_urlsafe(32)
    password_file = root / "owner-password"
    password_file.write_text(password)
    dsn_file = root / "database-connection"
    dsn_file.write_text(f"host={pg_socket} port=5432 user=fixture_app dbname=nodrix_setup_fixture sslmode=disable")
    machine_port = available_port()
    # Retain an occupied listener to reproduce actual partial setup and
    # verify that a retry reuses trust/config/profile without overwriting.
    blocked = socket.socket()
    blocked.bind(("127.0.0.1", 0))
    blocked.listen()
    panel_port = blocked.getsockname()[1]
    controller_socket = root / "controller.sock"
    setup_path = root / "setup.json"
    plan = {"directory": str(state), "dsn_file": str(dsn_file),
            "epoch": "fixture-controller-setup", "controller_url": f"https://127.0.0.1:{machine_port}",
            "listen": f"127.0.0.1:{machine_port}", "socket": str(controller_socket),
            "version": "private-controller-setup", "agent_binary": str(binary),
            "agent_identity": identity, "panel": {"owner": "fixture-owner",
            "password_file": str(password_file), "listen": f"127.0.0.1:{panel_port}"}}

    def local(action, path, selection, expect=True):
        path.write_text(json.dumps(selection))
        res = subprocess.run([str(binary), "deployment-local", "-plan", str(path), "-action", action],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        assert password.encode() not in res.stdout + res.stderr
        assert b"PRIVATE KEY" not in res.stdout + res.stderr
        if (res.returncode == 0) != expect:
            # Native diagnostics are sanitized. Do not disclose config
            # bytes, secrets, or private certificate material on failure.
            raise RuntimeError(f"{action}: exit={res.returncode} stderr={res.stderr.decode()}")
        return json.loads(res.stdout)

    try:
        partial = local("controller-setup-prepare", setup_path, plan, expect=False)
        assert partial["state"] == "configuration_prepared"
        assert partial["database"]["state"] == "no_non_system_relations_observed"
        assert not (state / "panel.json").exists()
        retained_ca = native.identity(Path(partial["server_ca"]))
        retained_cfg = native.identity(Path(partial["configuration"]))
    finally:
        blocked.close()
    prepared = local("controller-setup-prepare", setup_path, plan)
    assert prepared["state"] == "prepared" and prepared["reused"]
    assert native.identity(Path(prepared["server_ca"])) == retained_ca
    assert native.identity(Path(prepared["configuration"])) == retained_cfg
    assert prepared["configuration_identity"] == retained_cfg
    assert prepared["onboarding"]["issuer_sha256"]
    assert not (state / "ssh-key").exists()
    panel_cert = native.identity(Path(prepared["panel_certificate"]))
    print("CONTROLLER_SETUP_BIND_CONFLICT_RECOVERY_PASS", flush=True)

    manager = native.FirstInstallFixture(life, binary, "controller", "controller", run,
                                         config=Path(prepared["configuration"]),
                                         panel_config=Path(prepared["panel_configuration"]))
    install = manager.composed_selection()
    install_path = root / "install.json"
    with manager.serve():
        result = local("install-run", install_path, install)
        assert result["state"] == "ready" and result["activation"]["phase"] == "verified"
        assert result["process"]["file"]["sha256"] == identity["sha256"]
        assert result["unit"]["unit_file_state"] == "enabled", result["unit"]
        pid = result["process"]["pid"]
        assert life.children["controller"].pid == pid
        assert manager.calls == ["reload", "restart", "enable"] and manager.submissions == 0
        assert native.identity(Path(f"/proc/{pid}/exe")) == identity
        assert process.request(controller_socket, "/v1/overview")["epoch"] == plan["epoch"]

        # Real HTTPS listener, authenticated IP SAN, real owner login
        # and the resulting session cookie. The root is fixture-local.
        context = ssl.create_default_context(cafile=prepared["panel_certificate"])
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), NoRedirect())
        login = prepared["panel_url"] + "/login"
        with opener.open(login, timeout=5) as res:
            assert res.status == 200
            assert password.encode() not in res.read()  # no owner secret in login
        request = urllib.request.Request(login, data=urllib.parse.urlencode(
            {"owner": "fixture-owner", "password": password}).encode())
        try:
            opener.open(request, timeout=5)
        except urllib.error.HTTPError as res:
            assert res.code == 303
            cookie = res.headers.get("Set-Cookie", "")
            assert "nodrix-session=" in cookie and "Secure" in cookie and "HttpOnly" in cookie
            res.close()
        else:
            raise AssertionError("login redirect/session not observed")
        # Reopen an authenticated ordinary page, including the usable
        # onboarding catalog generated by setup. No SSH operation here.
        request = urllib.request.Request(prepared["panel_url"] + "/node-onboarding/bundles?lang=en",
                                         headers={"Cookie": cookie.split(";", 1)[0]})
        with opener.open(request, timeout=5) as res:
            assert res.status == 200
            assert ("default:" + prepared["onboarding"]["revision"]).encode() in res.read()
        panel_probe = subprocess.run([str(binary), "deployment-local", "-controller-setup-panel-probe"],
                                     input=json.dumps(prepared["panel_configuration"]).encode(),
                                     capture_output=True, timeout=35)
        assert panel_probe.returncode == 0, panel_probe.stderr.decode()
        assert json.loads(panel_probe.stdout)["state"] == "local_https_verified"
        print("CONTROLLER_SETUP_NATIVE_PROCESS_HTTPS_OWNER_CATALOG_PASS", flush=True)

        # Exact replay needs neither the initial password file nor an
        # unused listener. Preserve the existing owner credentials.
        password_file.unlink()
        again = local("controller-setup-prepare", setup_path, plan)
        assert again["state"] == "prepared" and again["database"]["state"] == "matching_identity"
        assert native.identity(Path(again["panel_certificate"])) == panel_cert
        assert again["onboarding"]["revision"] == prepared["onboarding"]["revision"]
        replay = local("install-run", install_path, install)
        assert replay["state"] == "ready" and replay["process"]["pid"] == pid
        assert manager.calls == ["reload", "restart", "enable"]
        assert replay["activation"] == result["activation"]

        # Changed selection is rejected without effects, even if the
        # operation ID already has a historical success receipt.
        changed = copy.deepcopy(install)
        changed["activation"]["preparation"]["readiness_timeout"] += 1
        local("install-run", install_path, changed, expect=False)
        assert manager.calls == ["reload", "restart", "enable"]
        # A matching epoch cannot silently mint new trust for an
        # existing populated database with no retained local config.
        other = root / "foreign-state"
        other.mkdir()
        changed_setup = copy.deepcopy(plan)
        changed_setup["directory"] = str(other)
        rejected = local("controller-setup-prepare", setup_path, changed_setup, expect=False)
        assert rejected["database"]["state"] == "matching_identity" and not list(other.iterdir())
        life.stop("controller")
        stopped = local("install-run", install_path, install, expect=False)
        assert stopped["state"] == "readiness_unconfirmed"
        assert stopped["activation"]["phase"] == "verified"
        assert manager.calls == ["reload", "restart", "enable"]
        stopped_panel = subprocess.run([str(binary), "deployment-local", "-controller-setup-panel-probe"],
                                       input=json.dumps(prepared["panel_configuration"]).encode(),
                                       capture_output=True, timeout=35)
        assert stopped_panel.returncode != 0
        print("CONTROLLER_SETUP_EXACT_REPLAY_AND_STALE_RECEIPT_PASS", flush=True)

    print("CONTROLLER_SETUP_COMPOSED_INSTALL_PASS", identity["sha256"], identity["bytes"],
          "real private PostgreSQL, Controller, TLS/owner/catalog, fixture-manager only", flush=True)


if __name__ == "__main__":
    life = process.Lifetime(Path(tempfile.mkdtemp(prefix="nodrix-controller-setup-")))
    signal.signal(signal.SIGTERM, life.interrupt)
    signal.signal(signal.SIGINT, life.interrupt)
    print("FIXTURE_ROOT", life.root, flush=True)
    try:
        qualify(life)
    finally:
        life.close()
    print("FIXTURE_COMPLETE", flush=True)
