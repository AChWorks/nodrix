#!/usr/bin/env python3
"""Opt-in recovery acceptance using two disposable PostgreSQL clusters.

No installed Controller, Agent, engine, production DB, or public listener is
modified. Reuse the existing process fixture's exact-child cleanup semantics.
"""
import argparse
import importlib.util
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "installed_process_fixture", Path(__file__).with_name("installed-process.py"))
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


def checked(*args, **kwargs):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=90, **kwargs).stdout


def make_tls(root):
    ca, ca_key = root / "pg-ca.pem", root / "pg-ca.key"
    cert, key, csr, extensions = (
        root / name for name in ("pg-server.pem", "pg-server.key", "pg-server.csr", "pg-server.ext"))
    # Use SHA-256 certificate signatures for tls-server-end-point;
    # pgx does not support Ed25519 for required SCRAM channel binding.
    checked("openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-days", "1",
            "-subj", "/CN=Disposable recovery database CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign",
            "-keyout", str(ca_key), "-out", str(ca))
    checked("openssl", "req", "-new", "-newkey", "rsa:2048", "-sha256", "-nodes",
            "-subj", "/CN=127.0.0.1", "-keyout", str(key), "-out", str(csr))
    extensions.write_text("basicConstraints=critical,CA:FALSE\n"
                          "keyUsage=critical,digitalSignature\n"
                          "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n")
    checked("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca),
            "-CAkey", str(ca_key), "-set_serial", str(secrets.randbits(120)),
            "-days", "1", "-sha256", "-extfile", str(extensions), "-out", str(cert))
    key.chmod(0o600)
    return ca, cert, key


def quote(value):
    return "'" + str(value).replace("\\", "\\\\").replace("'", "\\'") + "'"


def setup(root, lives, pg, name, source_mode=None, destination_tls=False, schedule=False, history=False, operator_successor=False):
    folder = root / name
    folder.mkdir(mode=0o700)
    life = fixture.Lifetime(folder)
    lives.append(life)
    sock, data = folder / "pgsock", folder / "pg"
    sock.mkdir(mode=0o700)
    checked(str(pg / "initdb"), "-D", str(data), "-U", "fixture_admin",
            "--auth-local=trust", "--auth-host=reject", "--no-locale", "--encoding=UTF8")
    port = 5432
    ca = None
    if source_mode or destination_tls:
        local_auth = "scram-sha-256" if source_mode else "trust"
        hba = f"local all fixture_app {local_auth}\nlocal all fixture_admin trust\n"
        if source_mode == "tls" or destination_tls:
            hba += "hostssl all fixture_app 127.0.0.1/32 scram-sha-256\n"
            hba += "hostnossl all all 127.0.0.1/32 reject\n"
        (data / "pg_hba.conf").write_text(hba)
    if source_mode == "tls" or destination_tls:
        ca, cert, key = make_tls(folder)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        # Exact owned foreground child, with only the private socket and
        # loopback TLS listener. Lifetime verifies shutdown before removal.
        life.check()
        life.pg_ctl = pg / "pg_ctl"
        with (folder / "pg.log").open("ab") as log:
            life.postgres = subprocess.Popen([
                str(pg / "postgres"), "-D", str(data), "-h", "127.0.0.1",
                "-p", str(port), "-k", str(sock), "-c", "ssl=on",
                "-c", f"ssl_cert_file={cert}", "-c", f"ssl_key_file={key}"
            ], stdout=log, stderr=log)
        life.check()
    else:
        life.start_postgres(pg, data, sock)

    def ready():
        if life.postgres.poll() is not None:
            raise RuntimeError("private postmaster exited")
        return subprocess.run([str(pg / "pg_isready"), "-h", str(sock),
                               "-p", str(port), "-U", "fixture_admin", "-d", "postgres"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=3).returncode == 0

    fixture.wait_for("private PostgreSQL " + name, ready, check=life.check)
    db = "nodrix_stage_b_test_recovery_source" if source_mode else "nodrix_stage_b_test_recovery_restore"
    # Synthetic disposable SCRAM credential also exercises native pgpass
    # escaping. It is not printed or passed on a command line.
    password = secrets.token_hex(18) + ":\\fixture" if source_mode or destination_tls else ""
    sql = "CREATE ROLE fixture_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE"
    if password:
        sql += " PASSWORD '" + password + "'"
    sql += ";\nCREATE DATABASE " + db + " OWNER fixture_app;\n"
    # These are separate, private cluster globals, not application-owned
    # objects. Recreate the same names at different target locations.
    space = folder / "recovery-space"
    space.mkdir(mode=0o700)
    sql += ("CREATE ROLE fixture_recovery_reader NOLOGIN;\n"
            "CREATE TABLESPACE fixture_recovery_space LOCATION '" + str(space) + "';\n"
            "CREATE ROLE fixture_recovery_storage NOLOGIN;\n"
            "CREATE ROLE fixture_recovery_storage_parent NOLOGIN;\n"
            "GRANT fixture_recovery_storage_parent TO fixture_recovery_storage;\n"
            "GRANT fixture_recovery_storage TO fixture_app;\n"
            "GRANT CREATE ON TABLESPACE fixture_recovery_space TO fixture_recovery_storage_parent;\n"
            "CREATE ROLE fixture_recovery_unrelated_member NOLOGIN;\n"
            "GRANT fixture_recovery_storage TO fixture_recovery_unrelated_member;\n"
            "CREATE ROLE fixture_recovery_selected NOLOGIN;\n"
            "GRANT fixture_recovery_reader TO fixture_recovery_selected;\n")
    # Both pairs are private fixture roles, not application login roles.
    # One dangling grantor per cluster exercises both source and target
    # observation independently; the other side retains the normal grant.
    for side in ("source", "target"):
        member = "fixture_dangling_" + side + "_member"
        parent = "fixture_dangling_" + side + "_parent"
        sql += f"CREATE ROLE {member} NOLOGIN; CREATE ROLE {parent} NOLOGIN;\n"
        sql += f"GRANT {parent} TO {member};\n"
        if source_mode:
            database = "nodrix_stage_b_test_recovery_grantor_" + side
            sql += f"CREATE DATABASE {database} OWNER fixture_app;\n"
            sql += f"GRANT CONNECT ON DATABASE {database} TO {member};\n"
    if source_mode:
        # Reuse the exact private source cluster, but keep the runtime
        # capture consumer isolated from the existing agent restore matrix.
        sql += ("CREATE DATABASE nodrix_stage_b_test_recovery_runtime OWNER fixture_app;\n"
                "CREATE DATABASE nodrix_stage_b_test_recovery_partial OWNER fixture_app;\n"
                "CREATE DATABASE nodrix_stage_b_test_recovery_cluster_partial OWNER fixture_app;\n")
        if schedule:
            sql += "CREATE DATABASE nodrix_stage_b_test_recovery_schedule OWNER fixture_app;\n"
        if history:
            sql += "CREATE DATABASE nodrix_stage_b_test_recovery_history_source OWNER fixture_app;\n"
        runtime_space = folder / "runtime-space"
        runtime_space.mkdir(mode=0o700)
        sql += ("CREATE ROLE fixture_runtime_reader NOLOGIN;\n"
                "CREATE ROLE fixture_runtime_parent NOLOGIN;\n"
                "GRANT fixture_runtime_parent TO fixture_runtime_reader;\n"
                "GRANT CONNECT ON DATABASE nodrix_stage_b_test_recovery_runtime TO fixture_runtime_reader;\n"
                "CREATE TABLESPACE fixture_runtime_space LOCATION '" + str(runtime_space) + "';\n"
                "GRANT CREATE ON TABLESPACE fixture_runtime_space TO fixture_app;\n"
                "ALTER DATABASE nodrix_stage_b_test_recovery_runtime SET TABLESPACE fixture_runtime_space;\n")
        unrelated = folder / "unrelated-space"
        unrelated.mkdir(mode=0o700)
        sql += ("CREATE ROLE fixture_unrelated NOLOGIN;\n"
                "CREATE TABLESPACE fixture_unrelated_space LOCATION '" + str(unrelated) + "';\n"
                "CREATE DATABASE fixture_unrelated_db OWNER fixture_unrelated TABLESPACE fixture_unrelated_space;\n")
    if not source_mode:
        if operator_successor:
            sql += "CREATE DATABASE nodrix_stage_b_test_recovery_successor OWNER fixture_app;\n"
        if history:
            for suffix in ("full", "compact", "repeat"):
                sql += f"CREATE DATABASE nodrix_stage_b_test_recovery_history_{suffix} OWNER fixture_app;\n"
        # A named role exists at both ends but has different attributes.
        # Advisory comparison must notice the difference without blocking
        # the native database restore, whose ACL still refers to that role.
        sql += "ALTER ROLE fixture_recovery_reader NOINHERIT;\n"
        # Independent, empty tablespaces and grants for the read-only
        # snapshot vs native ACL evaluation experiment. No restored object
        # depends on these; only the fixture test may revoke/drop them.
        for space_name, subdir in (("fixture_recovery_mvcc_space", "mvcc-space"),
                             ("fixture_recovery_mvcc_drop", "mvcc-drop")):
            location = folder / subdir
            location.mkdir(mode=0o700)
            sql += f"CREATE TABLESPACE {space_name} LOCATION '{location}';\n"
        sql += ("CREATE ROLE fixture_recovery_mvcc_role NOLOGIN;\n"
                "CREATE ROLE fixture_recovery_mvcc_parent NOLOGIN;\n"
                "GRANT fixture_recovery_mvcc_parent TO fixture_recovery_mvcc_role;\n"
                "GRANT fixture_recovery_mvcc_role TO fixture_app;\n"
                "GRANT CREATE ON TABLESPACE fixture_recovery_mvcc_space TO fixture_recovery_mvcc_parent, fixture_app;\n"
                "GRANT CREATE ON TABLESPACE fixture_recovery_mvcc_drop TO fixture_recovery_mvcc_parent;\n"
                "CREATE ROLE fixture_recovery_mvcc_owner NOLOGIN;\n"
                "CREATE DATABASE nodrix_stage_b_test_recovery_owner OWNER fixture_recovery_mvcc_owner;\n")
        sql += ("CREATE DATABASE nodrix_stage_b_test_recovery_preview OWNER fixture_admin;\n"
                "CREATE DATABASE nodrix_stage_b_test_recovery_preview_denied OWNER fixture_admin;\n"
                "CREATE DATABASE nodrix_stage_b_test_recovery_restore_rollback OWNER fixture_app;\n"
                "CREATE DATABASE nodrix_stage_b_test_recovery_restore_uncertain OWNER fixture_app;\n"
                "CREATE DATABASE nodrix_stage_b_test_recovery_restore_interrupted OWNER fixture_app;\n")
    checked(str(pg / "psql"), "-X", "-v", "ON_ERROR_STOP=1", "-h", str(sock),
            "-p", str(port), "-U", "fixture_admin", "-d", "postgres", input=sql.encode())
    # Before PostgreSQL 16, a dropped grantor could leave its OID in
    # pg_auth_members. Newer versions disallow that state through ordinary
    # DDL, so reproduce the historical row on this exact disposable
    # postmaster only. No product-side catalog writes or superuser access.
    # https://www.postgresql.org/message-id/E1oOjHN-00092c-RO%40gemulon.postgresql.org
    side = "source" if source_mode else "target"
    member, parent = "fixture_dangling_" + side + "_member", "fixture_dangling_" + side + "_parent"
    dangling_sql = f"""
CREATE ROLE fixture_dropped_grantor NOLOGIN;
CREATE TEMP TABLE fixture_grantor_oid AS
 SELECT oid FROM pg_catalog.pg_roles WHERE rolname='fixture_dropped_grantor';
DROP ROLE fixture_dropped_grantor;
UPDATE pg_catalog.pg_auth_members SET grantor=(SELECT oid FROM fixture_grantor_oid)
 WHERE member=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname='{member}')
 AND roleid=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname='{parent}');
SELECT count(*) FROM pg_catalog.pg_auth_members m
 JOIN pg_catalog.pg_roles member ON member.oid=m.member
 JOIN pg_catalog.pg_roles parent ON parent.oid=m.roleid
 LEFT JOIN pg_catalog.pg_roles grantor ON grantor.oid=m.grantor
 WHERE member.rolname='{member}' AND parent.rolname='{parent}'
 AND m.grantor=(SELECT oid FROM fixture_grantor_oid) AND grantor.oid IS NULL;
"""
    result = checked(str(pg / "psql"), "-X", "-qAt", "-v", "ON_ERROR_STOP=1",
                     "-h", str(sock), "-p", str(port), "-U", "fixture_admin",
                     "-d", "postgres", input=dangling_sql.encode())
    if result.strip() != b"1":
        raise RuntimeError("representative dangling grantor fixture not established")
    print("RECOVERY_DANGLING_GRANTOR_FIXTURE_READY", side, flush=True)
    if source_mode:
        # The foreign server is metadata-only: no handler or foreign table
        # and no real remote endpoint. The option is a synthetic sentinel.
        checked(str(pg / "psql"), "-X", "-v", "ON_ERROR_STOP=1", "-h", str(sock),
                "-p", str(port), "-U", "fixture_admin", "-d", "nodrix_stage_b_test_recovery_runtime",
                input=b"CREATE FOREIGN DATA WRAPPER fixture_recovery_wrapper NO HANDLER NO VALIDATOR;\n"
                      b"CREATE SERVER fixture_recovery_remote FOREIGN DATA WRAPPER fixture_recovery_wrapper "
                      b"OPTIONS (opaque_token 'fixture-metadata-not-for-manifest');\n")
        # Restricted catalog observation must not require elevated access.
        # This grant change is in a disposable database in this cluster.
        checked(str(pg / "psql"), "-X", "-v", "ON_ERROR_STOP=1", "-h", str(sock),
                "-p", str(port), "-U", "fixture_admin", "-d", "nodrix_stage_b_test_recovery_partial",
                input=b"REVOKE SELECT ON pg_catalog.pg_shdepend FROM PUBLIC;\n")
        checked(str(pg / "psql"), "-X", "-v", "ON_ERROR_STOP=1", "-h", str(sock),
                "-p", str(port), "-U", "fixture_admin", "-d", "nodrix_stage_b_test_recovery_cluster_partial",
                input=b"REVOKE SELECT ON pg_catalog.pg_auth_members FROM PUBLIC;\n")
    else:
        checked(str(pg / "psql"), "-X", "-v", "ON_ERROR_STOP=1", "-h", str(sock),
                "-p", str(port), "-U", "fixture_admin", "-d", "nodrix_stage_b_test_recovery_preview",
                input=b"CREATE SCHEMA unrelated; CREATE TABLE unrelated.evidence (value integer); "
                      b"INSERT INTO unrelated.evidence VALUES (314);")
        checked(str(pg / "psql"), "-X", "-v", "ON_ERROR_STOP=1", "-h", str(sock),
                "-p", str(port), "-U", "fixture_admin", "-d", "nodrix_stage_b_test_recovery_preview_denied",
                input=b"REVOKE SELECT ON pg_catalog.pg_roles FROM PUBLIC;\n")
        # An isolated, intentional server-side failure late enough that
        # preceding DDL must roll back in the native single transaction.
        # The event trigger is a fixture-owned object, not a product gate.
        checked(str(pg / "psql"), "-X", "-v", "ON_ERROR_STOP=1", "-h", str(sock),
                "-p", str(port), "-U", "fixture_admin", "-d", "nodrix_stage_b_test_recovery_restore_rollback",
                input=b"CREATE FUNCTION public.fixture_restore_abort() RETURNS event_trigger LANGUAGE plpgsql AS $$ "
                      b"BEGIN IF to_regclass('public.nodes') IS NOT NULL THEN "
                      b"RAISE EXCEPTION 'fixture-native-rollback-sentinel'; END IF; END $$; "
                      b"CREATE EVENT TRIGGER fixture_restore_abort ON ddl_command_end "
                      b"WHEN TAG IN ('CREATE TABLE') EXECUTE FUNCTION public.fixture_restore_abort();")

    dsn = f"host={sock} port={port} user=fixture_app dbname={db} sslmode=disable"
    if source_mode:
        dsn += " password=" + quote(password)
    profile = None
    if source_mode == "tls":
        dsn = (f"host=127.0.0.1 port={port} user=fixture_app dbname={db} "
               f"sslmode=verify-full sslrootcert={quote(ca)} channel_binding=require "
               "password=" + quote(password))
        profile = folder / "native-service.conf"
        # Deliberately conflicting endpoint/role and weaker SSL defaults:
        # the live Store identity and transport policy must win. Use only
        # loopback addresses; no external destination is involved.
        profile.write_text("[fixture-native]\n"
                           "host=wrong.invalid\nhostaddr=127.0.0.2\nport=1\n"
                           "user=wrong_user\ndbname=wrong_db\nsslmode=prefer\n"
                           "channel_binding=prefer\ngssencmode=prefer\n"
                           f"sslrootcert={ca}\n")
        profile.chmod(0o600)
    target_env = {}
    if destination_tls:
        # Preserve the existing Unix-socket native restore fixture.
        # An additional private loopback TLS listener uses its own
        # independent CA and SCRAM credential for destination preflight.
        base = (f"host=127.0.0.1 port={port} user=fixture_app "
                "dbname=nodrix_stage_b_test_recovery_preview "
                "sslmode=verify-full channel_binding=require ")
        target_env["NODRIX_TEST_RECOVERY_PREVIEW_TLS_DSN"] = (
            base + f"sslrootcert={quote(ca)} password={quote(password)}")
        target_env["NODRIX_TEST_RECOVERY_RESTORE_TLS_DSN"] = target_env[
            "NODRIX_TEST_RECOVERY_PREVIEW_TLS_DSN"].replace(
                "dbname=nodrix_stage_b_test_recovery_preview",
                "dbname=nodrix_stage_b_test_recovery_restore", 1)
        target_env["NODRIX_TEST_RECOVERY_PREVIEW_BAD_AUTH_DSN"] = (
            base + f"sslrootcert={quote(ca)} password={quote('fixture-invalid')}")
        source_ca = root / "source" / "pg-ca.pem"
        target_env["NODRIX_TEST_RECOVERY_PREVIEW_BAD_CA_DSN"] = (
            base + f"sslrootcert={quote(source_ca)} password={quote(password)}")
        # Deliberately mismatched service endpoint and weaker TLS default:
        # the independently observed destination must win. Wrong native
        # authentication and native CA remain separate negative cases.
        target_service = folder / "target-native-service.conf"
        common = ("host=wrong.invalid\nhostaddr=127.0.0.2\nport=1\n"
                  "user=wrong_user\ndbname=wrong_db\nsslmode=prefer\n"
                  "channel_binding=prefer\ngssencmode=prefer\n")
        target_service.write_text("[fixture-target-native]\n" + common
                                  + f"sslrootcert={ca}\n"
                                  + "[fixture-target-bad-auth]\n" + common
                                  + f"sslrootcert={ca}\npassword=fixture-invalid\n"
                                  + "[fixture-target-bad-ca]\n" + common
                                  + f"sslrootcert={source_ca}\n")
        target_service.chmod(0o600)
        target_env["NODRIX_TEST_RECOVERY_PREVIEW_NATIVE_FILE"] = str(target_service)
    print("PRIVATE_CLUSTER_READY", name, "pid", life.postgres.pid,
          "mode", source_mode or ("restore+tls" if destination_tls else "restore"), flush=True)
    return life, dsn, profile, target_env, port


def run_recovery_tests(source, lives, env, tests, packages):
    p = subprocess.Popen(["go", "test", "-v", "-count=1", "-run",
                          "^(" + "|".join(tests) + ")$", *packages], env=env)
    source.children["go-recovery"] = p
    while p.poll() is None:
        for life in lives:
            life.check()
        time.sleep(.2)
    del source.children["go-recovery"]
    if p.returncode:
        raise RuntimeError("native recovery integration exit=" + str(p.returncode))


def scenario(mode, pg, preview_only=False, schedule_only=False, history_only=False, storage_only=False, management_only=False, writer_only=False, operator_only=False, writer_backhaul=False, writer_certificate=False, writer_stl_plain=False, writer_stl_tuning=False, writer_stl_protected=False):
    management_only = management_only or writer_only or operator_only
    root = Path(tempfile.mkdtemp(prefix="nodrix-recovery-test-", dir="/tmp"))
    print("RECOVERY_FIXTURE_ROOT", mode, root, flush=True)
    lives = []
    interrupted = None

    def interrupt(signum, frame):
        nonlocal interrupted
        if interrupted is None:
            interrupted = signum
        for life in lives:
            life.interrupt(signum, frame)

    old_term = signal.signal(signal.SIGTERM, interrupt)
    old_int = signal.signal(signal.SIGINT, interrupt)
    try:
        source, source_dsn, profile, _, _ = setup(root, lives, pg, "source", mode, schedule=not preview_only and not storage_only and not management_only, history=not preview_only and not schedule_only and not storage_only and not management_only)
        if interrupted:
            raise fixture.FixtureInterrupted(interrupted)
        if storage_only:
            env = os.environ.copy()
            env["NODRIX_TEST_STORAGE_DSN"] = source_dsn
            run_recovery_tests(source, lives, env, ["TestNativeControllerStorageInspection"], ["./internal/controller"])
            if interrupted:
                raise fixture.FixtureInterrupted(interrupted)
            print("DATABASE_STORAGE_ACCEPTANCE_PASS", mode, flush=True)
            return
        if schedule_only:
            env = os.environ.copy()
            env["NODRIX_TEST_RECOVERY_SCHEDULE_DSN"] = source_dsn.replace(
                "dbname=nodrix_stage_b_test_recovery_source",
                "dbname=nodrix_stage_b_test_recovery_schedule", 1)
            env.pop("NODRIX_TEST_RECOVERY_NATIVE_SERVICE", None)
            env.pop("NODRIX_TEST_RECOVERY_NATIVE_SERVICE_FILE", None)
            if profile:
                env["NODRIX_TEST_RECOVERY_NATIVE_SERVICE"] = "fixture-native"
                env["NODRIX_TEST_RECOVERY_NATIVE_SERVICE_FILE"] = str(profile)
            env["LC_ALL"] = "C"
            run_recovery_tests(source, lives, env, ["TestNativeControllerBackupSchedule"], ["./cmd/nodrix"])
            if interrupted:
                raise fixture.FixtureInterrupted(interrupted)
            print("RECOVERY_SCHEDULE_ACCEPTANCE_PASS", mode, flush=True)
            return
        target, target_dsn, _, target_env, target_port = setup(root, lives, pg, "target", destination_tls=mode == "tls", history=not preview_only and not management_only, operator_successor=operator_only and mode == "socket")
        if interrupted:
            raise fixture.FixtureInterrupted(interrupted)
        if management_only:
            # The exact source postmaster and all source cluster files are
            # removed between capture and observation. Keep only the
            # independently selected artifact and accepted manifests.
            artifacts = root / "management"
            artifacts.mkdir(mode=0o700)
            lives.append(fixture.Lifetime(artifacts))
            env = {k: v for k, v in os.environ.items() if not k.startswith("NODRIX_TEST_")}
            env["NODRIX_TEST_RECOVERY_MANAGEMENT_DIR"] = str(artifacts)
            if writer_only:
                env["NODRIX_TEST_RECOVERY_WRITER"] = "1"
                if writer_backhaul or writer_certificate or writer_stl_plain or writer_stl_tuning or writer_stl_protected:
                    env["NODRIX_TEST_RECOVERY_WRITER_BACKHAUL"] = "1"
                if writer_certificate:
                    env["NODRIX_TEST_RECOVERY_WRITER_CERTIFICATE"] = "1"
                if writer_stl_plain:
                    env["NODRIX_TEST_RECOVERY_WRITER_STL_PLAIN"] = "1"
                if writer_stl_tuning:
                    env["NODRIX_TEST_RECOVERY_WRITER_STL_TUNING"] = "1"
                if writer_stl_protected:
                    env["NODRIX_TEST_RECOVERY_WRITER_STL_PROTECTED"] = "1"
                # Preserve only the explicitly opted-in, independently
                # verified executable selection for this writer scenario.
                for key in ("NODRIX_TEST_PRE_LIFECYCLE_BINARY",
                            "NODRIX_TEST_PRE_LIFECYCLE_SHA256",
                            "NODRIX_TEST_PRE_BACKHAUL_BINARY",
                            "NODRIX_TEST_PRE_BACKHAUL_SHA256"):
                    if key in os.environ:
                        env[key] = os.environ[key]
            env["NODRIX_TEST_RECOVERY_MANAGEMENT_SOURCE_DSN"] = source_dsn
            # Full native socket image and compact native TLS image
            # exercise raw bytes and independently retained head proof.
            if mode == "tls":
                env["NODRIX_TEST_RECOVERY_MANAGEMENT_COMPACT"] = "1"
                if operator_only:
                    env["NODRIX_TEST_RECOVERY_OPERATOR_ADVANCED"] = "1"
            env["LC_ALL"] = "C"
            if profile:
                env["NODRIX_TEST_RECOVERY_NATIVE_SERVICE"] = "fixture-native"
                env["NODRIX_TEST_RECOVERY_NATIVE_SERVICE_FILE"] = str(profile)
            run_recovery_tests(source, lives, env, ["TestRestoredManagementCapture"], ["./internal/agent"])
            if operator_only and mode == "socket":
                run_recovery_tests(source, lives, env, ["TestNativeRecoveryOperatorLegacyCapture"], ["./cmd/nodrix"])
            source.close()
            lives.remove(source)
            if source.root.exists() or source.postgres.poll() != 0:
                raise RuntimeError("original source removal unverified")
            if interrupted:
                raise fixture.FixtureInterrupted(interrupted)
            print("RECOVERY_MANAGEMENT_SOURCE_UNAVAILABLE", mode, flush=True)
            env.pop("NODRIX_TEST_RECOVERY_MANAGEMENT_SOURCE_DSN")
            env.pop("NODRIX_TEST_RECOVERY_NATIVE_SERVICE", None)
            env.pop("NODRIX_TEST_RECOVERY_NATIVE_SERVICE_FILE", None)
            env["NODRIX_TEST_RECOVERY_MANAGEMENT_TARGET_DSN"] = target_env.get(
                "NODRIX_TEST_RECOVERY_RESTORE_TLS_DSN", target_dsn)
            if "NODRIX_TEST_RECOVERY_PREVIEW_NATIVE_FILE" in target_env:
                env["NODRIX_TEST_RECOVERY_PREVIEW_NATIVE_FILE"] = target_env["NODRIX_TEST_RECOVERY_PREVIEW_NATIVE_FILE"]
            if operator_only:
                run_recovery_tests(target, lives, env, ["TestNativeRecoveryOperator"], ["./cmd/nodrix"])
            else:
                run_recovery_tests(target, lives, env, ["TestRestoredManagementObserve"], ["./internal/agent"])
            if interrupted:
                raise fixture.FixtureInterrupted(interrupted)
            print("RECOVERY_OPERATOR_ACCEPTANCE_PASS" if operator_only else "RECOVERY_WRITER_ACCEPTANCE_PASS" if writer_only else "RECOVERY_MANAGEMENT_ACCEPTANCE_PASS", mode, flush=True)
            return
        env = os.environ.copy()
        for key in ("NODRIX_TEST_RECOVERY_RESTORE_TLS_DSN", "NODRIX_TEST_RECOVERY_PREVIEW_TLS_DSN", "NODRIX_TEST_RECOVERY_PREVIEW_BAD_AUTH_DSN",
                    "NODRIX_TEST_RECOVERY_PREVIEW_BAD_CA_DSN", "NODRIX_TEST_RECOVERY_PREVIEW_NATIVE_FILE"):
            env.pop(key, None)
        env.update(target_env)
        env["NODRIX_TEST_PG_DSN"] = source_dsn
        env["NODRIX_TEST_RECOVERY_RUNTIME_DSN"] = source_dsn.replace(
            "dbname=nodrix_stage_b_test_recovery_source",
            "dbname=nodrix_stage_b_test_recovery_runtime", 1)
        env["NODRIX_TEST_RECOVERY_RESTORE_DSN"] = target_dsn
        execution_dsn = target_env.get("NODRIX_TEST_RECOVERY_RESTORE_TLS_DSN", target_dsn)
        if not preview_only:
            env["NODRIX_TEST_RECOVERY_HISTORY_SOURCE_DSN"] = source_dsn.replace(
                "dbname=nodrix_stage_b_test_recovery_source",
                "dbname=nodrix_stage_b_test_recovery_history_source", 1)
            for suffix in ("full", "compact", "repeat"):
                env["NODRIX_TEST_RECOVERY_HISTORY_" + suffix.upper() + "_DSN"] = execution_dsn.replace(
                    "dbname=nodrix_stage_b_test_recovery_restore",
                    "dbname=nodrix_stage_b_test_recovery_history_" + suffix, 1)
        for suffix in ("rollback", "uncertain", "interrupted"):
            env["NODRIX_TEST_RECOVERY_RESTORE_" + suffix.upper() + "_DSN"] = execution_dsn.replace(
                "dbname=nodrix_stage_b_test_recovery_restore",
                "dbname=nodrix_stage_b_test_recovery_restore_" + suffix, 1)
        env["NODRIX_TEST_RECOVERY_PREVIEW_DSN"] = target_dsn.replace(
            "dbname=nodrix_stage_b_test_recovery_restore",
            "dbname=nodrix_stage_b_test_recovery_preview", 1)
        env["NODRIX_TEST_RECOVERY_PREVIEW_DENIED_DSN"] = target_dsn.replace(
            "dbname=nodrix_stage_b_test_recovery_restore",
            "dbname=nodrix_stage_b_test_recovery_preview_denied", 1)
        env["NODRIX_TEST_RECOVERY_PARTIAL_DSN"] = source_dsn.replace(
            "dbname=nodrix_stage_b_test_recovery_source", "dbname=nodrix_stage_b_test_recovery_partial", 1)
        env["NODRIX_TEST_RECOVERY_CLUSTER_PARTIAL_DSN"] = source_dsn.replace(
            "dbname=nodrix_stage_b_test_recovery_source", "dbname=nodrix_stage_b_test_recovery_cluster_partial", 1)
        for side in ("source", "target"):
            env["NODRIX_TEST_RECOVERY_GRANTOR_" + side.upper() + "_DSN"] = source_dsn.replace(
                "dbname=nodrix_stage_b_test_recovery_source",
                "dbname=nodrix_stage_b_test_recovery_grantor_" + side, 1)
        env["NODRIX_TEST_RECOVERY_DEPENDENCIES"] = "1"
        env["NODRIX_TEST_RECOVERY_CLUSTER_MUTATION"] = "1"
        env.pop("NODRIX_TEST_RECOVERY_NATIVE_SERVICE", None)
        env.pop("NODRIX_TEST_RECOVERY_NATIVE_SERVICE_FILE", None)
        if profile:
            env["NODRIX_TEST_RECOVERY_NATIVE_SERVICE"] = "fixture-native"
            env["NODRIX_TEST_RECOVERY_NATIVE_SERVICE_FILE"] = str(profile)
        # Exercise the real transport-policy builder for each actual
        # connected source, alongside the complete native restore matrix.
        env["PGGSSENCMODE"] = "prefer"
        env["LC_ALL"] = "C"
        tests = ["TestNativeLiveRecoverySource", "TestNativePartialRecoveryInventory",
                 "TestNativeUnavailableSourceCluster", "TestNativeUnresolvedMembershipGrantor",
                 "TestRestoreTargetExtensionAvailability", "TestRestoreClusterObservation",
                 "TestRestoreClusterConcurrentCatalog"]
        packages = ["./internal/controller", "./cmd/nodrix"]
        if not preview_only:
            env["NODRIX_TEST_RECOVERY_SCHEDULE_DSN"] = source_dsn.replace(
                "dbname=nodrix_stage_b_test_recovery_source",
                "dbname=nodrix_stage_b_test_recovery_schedule", 1)
            tests += ["TestNativeControllerBackupSchedule", "TestNativeDumpTransportPolicy", "TestControllerAgentPostgresTLS"]
            packages.append("./internal/agent")
        if history_only:
            # Requalify actual intake/pruning/migration, the new history
            # scope and configured scheduling; do not rerun unchanged
            # native restore failure-boundary/preflight experiments.
            env.pop("NODRIX_TEST_RECOVERY_RESTORE_DSN", None)
            tests = ["TestControllerAgentPostgresTLS", "TestNativeControllerBackupSchedule"]
            packages = ["./internal/agent", "./cmd/nodrix"]
        run_recovery_tests(source, lives, env, tests, packages)
        if interrupted:
            raise fixture.FixtureInterrupted(interrupted)
        protected = checked(str(pg / "psql"), "-X", "-At", "-v", "ON_ERROR_STOP=1",
                            "-h", str(target.root / "pgsock"), "-p", str(target_port), "-U", "fixture_admin",
                            "-d", "nodrix_stage_b_test_recovery_preview",
                            input=b"SELECT value FROM unrelated.evidence; SELECT to_regclass('public.controller_identity') IS NULL;")
        if protected.strip().splitlines() != [b"314", b"t"]:
            raise RuntimeError("preview changed protected destination evidence")
        print("RESTORE_PREFLIGHT_PROTECTED_TARGET_PASS", mode, flush=True)
        print("RECOVERY_HISTORY_ACCEPTANCE_PASS" if history_only else
              "RECOVERY_PREVIEW_ACCEPTANCE_PASS" if preview_only else "NATIVE_PG_RECOVERY_ACCEPTANCE_PASS", mode, flush=True)
    finally:
        failures = []
        for life in reversed(lives):
            try:
                life.close()
            except Exception as exc:
                failures.append(str(exc))
        signal.signal(signal.SIGTERM, old_term)
        signal.signal(signal.SIGINT, old_int)
        if failures:
            raise RuntimeError("private recovery fixture retained: " + "; ".join(failures))
        root.rmdir()
        print("RECOVERY_FIXTURE_REMOVED", mode, root, flush=True)


def main():
    if os.geteuid() == 0 or not __debug__:
        raise RuntimeError("run with assertions as an unprivileged worker")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", choices=("socket", "tls", "both"), default="both")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--preview-only", action="store_true",
                        help="run affected catalog/preview tests, not native database restore matrix")
    scope.add_argument("--schedule-only", action="store_true",
                       help="qualify scheduled native backup and Controller restart without repeating restore")
    scope.add_argument("--history-only", action="store_true",
                       help="qualify native history scope, real intake/pruning and scheduled backup")
    scope.add_argument("--storage-only", action="store_true",
                       help="qualify native read-only database storage observation")
    scope.add_argument("--management-only", action="store_true",
                       help="qualify restored management evidence with source cluster removed")
    scope.add_argument("--writer-only", action="store_true",
                       help="qualify explicitly selected writer handover after native source-unavailable restore")
    scope.add_argument("--operator-only", action="store_true",
                       help="qualify the local recovery commands on a native source-unavailable fixture")
    parser.add_argument("--writer-backhaul", action="store_true",
                        help="qualify the advanced native Backhaul writer contract with --writer-only")
    parser.add_argument("--writer-certificate", action="store_true",
                        help="qualify shared certificate history and advanced Backhaul with --writer-only")
    parser.add_argument("--writer-stl-plain", action="store_true",
                        help="qualify native STL configuration history with --writer-only")
    parser.add_argument("--writer-stl-tuning", action="store_true",
                        help="qualify native STL tuning history with --writer-only")
    parser.add_argument("--writer-stl-protected", action="store_true",
                        help="qualify native protected STL history with --writer-only")
    args = parser.parse_args()
    if (args.writer_backhaul or args.writer_certificate or args.writer_stl_plain or args.writer_stl_tuning or args.writer_stl_protected) and not args.writer_only:
        parser.error("writer variants require --writer-only")
    if sum([args.writer_certificate, args.writer_stl_plain, args.writer_stl_tuning, args.writer_stl_protected]) > 1:
        parser.error("select one extended writer variant per scenario")
    pg = Path(checked("pg_config", "--bindir").decode().strip())
    for mode in ("socket", "tls") if args.source == "both" else (args.source,):
        scenario(mode, pg, args.preview_only, args.schedule_only, args.history_only, args.storage_only, args.management_only, args.writer_only, args.operator_only, args.writer_backhaul, args.writer_certificate, args.writer_stl_plain, args.writer_stl_tuning, args.writer_stl_protected)
    print("RECOVERY_OPERATOR_ACCEPTANCE_COMPLETE" if args.operator_only else
          "RECOVERY_WRITER_ACCEPTANCE_COMPLETE" if args.writer_only else
          "RECOVERY_MANAGEMENT_ACCEPTANCE_COMPLETE" if args.management_only else
          "DATABASE_STORAGE_ACCEPTANCE_COMPLETE" if args.storage_only else
          "RECOVERY_HISTORY_ACCEPTANCE_COMPLETE" if args.history_only else
          "RECOVERY_SCHEDULE_ACCEPTANCE_COMPLETE" if args.schedule_only else
          "RECOVERY_PREVIEW_ACCEPTANCE_COMPLETE" if args.preview_only else "RECOVERY_ACCEPTANCE_COMPLETE", flush=True)


if __name__ == "__main__":
    main()
