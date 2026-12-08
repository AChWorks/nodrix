# Stage A — bounded decision experiments

This directory is a disposable proving consumer, not NODRIX runtime, an installer, final schema, identity issuer or support claim. [ARCHITECTURE](../../docs/ARCHITECTURE.md) owns the selected initial implementation baseline; [Issue #1](https://github.com/AChWorks/nodrix/issues/1) and the integrating PR own observed evidence and gates.

**Historical evidence only (Owner decision 2026-12-08):** The AChrix/Bridge comparative experiments are concluded and excluded from ongoing NODRIX technology evaluation and required runtime validation. Preserve their exact reproduction below for evidence; do not run them as a routine acceptance gate or introduce their dependencies into the product. Current architecture and affected direct product tests govern.

## Scope and reproduction

Use an explicitly authorized non-production Linux workspace as a non-root user. No public bind, existing database/schema, host-wide package install, service restart, kernel/network change or production credential is required. All generated credentials, databases, backups and processes are synthetic and private. Reuse compatible tools already present; exact module and validation toolchain versions in these manifests are proof pins, not installed-host requirements.

Copy this directory's contents to the **lab** subdirectory of a short, empty, private absolute task directory (no spaces; Unix socket path length matters). Create the `SCOPE` marker, separate module/build caches and temporary directory inside it. The recorded Dev path is in Issue #1. Example after choosing a new authorized task path:

```bash
# LAB and SOURCE must be explicitly selected absolute paths.
mkdir -m 700 "$LAB"
mkdir "$LAB/lab" "$LAB/cache" "$LAB/mod" "$LAB/tmp"
printf 'NODRIX Stage A isolated validation only\n' > "$LAB/SCOPE"
cp -a "$SOURCE/." "$LAB/lab/"
export GOWORK=off GOMODCACHE="$LAB/mod" GOCACHE="$LAB/cache" TMPDIR="$LAB/tmp"
# Use a compatible available Go toolchain; the reference proof used 1.27.3.
export GOTOOLCHAIN=go1.27.3
(cd "$LAB/lab/local" && go mod verify && go vet ./... && go test -v -count=1 ./...)
(cd "$LAB/lab/local" && go test -race -count=1 ./...)
(cd "$LAB/lab/foundation" && go mod verify && go vet ./... && go test -c -o "$LAB/foundation.test")
(cd "$LAB/lab/controller" && go mod verify && go vet ./... && go test -race -c -o "$LAB/controller.test")
"$LAB/foundation.test" -test.v -test.run '^TestFoundationPolicyAndInstallation$'
```

The Foundation fixture consumes normal, checksum-verified Go modules from [AChrix commit 91b1575](https://github.com/AChWorks/achrix/tree/91b15756d4923fef8931352cea1ce60b8ed06ad2), not copied or patched upstream code. The local fixture also consumes that Bridge version with the official MCP SDK and pure-Go SQLite. The independent controller fixture imports pgx only, with no AChrix module or SQLite dependency. The SQLite/Bridge controller-shaped fixture is historical adapter-independence evidence, not a supported alternate Controller database.

For real PostgreSQL comparison, arrange compatible **task-local references** to the native server/client binaries and share files:

- The reference 17.12 case (incompatible with AChrix, compatible with the direct Controller fixture) extracted authenticated Debian packages `postgresql-17`, `postgresql-client-17` and `libpq5` (without installing them) into `$LAB/pg`. Its binary path is `pg/usr/lib/postgresql/17/bin`, shared data `pg/usr/share/postgresql/17`, and optional private library path `pg/usr/lib/x86_64-linux-gnu`. Reuse existing compatible executable/share paths via task-local references if available.
- The reference 18.6 case reused AChrix's [checksum-pinned native validation setup](https://github.com/AChWorks/achrix/blob/91b15756d4923fef8931352cea1ce60b8ed06ad2/scripts/setup-validation-postgres.sh) in `$LAB/pg18`, with existing or task-local compiler/build dependencies. Use already installed compatible PostgreSQL 18 server/client binaries via private references instead when available; no system installation or upgrade is required. The script expects `pg18/install/bin` and `pg18/install/share/postgresql`.

```bash
cd "$LAB"
bash lab/run-pg.sh 17              # AChrix rejects this major before owned schema changes
bash lab/run-pg.sh 18              # compatible AChrix install and restore
bash lab/run-pg.sh 17 controller   # direct PostgreSQL Controller experiment and restore
bash lab/run-pg.sh 18 controller   # same experiment on another real major
```

The direct Controller profile creates an isolated database and a non-superuser role, verifies the role lacks CONNECT on the synthetic unrelated database, and exercises native dump/restore. This is a laboratory database-ownership profile, not the final runtime/migration privilege or production authentication design. Each run creates a fresh private cluster directory and Unix socket, disables TCP listening, starts and stops only its own instance, and verifies the unrelated synthetic database and server identity. It leaves synthetic files for evidence; discard only the verified task-owned data after use. Never point the fixture at an existing database or substitute a production DSN. For the race profile, build a separate Foundation test binary with `go test -race -c -o "$LAB/foundation-race.test"` from the Foundation fixture directory, then use `NODRIX_LAB_FOUNDATION_BIN="$LAB/foundation-race.test" bash lab/run-pg.sh 18`.

The optional engine fixture is a separate loopback HTTP process, launched by a task-owned supervisor; `python3 lab/engine_fixture.py engine.ready` publishes its ephemeral port in a fresh private file. Verify its real response before and after a separate management process exits, then stop that exact supervised process. It is not a tunnel or a boot persistence test.

## What the fixtures establish

- Real WAL/FULL SQLite commits, retained operation/claim state across an actual subprocess crash after a file effect and before its receipt, in-flight conflict and disjoint claim behavior, stale/fingerprint/replay checks, explicit readback, forward migration/rollback and retained backup. The fixture is not a production multi-process lock or power-loss guarantee.
- Actual TLS loopback, one-use enrollment, distinct persistent node credentials, reconnect, incompatible fixture protocol, real Linux Unix peer identity, two independently running instances sharing an unchanged executable, missing path and changed artifact identity.
- Real AChrix Core/Identity/Audit with PostgreSQL 18, account/session and live grant behavior, native restore, MCP using the official SDK, rejection of real PostgreSQL 17 and fixed module settings. Current migration re-entry is not a claim of upgrade from every historical AChrix version.
- Direct pgx on real PostgreSQL 17.12 and 18.6: two independent transactions hold disjoint job row claims using SKIP LOCKED, stale generation and duplicate receipt rejection, atomic policy/evidence including rollback on a constraint conflict, transactional failed-DDL rollback and forward migration, dedicated non-superuser role and native restore of jobs/receipts/settings/evidence/schema. The synthetic foreign DB remains unchanged and server PID stays the same; the application role lacks CONNECT to that foreign database. This proves representative primitives and compatibility, not full queue fairness, actual Agent effects, production isolation or scale.
- The hybrid SQLite/Bridge fixture uses one typed operation, live persistent grants and setting/receipt transactions through direct invocation, actual HTTPS and MCP; tests denial, audience/expiry and revocation. It does **not** implement production login, token issuance, offline delegation to different OS users, remote attestation, node credential rotation or a supported public protocol. Fixture token semantics and small test counts are not product policy.
- Receipt-shaped timing is a narrow sequential synchronous-commit observation, not equal complete authentication feature sets, a scale benchmark or a universal engine/storage speed claim. Actual network paths, STL/Backhaul, full node reboot, disk-full/power loss, alternate relay, offline release trust, production authorization and installed-host support remain in their designated implementation stages.
