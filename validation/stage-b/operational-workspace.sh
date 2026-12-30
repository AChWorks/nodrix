#!/usr/bin/env bash
# Isolated Controller PostgreSQL and owner UI/API qualification.
set -euo pipefail
cd "$(dirname "$0")/../.."
pg_bin=${PG_BINDIR:-$(pg_config --bindir)}
export PATH="$pg_bin:$PATH"
root=$(mktemp -d /tmp/nodrix-ops-XXXXXXXX)
chmod 700 "$root"
cleanup() {
    if [ -f "$root/data/postmaster.pid" ]; then
        "$pg_bin/pg_ctl" -D "$root/data" -m fast -w stop || return
    fi
    rm -rf -- "$root"
    printf 'OPERATIONAL_FIXTURE_CLEANED %s\n' "$root"
}
trap cleanup EXIT
mkdir -m 700 "$root/sock"
"$pg_bin/initdb" -D "$root/data" --locale=C --encoding=UTF8 --auth=trust --username=fixture_admin > "$root/initdb.log"
"$pg_bin/pg_ctl" -D "$root/data" -l "$root/postgres.log" -o "-c listen_addresses='' -k $root/sock" -w start
"$pg_bin/psql" -X -v ON_ERROR_STOP=1 -h "$root/sock" -U fixture_admin postgres -c 'CREATE ROLE fixture_app LOGIN'
go build -trimpath -o "$root/nodrix" ./cmd/nodrix
if [ "${1:-}" != "--access-only" ]; then
"$pg_bin/createdb" -h "$root/sock" -U fixture_admin -O fixture_app nodrix_ops
NODRIX_OPS_BIN="$root/nodrix" NODRIX_OPS_FIXTURE="$root" go test -v ./cmd/nodrix -run '^TestNativeOperationalWorkspace$' -count=1 -timeout=9m
"$pg_bin/createdb" -h "$root/sock" -U fixture_admin -O fixture_app nodrix_stage_b_test_updates_panel
NODRIX_TEST_UPDATES_PANEL_DSN="postgresql://fixture_app@/nodrix_stage_b_test_updates_panel?host=$root/sock&sslmode=disable" go test -v ./cmd/nodrix -run '^TestPanelReleaseUpdatePostgres$' -count=1 -timeout=3m
"$pg_bin/createdb" -h "$root/sock" -U fixture_admin -O fixture_app nodrix_stage_b_test_native_edit_tui
NODRIX_TEST_NATIVE_EDIT_TUI_DSN="postgresql://fixture_app@/nodrix_stage_b_test_native_edit_tui?host=$root/sock&sslmode=disable" go test -race -v ./cmd/nodrix -run '^TestNativeConfigurationOperatorPG$' -count=1 -timeout=3m
fi
"$pg_bin/createdb" -h "$root/sock" -U fixture_admin -O fixture_app nodrix_stage_b_test_access
NODRIX_TEST_ACCESS_DSN="postgresql://fixture_app@/nodrix_stage_b_test_access?host=$root/sock&sslmode=disable" go test -race -v ./internal/controller -run '^TestNativeDelegatedAccess$' -count=1 -timeout=5m

"$pg_bin/createdb" -h "$root/sock" -U fixture_admin -O fixture_app nodrix_access_runtime
NODRIX_OPS_BIN="$root/nodrix" NODRIX_OPS_FIXTURE="$root" go test -race -v ./cmd/nodrix -run '^TestNative(AccessRuntime|PreparedAgentRuntime)$' -count=1 -timeout=2m
"$pg_bin/createdb" -h "$root/sock" -U fixture_admin -O fixture_app nodrix_stage_b_test_recovery_source
NODRIX_TEST_STORAGE_DSN="postgresql://fixture_app@/nodrix_stage_b_test_recovery_source?host=$root/sock&sslmode=disable" go test -race -v ./internal/controller -run '^TestNativeControllerStorageInspection$' -count=1 -timeout=2m
