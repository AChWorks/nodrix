#!/usr/bin/env bash
# Dedicated non-production two-cluster management panel qualification.
set -euo pipefail
cd "$(dirname "$0")/../.."
pg_bin=${PG_BINDIR:-$(pg_config --bindir)}
export PATH="$pg_bin:$PATH"
root=$(mktemp -d /tmp/nodrix-panel-XXXXXXXX)
chmod 700 "$root"
cleanup() {
    for side in source target; do
        if [ -f "$root/$side/data/postmaster.pid" ]; then
            "$pg_bin/pg_ctl" -D "$root/$side/data" -m fast -w stop || return
        fi
    done
    rm -rf -- "$root"
    printf 'PRIVATE_PANEL_FIXTURE_CLEANED %s\n' "$root"
}
trap cleanup EXIT
for side in source target; do
    mkdir -m 700 -p "$root/$side/sock"
    "$pg_bin/initdb" -D "$root/$side/data" --locale=C --encoding=UTF8 --auth=trust --username=fixture_admin > "$root/$side/initdb.log"
    "$pg_bin/pg_ctl" -D "$root/$side/data" -l "$root/$side/postgres.log" -o "-c listen_addresses='' -k $root/$side/sock" -w start
    "$pg_bin/psql" -X -v ON_ERROR_STOP=1 -h "$root/$side/sock" -U fixture_admin postgres -c 'CREATE ROLE fixture_app LOGIN'
    "$pg_bin/createdb" -h "$root/$side/sock" -U fixture_admin -O fixture_app "nodrix_panel_$side"
done
NODRIX_PANEL_FIXTURE="$root" go test -v ./cmd/nodrix -run '^TestNativePanelManagement$' -count=1 -timeout=6m
