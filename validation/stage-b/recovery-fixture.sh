#!/usr/bin/env bash
# Dedicated non-production two-cluster recovery qualification.
set -euo pipefail
case "${1:-}" in
    panel)
        profile=panel
        variable=NODRIX_PANEL_FIXTURE
        test_name=TestNativePanelManagement
        marker=PRIVATE_PANEL_FIXTURE_CLEANED
        ;;
    multipart)
        profile=multipart
        variable=NODRIX_MULTIPART_FIXTURE
        test_name=TestNativeMultipartRecovery
        marker=PRIVATE_MULTIPART_FIXTURE_CLEANED
        ;;
    *)
        printf 'Usage: %s panel|multipart\n' "$0" >&2
        exit 2
        ;;
esac
cd "$(dirname "$0")/../.."
pg_bin=${PG_BINDIR:-$(pg_config --bindir)}
export PATH="$pg_bin:$PATH"
root=$(mktemp -d "/tmp/nodrix-$profile-XXXXXXXX")
chmod 700 "$root"
cleanup() {
    local side
    for side in source target; do
        if [ -f "$root/$side/data/postmaster.pid" ]; then
            if ! "$pg_bin/pg_ctl" -D "$root/$side/data" -m fast -w stop; then
                printf 'FIXTURE_RETAINED %s (could not stop %s)\n' "$root" "$side" >&2
                exit 1
            fi
        fi
    done
    rm -rf -- "$root"
    printf '%s %s\n' "$marker" "$root"
}
trap cleanup EXIT
for side in source target; do
    mkdir -m 700 "$root/$side" "$root/$side/sock"
    "$pg_bin/initdb" -D "$root/$side/data" --locale=C --encoding=UTF8 --auth=trust --username=fixture_admin > "$root/$side/initdb.log"
    "$pg_bin/pg_ctl" -D "$root/$side/data" -l "$root/$side/postgres.log" -o "-c listen_addresses='' -k $root/$side/sock" -w start
    "$pg_bin/psql" -X -v ON_ERROR_STOP=1 -h "$root/$side/sock" -U fixture_admin postgres -c 'CREATE ROLE fixture_app LOGIN'
    "$pg_bin/createdb" -h "$root/$side/sock" -U fixture_admin -O fixture_app "nodrix_${profile}_$side"
done
env "$variable=$root" go test -v ./cmd/nodrix -run "^$test_name$" -count=1 -timeout=6m
