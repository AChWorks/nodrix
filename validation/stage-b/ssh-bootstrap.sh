#!/usr/bin/env bash
# Private unprivileged SSH and PostgreSQL fixture. No real account,
# installed manager, production credentials or host package changes.
set -euo pipefail
umask 077
[[ $# == 2 && $(id -u) != 0 ]] || { echo "usage: $0 EXACT_NODRIX_BINARY SHA256 (unprivileged)" >&2; exit 2; }
binary=$(realpath "$1")
sha=$2
[[ -x $binary && $sha =~ ^[0-9a-f]{64}$ ]]
printf '%s  %s\n' "$sha" "$binary" | sha256sum -c -
pgbin=$(pg_config --bindir)
export PATH="$pgbin:$PATH"
root=$(mktemp -d -t nodrix-ssh-fixture-XXXXXXXX)
cleanup() {
    if [[ -e "$root/pg/postmaster.pid" ]]; then
        if ! pg_ctl -D "$root/pg" -m fast -w stop; then
            printf 'Private fixture cleanup unconfirmed: %s\n' "$root" >&2
            return 1
        fi
    fi
    rm -rf -- "$root"
}
trap cleanup EXIT
mkdir "$root/socket"
initdb -D "$root/pg" --auth=trust --no-locale -U "$(id -un)" >/dev/null
pg_ctl -D "$root/pg" -l "$root/pg.log" -o "-k $root/socket -c listen_addresses='' -p 5432" -w start >/dev/null
export PGHOST="$root/socket" PGPORT=5432 PGUSER
PGUSER=$(id -un)
for db in nodrix_stage_b_test_ssh_source nodrix_stage_b_test_ssh_restore nodrix_stage_b_test_ssh_flow; do
    createdb "$db"
done
export NODRIX_TEST_SSH_SOURCE_DSN="host=$PGHOST port=$PGPORT user=$PGUSER dbname=nodrix_stage_b_test_ssh_source sslmode=disable"
export NODRIX_TEST_SSH_RESTORE_DSN="host=$PGHOST port=$PGPORT user=$PGUSER dbname=nodrix_stage_b_test_ssh_restore sslmode=disable"
export NODRIX_TEST_SSH_FLOW_DSN="host=$PGHOST port=$PGPORT user=$PGUSER dbname=nodrix_stage_b_test_ssh_flow sslmode=disable"
export NODRIX_TEST_SSH_CANDIDATE="$binary" NODRIX_TEST_SSH_CANDIDATE_SHA256="$sha"
go test -race -count=1 -v ./internal/controller -run '^TestNativeSSHCredentialLifecycle$'
go test -race -count=1 -v ./cmd/nodrix -run '^TestSSHBootstrapCandidate$'
echo NATIVE_SSH_BOOTSTRAP_FIXTURE_COMPLETE
