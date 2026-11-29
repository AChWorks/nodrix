#!/bin/bash
# Use only extracted/build task-owned PostgreSQL binaries and a fresh private socket.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
test -f "$root/SCOPE"
test "$(id -u)" != 0
export NODRIX_LAB_ROOT="$root"
mode=${1:?17 or 18}
profile=${2:-foundation}
case "$profile" in foundation|controller) ;; *) exit 2;; esac
case "$mode" in
  17) bin="$root/pg/usr/lib/postgresql/17/bin"; share="$root/pg/usr/share/postgresql/17"; export LD_LIBRARY_PATH="$root/pg/usr/lib/x86_64-linux-gnu";;
  18) bin="$root/pg18/install/bin"; share="$root/pg18/install/share/postgresql";;
  *) exit 2;;
esac
test -x "$bin/postgres"
if [[ "$profile" == controller ]]; then
 consumer="${NODRIX_LAB_CONTROLLER_BIN:-$root/controller.test}"
else
 consumer="${NODRIX_LAB_FOUNDATION_BIN:-$root/foundation.test}"
fi
case "$consumer" in "$root"/*) ;; *) echo "fixture binary must be task-local" >&2; exit 2;; esac
test -x "$consumer"
run=$(mktemp -d "$root/pg-$mode-run.XXXXXX")
sock="$run/s"; mkdir -m 700 "$sock"
export PGHOST="$sock" PGPORT=55432 PGUSER="$(id -un)"
unset PGPASSWORD PGDATABASE PGSERVICE PGSERVICEFILE PGOPTIONS PGHOSTADDR PGPASSFILE PGSSLMODE
export PGSSLMODE=disable
"$bin/postgres" --version
"$bin/initdb" -D "$run/data" -L "$share" --auth=trust --locale=C --encoding=UTF8 > "$run/init.log" 2>&1
cleanup(){
 if [[ -f "$run/data/postmaster.pid" ]] && "$bin/pg_ctl" -D "$run/data" status >/dev/null 2>&1; then "$bin/pg_ctl" -D "$run/data" -w -m fast stop; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
"$bin/pg_ctl" -D "$run/data" -w -l "$run/postgres.log" -o "-k $sock -p $PGPORT -c listen_addresses='' -c unix_socket_permissions=0700 -c fsync=on -c synchronous_commit=on -c max_connections=20 -c shared_buffers=32MB" start
pid=$(head -1 "$run/data/postmaster.pid")
"$bin/createdb" nodrix_stage_a_foreign
"$bin/psql" -X -v ON_ERROR_STOP=1 -d nodrix_stage_a_foreign -c "CREATE TABLE witness(v text); INSERT INTO witness VALUES('foreign-untouched')"
if [[ "$profile" == foundation ]]; then
 "$bin/createdb" nodrix_stage_a_main
 export NODRIX_LAB_DSN="host=$PGHOST port=$PGPORT user=$PGUSER dbname=nodrix_stage_a_main sslmode=disable"
fi
if [[ "$profile" == controller ]]; then
 "$bin/psql" -X -v ON_ERROR_STOP=1 -d postgres -c 'CREATE ROLE nodrix_stage_a_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE; REVOKE CONNECT ON DATABASE nodrix_stage_a_foreign FROM PUBLIC'
 "$bin/createdb" -O nodrix_stage_a_app nodrix_stage_a_controller
 NODRIX_LAB_DSN="host=$PGHOST port=$PGPORT user=nodrix_stage_a_app dbname=nodrix_stage_a_controller sslmode=disable" NODRIX_LAB_MODE=fresh "$consumer" -test.v -test.run '^TestControllerStore$' -test.timeout=60s
 "$bin/pg_dump" -Fc -f "$run/controller.dump" nodrix_stage_a_controller
 "$bin/createdb" -O nodrix_stage_a_app nodrix_stage_a_controller_restore
 "$bin/pg_restore" --exit-on-error -d nodrix_stage_a_controller_restore "$run/controller.dump"
 NODRIX_LAB_DSN="host=$PGHOST port=$PGPORT user=nodrix_stage_a_app dbname=nodrix_stage_a_controller_restore sslmode=disable" NODRIX_LAB_MODE=restore "$consumer" -test.v -test.run '^TestControllerStore$' -test.timeout=60s
elif [[ "$mode" == 17 ]]; then
 NODRIX_LAB_MODE=unsupported "$consumer" -test.v -test.run '^TestFoundationConsumer$' -test.timeout=60s
else
 # Synthetic fixture credential, never logged and never used outside this private cluster.
 export NODRIX_LAB_PASSWORD=$(python3 -c 'import secrets;print(secrets.token_hex(32))')
 NODRIX_LAB_MODE=fresh "$consumer" -test.v -test.run '^TestFoundationConsumer$' -test.timeout=60s
 "$bin/pg_dump" -Fc -f "$run/backup.dump" nodrix_stage_a_main
 "$bin/createdb" nodrix_stage_a_restore
 NODRIX_LAB_DSN="host=$PGHOST port=$PGPORT user=$PGUSER dbname=nodrix_stage_a_restore sslmode=disable"
 "$bin/pg_restore" --exit-on-error -d nodrix_stage_a_restore "$run/backup.dump"
 NODRIX_LAB_MODE=restore "$consumer" -test.v -test.run '^TestFoundationConsumer$' -test.timeout=60s
fi
test "$(head -1 "$run/data/postmaster.pid")" = "$pid"
test "$("$bin/psql" -XAt -d nodrix_stage_a_foreign -c 'SELECT v FROM witness')" = foreign-untouched
echo "PASS shared database instance reused, foreign database unchanged, no restart"
du -sh "$run/data"
grep -E 'VmRSS:' "/proc/$pid/status"
echo "Test data directory: $run"
