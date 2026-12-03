#!/usr/bin/env bash
# Private native probe and local API/CLI validation. Never needs host root.
set -euo pipefail
cd "$(dirname "$0")/../.."
root=$(mktemp -d /tmp/nodrix-probe-local-XXXXXXXX)
trap 'rm -rf -- "$root"; printf "PRIVATE_PROBE_FIXTURE_CLEANED %s\n" "$root"' EXIT
go build -trimpath -o "$root/nodrix" ./cmd/nodrix
go test -c -o "$root/cmd.test" ./cmd/nodrix
go test -c -o "$root/agent.test" ./internal/agent
NODRIX_REQUIRE_NATIVE_PING=1 "$root/agent.test" -test.v -test.run '^(TestNativeProbe|TestNativeICMPBindingContract|TestReachability)'
go test -v ./internal/evidence -run '^TestProbe' -count=1
NODRIX_LOCAL_PROBE_BIN="$root/nodrix" "$root/cmd.test" -test.v -test.run '^TestLocalProbeRouteAndCLI$'
NODRIX_LOCAL_PROBE_BIN="$root/nodrix" unshare --user --map-root-user "$root/cmd.test" -test.v -test.run '^TestLocalProbeRouteAndCLI$'
# The named devices and addresses below exist only inside disposable
# network namespaces. No host network or host grants are changed.
unshare --user --map-root-user --net sh -eu -c '
    ip link set lo up
    ip -6 addr add fe80::1/64 dev lo nodad
    NODRIX_ISOLATED_PROBE_SCOPE=1 "$1" -test.v -test.run "^TestNativeProbeIsolatedIPv6Scope$"
' sh "$root/agent.test"
unshare --user --map-root-user --net sh -eu -c '
    ip link set lo down
    ip link set lo name 127.0.0.1
    ip link set 127.0.0.1 up
    NODRIX_ISOLATED_PROBE_AMBIGUOUS=1 "$1" -test.v -test.run "^TestNativeProbeIsolatedAmbiguousInterface$"
' sh "$root/agent.test"
echo NATIVE_PROBE_BINDING_AND_LOCAL_ROUTE_PASS
