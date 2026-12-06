#!/usr/bin/env bash
# Actual released provider, isolated private user/mount/PID/network namespaces.
# No host-root invocation, installed unit, provider State, or host NIC mutation.
set -euo pipefail
if [[ ${1:-} != --private ]]; then
    [[ $# == 3 && $(id -u) != 0 ]] || { echo "usage: $0 VERIFIED_STL SHA256 SELECTED_WG_BINARY (unprivileged)" >&2; exit 2; }
    stl=$(realpath "$1")
    digest=$2
    wg=$(realpath "$3")
    [[ $digest =~ ^[0-9a-f]{64}$ && -x $stl && -x $wg ]]
    printf '%s  %s\n' "$digest" "$stl" | sha256sum -c -
    root=$(mktemp -d -t nodrix-wg-native-XXXXXXXX)
    trap 'rm -rf -- "$root"' EXIT
    export CGO_ENABLED=0
    go build -o "$root/worker" validation/stage-b/stl-wireguard-native.go
    go build -o "$root/nodrix" ./cmd/nodrix
    # Optional composed-service acceptance reuses the same verified links,
    # route changes and namespace ownership. Explicit published artifacts
    # are selected independently of the installed host.
    if [[ ${NODRIX_TEST_COMPOSED_SERVICES:-} == 1 ]]; then
        for role in FRPS FRPC BACKHAUL; do
            path_var=NODRIX_TEST_${role}_BINARY
            sha_var=NODRIX_TEST_${role}_SHA256
            test -x "${!path_var}"
            [[ ${!sha_var} =~ ^[0-9a-f]{64}$ ]]
            printf '%s  %s\n' "${!sha_var}" "${!path_var}" | sha256sum -c -
        done
        go test -c -o "$root/services.test" ./internal/engine
    fi
    owner=$(basename "$root")
    hostns=$(readlink /proc/self/ns/net)
    # The private PID namespace owns all descendants. It is torn down
    # before outer cleanup touches the fixture's directories.
    unshare --user --map-root-user --mount --net --pid --fork --mount-proc \
        bash "$0" --private "$root" "$stl" "$digest" "$wg" "$owner" "$hostns"
    echo WG_NATIVE_FIXTURE_COMPLETE
    exit
fi
shift
[[ $# == 6 && $(id -u) == 0 ]]
root=$1; stl=$2; digest=$3; wg=$4; owner=$5; hostns=$6
read -r inside outside count < /proc/self/uid_map
[[ $inside == 0 && $outside != 0 && $count == 1 ]]
[[ $(readlink /proc/self/ns/net) != "$hostns" && $(basename "$root") == "$owner" ]]
mount --make-rprivate /
umask 077
export PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
declare -A pid netns
copy_tool() {
    local src=$1 dst=$2 target=$3
    mkdir -p "$target$(dirname "$dst")"
    cp -L -- "$src" "$target$dst"
    chmod 755 "$target$dst"
    local lib
    while IFS= read -r lib; do
        [[ -n $lib ]] || continue
        cp -L --parents -- "$lib" "$target"
    done < <(ldd "$src" 2>/dev/null | awk '$2=="=>" && $3 ~ /^\// {print $3} $1 ~ /^\// {print $1}')
}
for side in a b; do
    target="$root/$side"
    mkdir -p "$target"/{fixture,usr/local/bin,usr/sbin,usr/bin,run,root,proc,sys,dev,etc,var/lib/simple-tun-link,tmp}
    chmod 700 "$target/fixture" "$target/var/lib/simple-tun-link"
    chmod 1777 "$target/tmp"
    cp -- "$root/worker" "$target/fixture/worker"
    cp -- "$root/nodrix" "$target/fixture/nodrix"
    printf '{"node":"fixture-%s","epoch":"fixture-epoch","journal":"/fixture/journal.db","socket":"/fixture/agent.sock","request_bytes":1048576,"effect_timeout":"20s","stl":{"Binary":"/usr/local/bin/stl","IP":"/usr/sbin/ip","Digest":"%s"},"route_bindings":true,"logical_address_ip":"/usr/sbin/ip"}\n' "$side" "$digest" > "$target/fixture/agent.json"
    cp -- "$stl" "$target/usr/local/bin/stl"
    chmod 555 "$target/usr/local/bin/stl"
    printf '%s  %s\n' "$digest" "$target/usr/local/bin/stl" | sha256sum -c -
    if [[ ${NODRIX_TEST_COMPOSED_SERVICES:-} == 1 ]]; then
        cp -- "$root/services.test" "$target/fixture/services.test"
        role=FRPS
        name=frps
        [[ $side == a ]] || { role=FRPC; name=frpc; }
        path_var=NODRIX_TEST_${role}_BINARY
        sha_var=NODRIX_TEST_${role}_SHA256
        cp -- "${!path_var}" "$target/usr/local/bin/$name"
        cp -- "$NODRIX_TEST_BACKHAUL_BINARY" "$target/usr/local/bin/backhaul"
        chmod 555 "$target/usr/local/bin/$name" "$target/usr/local/bin/backhaul"
        printf '%s  %s\n' "${!sha_var}" "$target/usr/local/bin/$name" | sha256sum -c -
        printf '%s  %s\n' "$NODRIX_TEST_BACKHAUL_SHA256" "$target/usr/local/bin/backhaul" | sha256sum -c -
    fi
    copy_tool "$wg" /usr/bin/wg "$target"
    for name in ip ss iptables ip6tables modprobe ping sysctl; do
        path=$(command -v "$name")
        case "$name" in ip|iptables|ip6tables|modprobe|sysctl) dst="/usr/sbin/$name";; *) dst="/usr/bin/$name";; esac
        copy_tool "$path" "$dst" "$target"
    done
    # The selected iptables frontend loads its ordinary installed modules.
    # Copy just the native xtables extension directory, not system state.
    for modules in /usr/lib/*/xtables; do
        [[ -d $modules ]] || continue
        mkdir -p "$target$(dirname "$modules")"
        cp -RL --preserve=mode,timestamps -- "$modules" "$target$modules"
    done
    printf 'root:x:0:0:root:/root:/bin/sh\n' > "$target/etc/passwd"
    printf 'root:x:0:\n' > "$target/etc/group"
    for file in /etc/protocols /etc/services; do
        [[ ! -f $file ]] || cp -- "$file" "$target/etc/"
    done
    printf '%s\n' "$owner" > "$target/fixture/owner"
    mount --bind /proc "$target/proc"
    for name in null random urandom; do
        touch "$target/dev/$name"
        mount --bind "/dev/$name" "$target/dev/$name"
    done
    unshare --net sh -c 'printf ready > "$1"; exec sleep infinity' sh "$target/namespace-ready" &
    pid[$side]=$!
    for attempt in {1..100}; do
        [[ ! -f $target/namespace-ready ]] || break
        kill -0 "${pid[$side]}"
        sleep .05
    done
    test -f "$target/namespace-ready"
    netns[$side]=$(readlink "/proc/${pid[$side]}/ns/net")
    [[ ${netns[$side]} != "$hostns" && ${netns[$side]} != "$(readlink /proc/self/ns/net)" ]]
    nsenter -t "${pid[$side]}" -n mount -t sysfs sysfs "$target/sys"
done
[[ ${netns[a]} != "${netns[b]}" ]]
ip link add ndx-a type veth peer name ndx-b
ip link set ndx-a netns "${pid[a]}"
ip link set ndx-b netns "${pid[b]}"
for side in a b; do
    nsenter -t "${pid[$side]}" -n ip link set lo up
    nsenter -t "${pid[$side]}" -n ip link set "ndx-$side" up
    addr=192.0.2.1
    [[ $side == a ]] || addr=192.0.2.2
    nsenter -t "${pid[$side]}" -n ip address add "$addr/24" dev "ndx-$side"
    # Loose RPF for fixture-only asymmetric ingress, no host-wide write.
    nsenter -t "${pid[$side]}" -n sysctl -w net.ipv4.conf.all.rp_filter=2 net.ipv4.conf.default.rp_filter=2 >/dev/null
done
worker() {
    local side=$1
    shift
    NODRIX_WG_FIXTURE_OWNER="$owner" NODRIX_WG_FIXTURE_NETNS="${netns[$side]}" \
        nsenter -t "${pid[$side]}" -n chroot "$root/$side" /fixture/worker -side "$side" -sha256 "$digest" "$@"
}
composed() {
    local side=$1 phase=$2
    NODRIX_WG_FIXTURE_OWNER="$owner" NODRIX_WG_FIXTURE_NETNS="${netns[$side]}" \
        NODRIX_COMPOSED_SIDE="$side" NODRIX_COMPOSED_PHASE="$phase" \
        nsenter -t "${pid[$side]}" -n chroot "$root/$side" /fixture/services.test -test.run '^TestComposedNativeNode$' -test.v -test.timeout 6m
}
wait_service_marker() {
    local side=$1 marker=$2 process=$3
    for attempt in {1..200}; do
        [[ ! -f $root/$side/fixture/$marker ]] || return 0
        kill -0 "$process"
        sleep .1
    done
    echo "fixture service marker not observed: $side/$marker" >&2
    return 1
}
worker a -phase create
# Deliberate operator-local transfer between only these disposable roots.
# Never print, parse, centralize or expose the original protected bytes.
for id in lnk_11111111111111111111111111111111 lnk_22222222222222222222222222222222; do
    install -m 600 "$root/a/fixture/$id.handoff" "$root/b/fixture/$id.handoff"
done
worker b -phase import
worker a -phase adopt-local
worker b -phase adopt-local
worker a -phase adopt
worker b -phase adopt
# Verify exact selected pause across separate native worker/Journal opens.
worker a -phase lifecycle-stop
worker a -phase lifecycle-resume
if [[ ${NODRIX_TEST_COMPOSED_SERVICES:-} == 1 ]]; then
    composed a prepare
    mkdir -m 700 "$root/b/fixture/credentials"
    for name in composed-token composed-certificate backhaul-token; do
        install -m 600 "$root/a/fixture/credentials/$name" "$root/b/fixture/credentials/$name"
    done
    composed a serve &
    service_a=$!
    wait_service_marker a services-ready "$service_a"
    composed b serve &
    service_b=$!
    wait_service_marker b services-ready "$service_b"
fi
traffic() {
    local a=$1 b=$2 label=$3 p
    worker a -phase verify-fib -select "$a"
    worker b -phase verify-fib -select "$b"
    worker a -phase counters > "$root/a-before.json"
    worker b -phase counters > "$root/b-before.json"
    worker b -phase receive -label "$label" &
    p=$!
    for attempt in {1..100}; do
        [[ ! -f $root/b/fixture/ready-$label ]] || break
        kill -0 "$p"
        sleep .05
    done
    test -f "$root/b/fixture/ready-$label"
    worker a -phase send -label "$label"
    wait "$p"
    worker a -phase counters > "$root/a-after.json"
    worker b -phase counters > "$root/b-after.json"
    counter_delta "$a" "$b" "WG_DIRECTIONAL_TCP_UDP_PASS $label"
}
counter_delta() {
    local a=$1 b=$2 label=$3
    python3 - "$root" "$a" "$b" "$label" <<'PY'
import json, pathlib, sys
root, af, bf, label = pathlib.Path(sys.argv[1]), *sys.argv[2:]
ids = {"wg":"lnk_11111111111111111111111111111111", "gre":"lnk_33333333333333333333333333333333"}
def delta(side, name, field):
    before=json.loads((root/f"{side}-before.json").read_text())
    after=json.loads((root/f"{side}-after.json").read_text())
    return after[ids[name]][field]-before[ids[name]][field]
v={"a_tx":delta("a",af,"TX"), "b_rx":delta("b",af,"RX"),
   "b_tx":delta("b",bf,"TX"), "a_rx":delta("a",bf,"RX")}
assert all(n>0 for n in v.values()), v
print(label, json.dumps(v), flush=True)
PY
}
service_traffic() {
    [[ ${NODRIX_TEST_COMPOSED_SERVICES:-} == 1 ]] || return 0
    local a=$1 b=$2 label=$3
    worker a -phase verify-fib -select "$a"
    worker b -phase verify-fib -select "$b"
    worker a -phase counters > "$root/a-before.json"
    worker b -phase counters > "$root/b-before.json"
    composed a probe
    worker a -phase counters > "$root/a-after.json"
    worker b -phase counters > "$root/b-after.json"
    counter_delta "$a" "$b" "COMPOSED_DIRECTIONAL_COUNTERS_PASS $label"
}
service_traffic wg wg symmetric
traffic wg wg symmetric
worker a -phase route -select gre -label a-gre
service_traffic gre wg gre-forward-wg-reverse
traffic gre wg gre-forward-wg-reverse
worker a -phase route -select wg -label a-wg
worker b -phase route -select gre -label b-gre
service_traffic wg gre wg-forward-gre-reverse
traffic wg gre wg-forward-gre-reverse
worker b -phase route -select wg -label b-wg
if [[ ${NODRIX_TEST_COMPOSED_SERVICES:-} == 1 ]]; then
    touch "$root/b/fixture/frp-stop"
    wait_service_marker b frp-stopped "$service_b"
    composed a frp-absent
    touch "$root/b/fixture/frp-resume"
    wait_service_marker b frp-resumed "$service_b"
    service_traffic wg wg frp-reconnect
    touch "$root/b/fixture/backhaul-stop"
    wait_service_marker b backhaul-stopped "$service_b"
    composed a backhaul-client-stopped
    touch "$root/b/fixture/backhaul-resume"
    wait_service_marker b backhaul-resumed "$service_b"
    service_traffic wg wg backhaul-reconnect
    touch "$root/b/fixture/services-stop"
    wait "$service_b"
    touch "$root/a/fixture/services-stop"
    wait "$service_a"
    echo COMPOSED_SERVICES_COMPLETE
fi
worker a -phase repair
traffic wg wg repaired
worker a -phase cleanup
worker b -phase cleanup
for side in a b; do
    kill "${pid[$side]}"
    wait "${pid[$side]}" || [[ $? == 143 ]]
done
echo WG_PRIVATE_NAMESPACES_REAPED
