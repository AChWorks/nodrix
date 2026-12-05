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
    cp -- "$stl" "$target/usr/local/bin/stl"
    chmod 555 "$target/usr/local/bin/stl"
    printf '%s  %s\n' "$digest" "$target/usr/local/bin/stl" | sha256sum -c -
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
worker a -phase create
# Deliberate operator-local transfer between only these disposable roots.
# Never print, parse, centralize or expose the original protected bytes.
for id in lnk_11111111111111111111111111111111 lnk_22222222222222222222222222222222; do
    install -m 600 "$root/a/fixture/$id.handoff" "$root/b/fixture/$id.handoff"
done
worker b -phase import
worker a -phase adopt
worker b -phase adopt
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
print("WG_DIRECTIONAL_TCP_UDP_PASS", label, json.dumps(v), flush=True)
PY
}
traffic wg wg symmetric
worker a -phase route -select gre -label a-gre
traffic gre wg gre-forward-wg-reverse
worker a -phase route -select wg -label a-wg
worker b -phase route -select gre -label b-gre
traffic wg gre wg-forward-gre-reverse
worker b -phase route -select wg -label b-wg
worker a -phase repair
traffic wg wg repaired
worker a -phase cleanup
worker b -phase cleanup
for side in a b; do
    kill "${pid[$side]}"
    wait "${pid[$side]}" || [[ $? == 143 ]]
done
echo WG_PRIVATE_NAMESPACES_REAPED
