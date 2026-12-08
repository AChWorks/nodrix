#!/usr/bin/env bash
# Run only within the explicitly authorized dedicated guest. All native
# effects are in disposable per-endpoint network/mount namespaces.
set -euo pipefail
[[ $# == 3 && $(id -u) == 0 && $(cat /root/nodrix-lab/SCOPE) == 'AChWorks/nodrix#1 dedicated lab' ]]
stl=$(realpath "$1"); sha=$2; testbin=$(realpath "$3")
[[ $sha =~ ^[0-9a-f]{64}$ && -x $stl && -x $testbin ]]
printf '%s  %s\n' "$sha" "$stl" | sha256sum -c -
root=$(mktemp -d /root/nodrix-lab/r1-plain-XXXXXXXX)
prefix=ndp-${root##*-}
declare -a names=()
cleanup() {
    for name in "${names[@]}"; do ip netns del "$name" || true; done
    rm -rf -- "$root"
}
trap cleanup EXIT
umask 077
fail=0
n=0
modes=(gre gre-fou gre-gue ipip ipip-fou ipip-gue l2tpv3)
if [[ ${NODRIX_TEST_STL_TUNING:-} == 1 || ${NODRIX_TEST_STL_WG_RETIRE:-} == 1 || ${NODRIX_TEST_STL_PROTECTED_DELIVERY:-} == 1 ]]; then modes+=(wireguard); fi
selected=${NODRIX_TEST_STL_PLAIN_MODE:-gre-fou}
if [[ ${NODRIX_TEST_STL_FULL_MATRIX:-} == 1 ]]; then selected=; fi
matched=0
for mode in "${modes[@]}"; do
    n=$((n+1))
    [[ -z $selected || $mode == "$selected" ]] || continue
    matched=$((matched+1))
    if [[ $mode == *-fou || $mode == *-gue ]]; then
        if ! ip -j fou show >/dev/null 2>&1; then echo "NATIVE_UNQUALIFIED $mode missing FOU kernel support";fail=1;continue;fi
    fi
    # L2TP requires the provider's kernel modules. Observe only; do not
    # change guest-wide module configuration to qualify a fixture.
    if [[ $mode == l2tpv3 ]] && [[ ! -d /sys/module/l2tp_eth || ! -d /sys/module/l2tp_ip ]]; then
        echo "NATIVE_UNQUALIFIED $mode missing loaded L2TP kernel modules";fail=1;continue
    fi
    work="$root/$mode"
    mkdir -p "$work"/{a,b}/stl-state
    na="$prefix-$n-a";nb="$prefix-$n-b"
    ip netns add "$na";names+=("$na")
    ip netns add "$nb";names+=("$nb")
    ip -n "$na" link add ndp0 type veth peer name ndp1 netns "$nb"
    for side in a b; do
        ns=$na;dev=ndp0;idx=1;other=2
        [[ $side == a ]] || { ns=$nb;dev=ndp1;idx=2;other=1; }
        ip -n "$ns" link set lo up
        ip -n "$ns" link set "$dev" up
        ip -n "$ns" address add "10.252.$n.$idx/30" dev "$dev"
        python3 - "$work/$side/fixture.json" "$stl" "$sha" "$mode" "$n" "$idx" "$other" <<'PY'
import json,sys
file, binary, digest, mode, n, i, j = sys.argv[1:]
l=dict(backend=mode,underlay_local=f"10.252.{n}.{i}",underlay_peer=f"10.252.{n}.{j}",local=f"10.253.{n}.{i}/30",peer=f"10.253.{n}.{j}/30",native={"mtu":{"mode":"manual","bytes":1280}})
if mode.startswith("gre"):
    l["key"]=0
    l["native"]["gre"]={"ttl":42,"tos":16,"checksum":True,"sequence":True}
if mode.startswith("gre-") or mode=="ipip-fou":
    l["udp_port"]=55347
if mode=="wireguard":
    result=dict(Link={},Binary=binary,Digest=digest,WGCreate=dict(link_id="lnk_"+f"{int(n):032x}",underlay_local=l["underlay_local"],underlay_peer=l["underlay_peer"],local=l["local"],peer=l["peer"],listen_port=51910+int(i),peer_port=51910+int(j)))
else:
    result=dict(Link=dict(engine="stl",instance="lnk_"+f"{int(n):032x}",link=l),Binary=binary,Digest=digest)
with open(file,"w") as f:json.dump(result,f)
PY
    done
    phase() {
        local side=$1 op=$2 ns=$na
        [[ $side == a ]] || ns=$nb
        ip netns exec "$ns" unshare --mount --propagation private sh -ec '
            mount --bind "$1/stl-state" /var/lib/simple-tun-link
            mount -t tmpfs -o mode=0755 tmpfs /run
            export NODRIX_TEST_STL_PLAIN_STATE="$1" NODRIX_TEST_STL_PLAIN_PHASE="$2"
            exec "$3" -test.run "^TestNativeSTLPlainLab$" -test.v -test.timeout 200s
        ' sh "$work/$side" "$op" "$testbin"
    }
    traffic() {
        ip netns exec "$na" ping -n -I "10.253.$n.1" -c 3 -W 2 "10.253.$n.2" || return 1
        ip netns exec "$nb" ping -n -I "10.253.$n.2" -c 3 -W 2 "10.253.$n.1"
    }
    create_pair() {
        if [[ $mode == wireguard ]]; then
            if [[ ${NODRIX_TEST_STL_PROTECTED_DELIVERY:-} == 1 ]]; then
                # Only public key and sealed envelope cross the endpoint
                # boundary; no plaintext native offer copy.
                phase a wg-create &&
                    phase b wg-handoff-key &&
                    install -m 0600 "$work/b/recipient.pub" "$work/a/recipient.pub" &&
                    phase a wg-handoff-seal &&
                    install -m 0600 "$work/a/handoff.envelope" "$work/b/handoff.envelope" &&
                    phase b wg-handoff-import &&
                    test ! -e "$work/b/private.handoff" &&
                    phase a adopt && phase b adopt
            else
                phase a wg-create && install -m 0600 "$work/a/private.handoff" "$work/b/private.handoff" && phase b wg-import && phase a adopt && phase b adopt
            fi
        else
            phase a ensure && phase b ensure
        fi
    }
    active_tune() {
        [[ ${NODRIX_TEST_STL_TUNING:-} != 1 ]] || phase a tune-active
    }
    stopped_tune() {
        [[ ${NODRIX_TEST_STL_TUNING:-} != 1 ]] || phase a tune-stopped
    }
    retire_wg() {
        if [[ $mode == wireguard && ${NODRIX_TEST_STL_WG_RETIRE:-} == 1 ]]; then
            phase a retire-wg && phase b retire-wg
        fi
    }
    # One representative receiver smoke check follows the manager workflow.
    # Repeated standalone transport tests are upstream-owned.
    if create_pair && phase a repair && active_tune && phase a stop && stopped_tune && phase a start && traffic && phase a remove && phase b remove && retire_wg; then
        echo "STL_PLAIN_TWO_PEER_PASS $mode"
    else
        echo "STL_PLAIN_TWO_PEER_FAIL $mode";fail=1
        # Read only the failed disposable endpoint; plain resources
        # carry no protected material. Never query the installed State.
        for side in a b; do
            ns=$na; [[ $side == a ]] || ns=$nb
            ip -n "$ns" -j -d link show
            ip netns exec "$ns" unshare --mount --propagation private sh -ec '
                mount --bind "$1/stl-state" /var/lib/simple-tun-link
                mount -t tmpfs -o mode=0755 tmpfs /run
                id=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))[\"Link\"].get(\"instance\",\"\"))" "$1/fixture.json")
                test -n "$id" || exit 0
                "$2" link status "$id" --json || true
                "$2" link intent "$id" --json || true
            ' sh "$work/$side" "$stl" || true
        done
    fi
    ip netns del "$na"; ip netns del "$nb"
    names=()
done
[[ $matched -gt 0 ]] || { echo "No selected fixture mode"; exit 1; }
exit "$fail"
