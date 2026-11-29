# Stage B — real vertical slice: validation checkpoint

Stage B is **in progress**, not accepted or production-ready. [Issue #1](https://github.com/AChWorks/nodrix/issues/1) is the live work/authority record; [PR #3](https://github.com/AChWorks/nodrix/pull/3) is the draft implementation. No public UI or release. The initial qualified adapter scope is native IPv4 GRE/IPIP and Backhaul TCP (including tested UDP forwarding), not a product-wide capability ceiling.

## Reproduce

Use Go as specified by the root go.mod; verify the dependencies. Run in a non-production workspace.

```sh
go mod verify
go test -count=1 ./...
go vet ./...
go test -race -count=1 ./...
go build ./cmd/nodrix
```

The default suite exercises typed envelopes and journal/fence/claims/uncertain-effect recovery, including a real abrupt test subprocess exit. Integration tests are explicitly opt-in, so their default skips are not acceptance evidence.

- For `TestControllerAgentPostgresTLS`, set `NODRIX_TEST_PG_DSN` to an explicitly provisioned, **empty dedicated** `nodrix_stage_b_test` (or suffixed `nodrix_stage_b_test_*`) PostgreSQL database. Use a dedicated non-superuser role. The suite leaves evidence in the database. Run `go test -v -count=1 -run '^TestControllerAgentPostgresTLS$' ./internal/agent`. It generates ephemeral test-only TLS material internally. Its effect adapter is synthetic, not the native engine.
- For `TestBackhaulReleaseLoopback`, set `NODRIX_TEST_BACKHAUL_BINARY` to an absolute path to a verified upstream artifact. Run `go test -v -count=1 -run '^TestBackhaulReleaseLoopback$' ./internal/engine`. The test uses unprivileged local processes, the production config renderer and loopback-only synthetic traffic.
- For `TestBackhaulNativeSystemdLifecycle`, only on the explicitly authorized dedicated VM with the recorded scope marker, installed verified Backhaul, separate service account and packaged systemd template: run `NODRIX_TEST_NATIVE_SYSTEMD=1 go test -v -count=1 -run '^TestBackhaulNativeSystemdLifecycle$' ./internal/engine` as root **inside the guest**. It creates unique, temporary loopback-only fixture instances and cleans its owned artifacts. This is not a general-purpose installer or permission to run on another host.

A node configured without a Controller URL intentionally runs in local-only mode; no fictitious remote endpoint or TLS files are needed. The same durable node/epoch identity, operation authorization and journal/fences govern local effects. This does not establish remote trust or enroll the node. A Controller URL with failed trust initialization remains a distinguishable remote-unavailable condition.

### Native route binding (initial implementation)

With `route_bindings: true` and a configured STL adapter, an Agent admits typed `engine: "route"` resources containing `route: {"link_id": "...", "source": "...", "destination": "...", "metric": 20}`. The source and destination are explicit logical IPv4 addresses; the operator separately provisions the source as a loopback /32. The route adapter does not own or mutate that address. Each route is an independent main-table host route via a verified native STL identity. Metric is explicit (including zero); alternative metrics permit staging separate eligible routes. The SQLite claim covers destination/metric, not just the route instance name. Existing identical routes require explicit adoption; foreign or ambiguous slots are not replaced. An interrupted first add with exact matching state still needs explicit adoption when ownership is unproven. A dependent managed or unresolved route prevents NODRIX from removing its STL link. Native external administrators must coordinate changes to the same slot; Linux route attributes do not uniquely identify a writer.

Use the authorized resource status to recover its exact saved `spec` or `pending_command`. After absence (including a reboot), verify that the external source and STL dependency are available, then submit a new authorized ensure using the exact owned specification/current fence. Resolve pending effects first. There is no automatic route restoration or failover in this checkpoint, and no implication that a verified local route is selected or that peer/application traffic succeeds. Check the actual selected bidirectional path and receiver payload before retiring the predecessor. IPv6, other routing domains, source-address ownership and automatic switching remain unqualified.

The opt-in `TestNativeRouteBindingLifecycle` exercises the actual production route adapter and a separate SQLite fixture journal inside the dedicated Stage B guest only. Supply `NODRIX_TEST_NATIVE_ROUTE=1`, the existing `NODRIX_TEST_ROUTE_LINK_ID`, private nonconflicting `NODRIX_TEST_ROUTE_SOURCE` and `NODRIX_TEST_ROUTE_DESTINATION`, and a new `NODRIX_TEST_ROUTE_STATE` directory directly below `/root/nodrix-stage-b`. Run `go test -v -count=1 -run '^TestNativeRouteBindingLifecycle$' ./internal/agent`. It uses the recorded STL artifact, an externally provisioned temporary loopback source and two metric slots on the existing link, and leaves a fixture journal for evidence. Successful completion removes both routes and the fixture address; failure retains state for exact readback and scoped recovery. It does not start Backhaul, generate deployment credentials or prove a two-path service switch.

## Evidence — 2026-11-29

Code under test: `98128932e61e35f00cd9e83eb814fccd2582d1c4` for corrected native systemd/PG integration; `6c992cc219e6a2898142c5e8e8f039c0b53bed13` for the deployed local-only runtime and two-VM native tests. Both VMs received the same verified build from the latter commit, SHA256 `7cd1ebb2bf5d4841abfc1ed8e046bec0967e36aeb88ebfcf251e6be80c255dd8`.

| Evidence | Observed result | Boundary |
| --- | --- | --- |
| PG 17.12 + SQLite + actual mTLS loopback | PASS; one-use enrollment, receipt idempotence, stale queued command, returned-state vs stale desired, forged receipt rejection, revoked node receipt/evidence denial | Synthetic effect adapter, ephemeral test-only trust |
| Native Backhaul v0.7.2 loopback | TCP echo 65,536 bytes and UDP-over-TCP echo 1,024 bytes, exact round trip | Actual upstream executable and production config renderer; not inter-VM |
| Native Backhaul systemd on VM A | PASS 6.81 s, independent UID/GID, payload, stopped-owned repair, removal, sibling/backend retained, no fixture directory/service afterward | Both engine peers local to one guest |
| Actual STL v0.1.37 local Agent | Existing GRE adopted, repeated ensure verified, both agents local-only; real IPIP ensure initially uncertain on both with kernel_module_not_loaded | No central enrollment |
| IPIP real recovery | Existing guest kernel module loaded, prior failure resolved via exact readback as rejected, new operation succeeded, both links ping 0% loss | No shared host kernel changes |
| Native logical path switch | One continuous 15 s TCP session 10.231.43.1 to 10.231.43.2; switched the two exact /32 routes from GRE to IPIP while iperf3 active; receiver 9,437,184 bytes, 5.031 Mbps, all 15 sampled intervals nonzero (min 4.194 Mbps) | Guest-only explicit route test, not a managed route-binding implementation, not repeated p95, not Backhaul session continuity or capacity |
| Real cold stop/start of VM B | Boot ID changed; STL restore exit 0, both GRE/IPIP recovered; local Agent active, IPIP fence 1 managed true pending empty; both peer pings 0% loss | Controller absent, co-located topology unchanged |
| Actual nonroot local grant | B temporary OS UID 988 scoped to IPIP inspect/ensure; real ensure verified, receipt actor local-uid:988 overrides submitted actor; primary-resource and post-revoke access HTTP 403; user removed and grants restored | No deployed remote trust; no claim of all grant cases |
| Scoped native removal | Both IPIP endpoints removed using NODRIX; primary GRE preserved, peer pings 0% loss | Primary retained intentionally for continued work |

Reference artifacts: STL official v0.1.37 native executable SHA256 `6410cac65c2acd57bfa7e8b34c84dfb984fd05999155b690b05e198aa08e53f0`; Backhaul official v0.7.2 executable SHA256 `7f1b1439d7fe1d15ae0b376e15614fe13d8a12f6e07a90263e310ea2a9d601fb`. Archive digests verified in Issue #1. Test VMs are independently managed and scoped to this work; see exact IDs and retention in the Issue.

## Corrections and outstanding acceptance

The initial adapter inherited a restrictive umask on the engine directory: fixed explicit group traversal and atomic configuration publication. Readback now distinguishes exact absence, owned partial effects and unverified drift, allowing explicit recovery without a blind retry. A missing local adapter yields a durable rejection. Receipt admission checks action/fence, dispatch, current node authorization and consistent authority transitions; returned local state remains separately visible from historical central desired state. These fixes are not an independent review or a completed security audit.

A correctly scoped direct guest-local key-generation invocation was still rejected by the tool safety control; the rejection did not expose its reason or execute. The earlier protected credential-reference injection had also been blocked. This is not a proven product or VM failure, and no protected credential was exposed or transferred. The independent, explicitly nonsecret synthetic Backhaul data-plane fixture reached the actual server Listener on A; the B client ensure call was stopped before execution. Passive readback showed B had no instance/pending effect. A removal verified absence; B released its local authority, A's follow-up authority-release call was blocked (historical local fence remains on an absent resource). Both fixture directories/configurations, temporary listeners, routes and test grant/user were verified removed. There is no completed inter-VM Backhaul payload test or deployed Controller/Agent PKI evidence.

Remaining: authorized protected deployment enrollment path; actual inter-VM Controller sessions and receipt exchange; real two-VM Backhaul data-plane acceptance, baseline comparison, stable service path/traffic interruption and management outage/reboot including Backhaul; native route-binding lifecycle qualification, logical source ownership/recovery and broader exact-candidate acceptance. Do not treat direct native switching, synthetic integration credentials, a local loopback pair or successful compilation as a substitute for these outcomes. Independent review remains pending, PR stays draft, no merge/release/production authority.
