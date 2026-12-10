# Stage B — real vertical slice: validation checkpoint

The original reviewed Stage B software baseline was integrated in [PR #3](https://github.com/AChWorks/nodrix/pull/3). The original qualification scope was native IPv4 GRE/IPIP and Backhaul TCP (including tested UDP forwarding), not a product-wide capability ceiling. This guide records reproducible component and historical evidence; it does not define R1 scope or a mandatory test campaign. [ROADMAP](../../docs/ROADMAP.md) and [R1 #69](https://github.com/AChWorks/nodrix/issues/69) own current release acceptance and execution. Reuse valid evidence and run only relevant checks for affected contracts and representative installed acceptance. [Program #1](https://github.com/AChWorks/nodrix/issues/1) is the program reference. Do not infer production readiness or release from any fixture.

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

- For `TestControllerAgentPostgresTLS`, set `NODRIX_TEST_PG_DSN` to an explicitly provisioned, **empty dedicated** `nodrix_stage_b_test` (or suffixed `nodrix_stage_b_test_*`) PostgreSQL database. Use a dedicated non-superuser role. The suite leaves evidence in the database. Run `go test -v -count=1 -run '^TestControllerAgentPostgresTLS$' ./internal/agent`. It generates ephemeral test-only TLS material internally. Its effect adapter is synthetic, not the native engine. The alternate-management subtest uses actual independent transparent TCP paths to the same mTLS Controller, interrupts committed enrollment and operation replies, verifies exact receipt replay, complete partition/local authority, stale central command rejection and revocation. No installed relay, host routing changes or deployed credentials are involved.
  The `multi_node_fault_matrix/prepared_creation_batch` subtest qualifies
  the internal multi-endpoint stage consumer on actual PostgreSQL,
  authenticated mTLS Agents and separate SQLite journals: atomic admission
  rollback (including schema/authority), concurrent exact replay, FIFO,
  exact child snapshot, independent partial failure and recovery without
  duplicate effects, direct Backhaul, staged and shared STL + Backhaul
  composition, stale/superseded/returned dependency selection, existing
  local authority and dependent-removal checks, and logical Service
  endpoint identity. The same subtest qualifies durable workflow revisions
  and atomic Job membership, Controller reopen during uncertain effects,
  corrected attempts retaining successful children, historical exact
  replay and missing-history refusal through grouped and ordinary admission.
  The `multi_node_fault_matrix/reviewed_creation_plan` subtest additionally
  qualifies single-confirmation retained remaining-stage intent and the
  engine-neutral advance consumer: direct/shared/new connectivity, exact
  restart and concurrent replay, current scope denial, stale dependencies,
  uncertainty, explicit corrected attempts preserving verified effects,
  and missing plan/stage/job history. The
  `multi_node_fault_matrix/owner_creation_runtime` subtest exercises the
  actual authenticated owner Unix socket, one review/confirmation, real
  runtime worker advancement (no direct Advance call), direct/reused/new
  connectivity, Controller reopen, concurrent consumers, current owner
  denial, uncertain-effect reconciliation, stale dependency correction,
  and independent plan progress. It also exercises the typed pair-draft
  application through the same socket: direct, new and reused connectivity,
  exact prepared dependencies, stable selected Node pair across correction,
  independent Service binding, changed retained selection, and paginated
  pair list. The correction and connection-evidence paths additionally
  verify selected rejected-child correction, retained verified receipts,
  unchanged remaining commands, exact corrected dependency identity,
  authenticated synthetic Native evidence with source/receipt freshness,
  stale selection readback and separate management/peer/payload states.
  The same subtest qualifies unified catalog paging across workflow and
  explicit groups (including colliding IDs, standalone and shared
  members), exact edit replay/stale revision rejection, owner socket
  scope, independent FRP stop/start/detach/adopt through the common
  inspected lifecycle preview, explicit group rebind and Service
  binding, metadata retirement without cascading effects and reopen.
  The runtime subtest publishes telemetry after the pre-telemetry schema
  upgrade fixture. Generic internal intent is not inferred to have
  authenticated owner provenance. No delegated or installed transport is
  certified by these fixtures.
  For native workflow archive readback, restore the full fixture database
  with native pg_dump/pg_restore to a distinct empty private
  `nodrix_stage_b_test_creation_restore` database, set
  `NODRIX_TEST_CREATION_RESTORE_DSN` to its Unix-socket DSN and run
  `go test -race ./internal/controller -run '^TestNativeCreationWorkflowRestore$' -count=1 -v`
  with the source fixture DSN still selected. This compares every retained
  reviewed plan, selected pair, owner review provenance, stage and receipt,
  including deliberate missing history, and operational storage attribution.
  To qualify the product ZIP backup and restore path, start with a
  separate empty `nodrix_stage_b_test` source and populate only the
  creation fixtures through authenticated management:
  `go test -race -count=1 -v ./internal/agent -run '^TestControllerAgentPostgresTLS$/^multi_node_fault_matrix$/^(prepared_creation_batch|reviewed_creation_plan|owner_creation_runtime)$'`.
  Do not use the complete fault/volume matrix as a Compact source: its
  direct-SQL incident-volume fixture deliberately lacks Native admission
  head proofs. Full can preserve that database, while Compact correctly
  refuses inconsistent head evidence. Provide two distinct empty
  databases on the same private Unix-socket fixture,
  named `nodrix_stage_b_test_creation_full` and
  `nodrix_stage_b_test_creation_compact`. Set their DSNs in
  `NODRIX_TEST_CREATION_FULL_RESTORE_DSN` and
  `NODRIX_TEST_CREATION_COMPACT_RESTORE_DSN`, respectively, and run
  `go test -race ./internal/controller -run '^TestNativeCreationProductBackupRestore$' -count=1 -v`
  against the populated `nodrix_stage_b_test` source. This exercises the
  actual archive creation, target preview and native restore, comparing
  workflow history, exact logical group revisions (including retired and
  shared associations), current lifecycle, Service bindings and telemetry
  stream frontiers in both scopes; Full retains observations, Compact omits
  them. No writer is
  activated on the restored databases.
  Adapters are synthetic; this is not a new installed transport/payload
  qualification or complete operator UI. Select this
  subtest for focused development; use the full integration test for
  shared Controller admission regression.
- For the generated-result workflow archive regression, populate only
  the dedicated private `nodrix_stage_b_test_quick_pairing` fixture via
  `TestControllerAgentPostgresTLS/quick_pairing`. Select its Unix-socket
  DSN through `NODRIX_TEST_PG_DSN` and two distinct empty databases on
  the same private fixture, `nodrix_stage_b_test_quick_full` and
  `nodrix_stage_b_test_quick_compact`, through
  `NODRIX_TEST_QUICK_FULL_RESTORE_DSN` and
  `NODRIX_TEST_QUICK_COMPACT_RESTORE_DSN`. Run
  `go test -race ./internal/controller -run '^TestNativeQuickPairingProductBackupRestore$' -count=1 -v`.
  Both native product archive scopes preserve complete typed reviewed
  history including partial correction, exact resolved receipt identity,
  the received-delivery records, historical management projection and the
  unbound reader marker. The source must remain unchanged; no successor
  writer or installed native effect is qualified by this readback.
- For `TestNativeOwnerCreationProcess`, select a separate empty private
  PostgreSQL database named `nodrix_stage_b_test_creation_process` via
  its absolute Unix-socket DSN in `NODRIX_TEST_CREATION_PROCESS_DSN`,
  and the exact built candidate executable with
  `NODRIX_TEST_CREATION_PROCESS_BIN`. Run
  `go test -race -v -count=1 -run '^TestNativeOwnerCreationProcess$' ./cmd/nodrix`.
  The test launches the actual Controller binary with private loopback
  mTLS and Unix owner socket, invokes the actual `nodrix ops` executable
  for pair-preview/confirm/list/status, restarts the Controller between
  endpoint effects and verifies automatic completion, retained receipts,
  and exact selected pair and resource details. It also configures the
  real delegated TLS listener, reviews and confirms a second pair via
  HTTPS, rotates its credential before restart and verifies durable
  continuation via actual mTLS agents/SQLite/PG without a connected
  delegated caller. For the affected product recovery case, also set
  `NODRIX_TEST_CREATION_PROCESS_RESTORE_DSN` to a separate empty private
  database named `nodrix_stage_b_test_creation_process_restore` on the same
  selected Unix-socket cluster. The test uses the actual compact ZIP
  backup and staged restore into a replacement Controller process
  retaining the same writer/trust. It verifies exact previously admitted
  receipts and grants, non-default delegated authority generation,
  rejection of revoked/rotated credentials, continuation and an unchanged
  source frontier (`DELEGATED_CREATION_PRODUCT_RESTORE_PASS`).
  For a distinct writer, run the same test with a fresh source/restore
  database pair and `NODRIX_TEST_CREATION_PROCESS_NEW_WRITER=1`.
  It uses the recorded database restore, fresh TLS writer and verified
  offline Agent handover, rejects retired credentials and review, then
  completes the two remaining delegated stages after explicit re-review.
  It also corrects a settled historical partial owner stage by retrying
  only the rejected sibling, retains both original receipts and pair
  membership, and leaves an unresolved retired Job unchanged
  (`DELEGATED_CREATION_NEW_WRITER_PASS`,
  `OWNER_CREATION_NEW_WRITER_PARTIAL_PASS`). Both modes use synthetic
  native effects, not installed tunnel qualification.
  The same executable lists the unified catalog and
  saves/reads an explicit existing-member
  group without a native effect. Agents use actual synchronization and private SQLite journals with synthetic
  address adapters (no host networking mutation or installed tunnel claim).
- Run `go test -v -count=1 -run '^TestSourceClockStoreLifecycle$' ./internal/controller` with the same `NODRIX_TEST_PG_DSN` convention pointing to a **separate empty disposable database**. The test creates a legacy Controller identity, opens concurrent Stores, verifies the committed advisory seed is shared, then deliberately corrupts only the fixture seed to prove local proof and management fallback. It requires the native Linux clock-domain evidence and PostgreSQL core random UUID support for this optional qualification; no production database or shared schema mutation.
- For `TestBackhaulReleaseLoopback`, set `NODRIX_TEST_BACKHAUL_BINARY` to an absolute path to a verified upstream artifact. Run `go test -v -count=1 -run '^TestBackhaulReleaseLoopback$' ./internal/engine`. The test uses unprivileged local processes, the production config renderer, installed `ss` for actual listener readback, and loopback-only synthetic TCP/UDP traffic. Its numeric and hostname subtests use the same verified executable.
- For `TestBackhaulNativeSystemdLifecycle`, only on the explicitly authorized dedicated VM with the recorded scope marker, installed verified Backhaul, separate service account and packaged systemd template: run `NODRIX_TEST_NATIVE_SYSTEMD=1 go test -v -count=1 -run '^TestBackhaulNativeSystemdLifecycle$' ./internal/engine` as root **inside the guest**. It creates unique, temporary loopback-only fixture instances and cleans its owned artifacts. This is not a general-purpose installer or permission to run on another host.

### Native directional probes and Agent local measurement

Run `bash validation/stage-b/probe-local.sh` on a non-production Linux host
with the Go toolchain, iputils, iproute2 and unprivileged user/network
namespaces. It exercises native protocol loopback measurements, typed source
consistency, actual Unix peer/CLI authorization (including a mapped-root
private user namespace), cancellation and unchanged local state. The
link-local IPv6 and ambiguous interface fixtures use disposable network
namespaces only. No host-root grant, host interface change or external target
is required. The actual PostgreSQL/mTLS matrix independently verifies typed
source consistency at spool and Controller intake, including exact retry.
Run the operational workspace fixture for the Controller views and execute
`validation/stage-b/doctor-browser.mjs` in a managed browser against its
private loopback URL. Retain the complete matrix and representative image
bytes in accessible candidate-bound evidence, then close the browser and
signal the fixture's exact completion marker. These tests are not an
installed delegated-account, live geographic/VRF, or fleet capacity proof.

### Local operator console

Run `go test -race -count=1 -run '^TestOperator' ./cmd/nodrix` for menu
routing, EN/FA input, exact preview/submission and selected local Agent
identity, private preparation/cancellation and prompt cancellation.
Run `python3 validation/stage-b/operator-console.py /absolute/path/to/nodrix`
against the selected actual binary for PTY and line-mode entry behavior,
including narrow terminal, dumb terminal, Persian digits and no-color.
These tests use private fixtures or no service connections. Terminal
font/bidi appearance and real installed privileged lifecycle effects remain
separate acceptance.

### Management dashboard and destination-local recovery (Stage C)

Run `go test -count=1 -run '^TestPanel' ./cmd/nodrix` for the HTTP session,
origin/CSRF, localization, local endpoint/config conflict and synthetic ZIP
import checks. TestPanelDirectTLSCertificateLifecycle uses an actual
private loopback TLS listener, synthetic trusted CA, owner login and
EN/FA responses; it checks certificate replacement on new handshakes,
temporarily mismatched key pairs, wrong names, expired certificates and
recovery with valid material. TestPanelACMEOfflineCache uses an isolated
test child with external HTTP disabled, checking local ACME configuration,
TLS-ALPN selection and persisted cache reuse across fresh listeners. It
does not attempt public issuance or prove automatic renewal with a live CA.
Run `bash validation/stage-b/panel-management.sh` on an
unprivileged non-production host with native PostgreSQL tools. It provisions
two new private Unix-socket-only clusters and synthetic recovery material,
exercises the management HTTP handlers with a real native catalog backup,
verified download, persisted paused schedule/destination, explicit local
HTTP provider acknowledgement and destination-local native restore, then
stops its owned clusters and removes the temporary fixture. This is neither
live Telegram delivery nor installed-system or public HTTPS qualification.
Browser rendering and responsive interaction evidence is recorded separately
for the exact candidate.

### Actual management process acceptance (Stage C)

From the repository root, run `python3 validation/stage-b/installed-process.py` as an unprivileged user on a non-production Linux host. It requires the repository Go toolchain, Python 3 (standard library, assertions enabled), PostgreSQL server/client tools discoverable via `pg_config --bindir`, OpenSSL with Ed25519 support, and readable native procfs. No privileged operation, engine installation, existing database, production credential or public listener is needed. The fixture builds the actual `nodrix` executable, uses a new private temporary PostgreSQL cluster (Unix socket only, non-superuser application role), and starts the Controller and two distinct Agent processes with private journals, test-only certificates and a loopback management listener. The foreground PostgreSQL server and NODRIX processes are exact children of the fixture. SIGTERM/SIGINT request cooperative cancellation at work boundaries; cleanup stops/reaps owned children, verifies PostgreSQL exit and private-cluster status before removing temporary state, and reports a nonzero exit with `FIXTURE_RETAINED <path>` if shutdown or cleanup cannot be confirmed. Keep that private directory (including logs and test-only credentials) until its exact process/cluster identities and shutdown are reconciled; never delete a possibly live database directory. In-flight commands have bounded waits; SIGKILL, host power loss, or an external supervisor that forcibly stops all descendants cannot guarantee cleanup. Run `python3 validation/stage-b/test-installed-process-lifecycle.py` for the opt-in actual supervisor-only SIGTERM test and uncertain PostgreSQL shutdown/status retention checks. The latter use a private cluster with a fault-injected status result and a deterministic shutdown-wait fault without a daemon.

It qualifies certificate-bound enrollment, authenticated local history and remote access boundaries, native node-resource acquisition, paginated exact payload/digest/identity evidence, management progress under paced concurrent inventory/history reads, Controller interruption, continued Agent collection, one Agent restart during the interruption, and exact pending-payload replay with unchanged first receipts, zero reported drops and distinct acquisition series after restart. It also verifies that each captured pre-reconnect publication leaves both the Agent outbox and its prepared-delivery slot, without requiring the active spool to empty. The fixture prints pre-interruption and post-recovery request latency distributions, process CPU time and end-of-phase RSS for the Controller and Agents. These are measurements of the stated short, co-located workload, not fleet capacity, database resource utilization, outage SLOs or fixed product limits. Exact candidate/environment results belong to the PR.

For focused manual/existing/offline enrollment qualification:

```sh
python3 -B validation/stage-b/installed-process.py --enrollment-only
```

The current-candidate fixture first starts a local-only Agent before the
Controller exists, retains actual native observations, and stops only that
Agent. It registers each selected certificate through the real structured
CLI and owner socket, including exact repeated submissions, and starts
management with the original node/epoch/journal. It verifies the original
offline publications byte-for-byte by SHA-256, original stream and sequence,
their removal from both the outbox and prepared-delivery slot, and
authenticated reconnect without the used join file while the independent
fresh sibling continues contact. The PostgreSQL/mTLS integration regression
also covers concurrent exact registration, conflicting identity/digest/expiry,
enrolled replay without changing contact and revoked replay denial.
This is process-level acceptance, not installed systemd, SSH bootstrap,
dedicated-node data-plane or production enrollment qualification.

For an ordinary same-epoch mixed-version process qualification, reuse this fixture with a previously verified baseline Linux executable and its independently established digest:

```sh
python3 -B validation/stage-b/installed-process.py --upgrade-from "$BASELINE_NODRIX" --baseline-sha256 "$BASELINE_SHA256"
```

The fixture copies the selected baseline into its private directory, checks the digest before any execution and records distinct clean Go build revisions and hashes for both executables. It starts the actual old Controller and Agents, uses the current local CLI to capture and inspect a full pre-upgrade backup without migrating the source, then replaces only the Controller while one old Agent keeps collecting and the other returns later. It verifies exact queued bytes, original first receipts, acknowledgement and stream identity on both nodes. It also exercises a same-epoch ordinary Controller-only rollback while the Agents remain old, verifies the full backup alternative if the old writer does not maintain newer compact-history head proof metadata (no source repair inferred), then re-upgrades the Controller and verifies new admissions and compact backup. Finally it upgrades each Agent independently while its sibling continues management. The selected baseline must support the fixture's native telemetry/management contract; a failure is evidence to inspect, not a claim of universal backward compatibility. The rollback experiment does not authorize returning to a retired recovered writer or replacing an active Controller database with an older snapshot. No installed unit, existing database, real engine or dedicated VM is modified.

**Verified artifact preparation and independent process lifecycle (R1).**

For acceptance of the actual prepared release bytes instead of a new
fixture build, use the existing process fixture with the independently
accepted SHA256 and exact clean checkout from `packaging/build-release.py`.
The fixture copies and verifies the selected candidate before executing
it, and checks its clean embedded VCS revision against the checkout.
For example, combine `--candidate-from "$CANDIDATE_NODRIX"
--candidate-sha256 "$CANDIDATE_SHA256"` with the applicable process
acceptance flags below. The package is still a private unpublished
candidate; this does not establish public origin access or installed
systemd qualification.

The private composed first-install preparation is covered by
`TestLocalInstall*` in `cmd/nodrix`: actual store/fragment files and
controlled manager, observational preview (including existing store without
new locks), exact local reuse, explicit adoption, reload failure recovery,
metadata/mirror fallback, configuration drift, missing native prerequisite
and foreign/changed selection. No real manager effect is requested. For the
actual selected packaged binary and actual read-only native-manager preview,
optionally run on an authorized Linux test host with systemd:

```sh
NODRIX_TEST_INSTALL_BINARY="$CANDIDATE_NODRIX" \
NODRIX_TEST_INSTALL_SHA256="$CANDIDATE_SHA256" \
  go test -count=1 -v ./cmd/nodrix -run '^TestLocalInstallCandidateCLI$'
```

This executes the digest-pinned binary's existing local machine consumer.
The real system manager is only queried for a unique unused unit; preparation
uses a private fixture manager that never invokes actual start, stop,
enable or reload. Installed first activation and effective service-account readiness remain
separate evidence.

For composed first-install and enrollment process qualification, run
`python3 -B validation/stage-b/installed-process.py --first-install-only`
(with the optional exact candidate arguments above). It prepares and
recovers immutable worker intent after discarding the original input,
exercises unavailable origin, private mirror and offline artifact reuse,
and acquires a selected absent executable copy from an existing verified
local native `ip` binary using the existing S2 store. It then runs the
actual workers against a private fixture manager, verifies a lost manager
response and exact replay without a second Controller restart, prepares
registration through the actual local CLI and confirms it against
independent certificate/secret digests and real PostgreSQL/mTLS enrollment.
Both Agents remain subject to real local grant checks; authenticated
management, journal/spool preservation, and sibling continuity are
verified separately from the denied local readiness receipt. Requires
the native `ip` executable. This is not a host package install, external
network outage, installed systemd acceptance or SSH qualification.

For the ordinary fresh Controller composition, run
`python3 -B validation/stage-b/controller-setup.py` as an unprivileged
test user with Go and native PostgreSQL tools. It creates a private
cluster, qualifies marked dedicated database/role provisioning, exact
replay and foreign ownership conflicts, exercises bind-conflict recovery,
then verifies the actual Controller process, HTTPS owner login and
onboarding catalog through the selected certificate. It checks the local
dashboard probe, retained configuration and activation identity, stale
receipt rejection after stopping the process, and scoped cleanup. The
manager in this fixture is intentionally private, not actual systemd.
Current real native systemd installed evidence belongs to the R1
candidate PR and checklist, not this reproducibility command.

For release launcher and source-tree regression, run
`python3 -B -m unittest discover -s packaging -p 'test_*.py' -v`.
The Controller and Agent launcher tests exercise the same template with
a harmless local executable and actual loopback HTTPS (curl and openssl required for the
TLS case), including exact adjacent/explicit local selection, accepted
TLS, digest/length mismatch, rejected insecure redirect/untrusted CA,
native exit status and scoped temporary cleanup. ShellCheck is used
when present. The candidate verifier also checks the complete launcher
inventory and binds each role to the source template and exact release
identity; actual public release retrieval and native installation remain
separate evidence.

For native package ownership and selected-account diagnostic boundary
checks, run the ordinary `TestNativePackageObservation*` and
`TestInstallationProbeFailureDiagnostics` tests. On a selected
dpkg-managed test host with an installed native ip executable, set
`NODRIX_TEST_INSTALL_IP_PACKAGE` to its independently observed package
name for `TestInstallationNativePackageEvidence`; this checks actual
package metadata, alias resolution, an independent private copy and an
absent path. For `TestInstallationPrerequisiteCandidateNativeIP`,
optionally select `NODRIX_TEST_INSTALL_IP` and
`NODRIX_TEST_INSTALL_IP_SHA256` for an independently verified private
native binary (for example, extracted from an actual downloaded native
package). The existing exact candidate arguments remain required.
`TestInstallationProbeCandidateFailure` runs that same exact executable
and checks the child's actual nonzero exit plus safe causal report.
These checks do not qualify a different service account or its effective
systemd sandbox.

For native APT acquisition qualification, keep the native host unchanged:
compare a real installed-package simulation with an explicitly isolated
copy of the package status omitting selected fixture packages, use the
existing trusted APT metadata and configured mirror, simulate the
selected package/dependency set and acquire with native download-only
mode using a private archive cache and that private status. Check the
actual archive digests against native metadata and verify the real host
package database unchanged. Private extraction and a real read-only
native capability command can then qualify the selected bytes, including
an extracted dependency when selected. Do not execute package maintainer
scripts or treat the isolated package model as a host with missing
packages. Installed native package application and effective service
readiness are separate acceptance.

The internal S2 source acquisition boundary is exercised by
`go test -race -count=1 ./internal/deployment`. Real local HTTP/TLS origins
simulate blocked international acquisition, reachable configured mirror,
wrong digest, truncated and overlong bodies, redirect, local-file fallback,
verified store reuse without an origin, cancellation, foreign destination and
independent known-good selectors. The release metadata resolver also tests
the GitHub REST metadata shape from an accepted local file and a real local
TLS origin, exact tag/asset selection, published digest/length, channel
evidence and invalid/ambiguous selections. Neither external live release
metadata, host network changes, package installation nor service activation
is required or claimed by these tests.

The same deployment tests exercise durable independent role activation
with real private echo processes and receiver acknowledgement, verified
old and new immutable executable identities, intent before effect, lost
manager response, failed application readiness and observation-only
replay, explicit recovery/compatible rollback, and sibling availability.
They also verify exact systemd command construction and native structured
ExecStart responses through a fixture manager, including drift, ambiguity,
pending jobs, accounts and process-incarnation evidence. Live procfs
invocation/credential checks are not mocked. The prepared-state replay
tests cover interruption before/after selector publication, stopped
predecessor and retained backup revalidation, changed process/boot,
already-running target and observation-only restart-intent replay.
The native unit lifecycle tests use real private filesystem transactions
and a fixture manager to verify no-replace install, explicit adoption,
ownership generation and detach, interrupted publication/reload/removal,
exact stopped/non-enabled checks, actual template consumer selection,
foreign fragment preservation, role-lock contention and source-independent
recovery. `TestLocalLifecycleReusesVerifiedArtifact` also exercises the
private JSON command through store initialization, artifact adoption and
release reuse, and rejects unselected operations and unknown input fields.
These do not qualify installed systemd execution by themselves.
For a separate authorized root systemd qualification **inside the
dedicated test guest only**, run the explicit native lifecycle fixture
with two verified distinct compatible Linux builds:

```sh
NODRIX_TEST_NATIVE_SYSTEMD=1 python3 -B validation/stage-b/native-unit-lifecycle.py \
    --candidate "$CANDIDATE_NODRIX" --candidate-sha256 "$CANDIDATE_SHA256" \
    --baseline "$BASELINE_NODRIX" --baseline-sha256 "$BASELINE_SHA256" \
    --preserve-service nodrix-agent.service
```

The fixture provisions only a newly named local-only Agent/unit and
private store under /opt, checks exact artifact and sibling process
identity, first start, enablement, detach/re-adoption without restart,
independent native worker update with preserved backup, and selected
unit removal without deleting the journal. It prints the private
fixture locator; retain that state and any failed unit/worker evidence
until an exact readback proves the fixture has stopped. This is not
installed Controller, real engine, remote enrollment/reconnect or
reboot acceptance.
The private worker tests verify exact immutable worker selection,
durable plan publication, changed plan/binding rejection, manager job
identity and uncertain submission. An optional test uses a real existing
unprivileged systemd user manager to run a disposable worker with literal
argv (including spaces and dollar characters), exact plan digest and
an independent service cgroup, then observes its transient unit
collection. On a non-production host with an existing authorized user
manager:

```sh
XDG_RUNTIME_DIR="/run/user/$(id -u)" NODRIX_TEST_NATIVE_USER_WORKER=1 \
    go test -v -count=1 -run '^TestWorkerNativeUserManager$' ./internal/deployment
```

The optional test selects only the current unprivileged manager and
fixture-owned binary/plan, never changes an installed Agent or invokes
activation. It qualifies native manager transport and detached execution,
not privileged installed systemd restarts or the full self-update/reconnect
workflow. Keep actual installed-service acceptance separate.

The separate connected native lifecycle fixture combines real systemd
Controller and Agent roles, a new private peer-authenticated PostgreSQL
cluster, the installed compatible Backhaul artifact and a new task-owned
engine template. It exercises the normal certificate-bound registration
and authenticated remote job flow, independently scheduled application
updates, nonroot Controller online backup, retained receipts and live
engine payload through a Controller update and Agent stop/resume. It
adopts/removes only fixture-owned native units and checks final database
shutdown. Run only as root inside the exact authorized guest with the
selected hostname and independently verified artifact digests:

```sh
NODRIX_TEST_NATIVE_SYSTEMD=1 python3 -B validation/stage-b/native-connected-lifecycle.py \
  --expected-host "$AUTHORIZED_GUEST_HOSTNAME" \
  --candidate "$CANDIDATE_NODRIX" --candidate-sha256 "$CANDIDATE_SHA256" \
  --baseline "$BASELINE_NODRIX" --baseline-sha256 "$BASELINE_SHA256" \
  --backhaul "$INSTALLED_BACKHAUL" --backhaul-sha256 "$BACKHAUL_SHA256" \
  --preserve-service nodrix-agent.service
```

The default mode qualifies local-admin-scheduled updates with actual
authenticated reconnect, not Controller-initiated self-update admission.
For the distinct Remote Update acceptance, append the following options
to the same invocation (the candidate must support Remote Update and the
target must be a separately verified distinct compatible build):

```sh
  --remote-target "$REMOTE_TARGET_NODRIX" --remote-target-sha256 "$REMOTE_TARGET_SHA256"
```

This mode starts both private roles with the candidate and uses a locally
selected exact release/source companion and only the Controller owner
operation to initiate the Agent update. It compares durable native
activation and backup, authenticated exact reconnect, actual kernel
executable/process identity and immutable request replay; it checks
independent engine/Controller PIDs and reports receiver-qualified sample
counts and any failures during the transition. This is sampled loopback
evidence, not a continuous availability or physical-node traffic claim.
It does not repeat the locally scheduled application updates. Neither
mode upgrades existing installed lab services. Keep the printed private
fixture locator on failure and reconcile actual units and PostgreSQL
status before disposing of state.

**Isolated WireGuard retirement qualification.**
Reuse the dedicated-guest `stl-native-plain.sh` fixture with
`NODRIX_TEST_STL_PLAIN_MODE=wireguard NODRIX_TEST_STL_WG_RETIRE=1`.
It performs the existing native protected pairing, managed adoption,
repair, stop/start, receiver smoke check and removal in private network
and mount namespaces. After removal on each endpoint, reject the
peer public identity, retire the exact original local credential and
verify the native repeat returns `retired:false`. Success markers
`STL_NATIVE_WG_RETIRE_REPLAY_PASS` and `STL_PLAIN_TWO_PEER_PASS wireguard`
are not qualification of any installed shared State mutation.

**Actual two-VM composed native artifacts and receiver proof.**
`native-composed-nodes.py host` selects the exact two authorized Incus lab
guests, existing private IPIP addresses/interface, a new fixture label, and
an independently verified input bundle. The bundle contains the current
candidate, exact current and older FRP server/client artifacts, the selected
Backhaul artifact, this script and its three existing fixture helpers; the
caller supplies the SHA256 of its complete SHA256SUMS. The host stages only
the appropriate role binaries and synthetic fixture materials to each guest.
It uses a separately supervised local Agent/journal, the existing
deployment-local store and typed local API, independent pinned templates,
and a private loopback TCP/UDP receiver on guest B. No package install,
baseline application modification or link/route/RPF change.

Two FRP pairs use different exact releases in the same Agent configuration;
two Backhaul pairs use the same compatible binary through separately selected
templates. All use distinct ports on the existing shared private overlay.
After initial actual receiver matches, explicitly retire the canary pair,
select the compatible other version locally, resume the fixture Agent and
ensure the same resource, then explicitly return to the original version.
Original journal receipts, unrelated engine PIDs, default artifact choices,
the baseline native FIB/RPF and original lab services must remain unchanged.
Correlate each successful random TCP/UDP sample with independent receiver
hash evidence on B; do not equate a listener or successful native activation
with proxy registration or payload. This is planned retirement/re-admission
with retained fixture provisioning materials, not in-place protected snapshot
migration or proof of uninterrupted sessions, general dynamic FRP registration
association, geographically independent hosts or capacity. On success, remove
only the selected owned test resources/units and retain the private evidence.
On failure reconcile the exact printed guest roots, native units and host log
before retrying. Never run the guest-only phase outside the scoped lab.

**Controller-managed in-place FRP migration on the same two-VM path.**
Select `--managed-frp` with the same exact guest, path, manifest and new
fixture label inputs, but only the candidate, both old/current FRP
server/client artifacts and four fixture scripts (no Backhaul artifact).
This mode starts a private PostgreSQL and installed Controller on B,
enrolls two isolated installed Agents using distinct fixture mTLS identities,
and admits independent stable and canary pairs through the Controller's
ordinary operations API. It selects the canary's exact existing resource,
native migration source/target and repair revision, previews/submits
`engine_migrate`, and compares the verified Controller job and acknowledged
Agent journal receipt. It migrates the client and server independently,
checks ordinary inspect/ensure, restarts and reconnects only the selected
fixture Agent, checks immutable receipt replay, and reverses the migration
without retiring/re-admitting the resource or restarting either stable
instance or the unchanged peer. Every transition is receiver-qualified
using the existing TCP/UDP proof. The final success marker
`NATIVE_TWO_VM_MANAGED_FRP_MIGRATION_PASS` requires 20 verified acknowledged
operations and 24 matched samples (12 TCP, 12 UDP), complete scoped removal,
unchanged baseline and stopped fixture services/database. This is sampled
cross-VM management and payload evidence on an existing path, not proof of
continuous availability, WAN performance or independent physical hosts.
Retain the printed private evidence; do not use fixture credentials or
journal data for a real deployment.

**Full Backhaul transport matrix on an existing two-VM path.**
The same installed fixture accepts `--backhaul-matrix` with only the exact
NODRIX candidate, Backhaul release binary, four fixture scripts and their
complete verified manifest. Select an existing direct or overlay IPv4
address pair and its FIB interface; do not provision or change network state.
Seven independent Backhaul pairs use all native transports, distinct control
and two entry mappings each (explicit endpoint and bare backend port),
applicable typed pool/channel/keepalive/multiplexing options, and the shared
imported certificate generation for WSS/WSSMUX. Independently verify the
TLS leaf and hostname from the other guest. Correlate 65536-byte TCP and
1024-byte UDP payloads with the distinct receiver's hashes. Stop the exact
selected WSSMUX client, check both mappings fail to return the expected
payload, verify the other transports and unchanged PIDs, explicitly start
the selected instance and repeat the full matrix. The success marker
`NATIVE_TWO_VM_BACKHAUL_MATRIX_PASS` requires 46 successful samples and
durable retirement of every admitted fixture resource, not merely listeners
or process activation. Reuse the same bundle for separate direct/overlay
trials; both guests may share a physical host. This does not qualify WAN
conditions, arbitrary option combinations, throughput or cross-host IPv6.

**Native Backhaul IPv6 loopback.**
`NODRIX_TEST_BACKHAUL_BINARY=/absolute/verified/backhaul go test ./internal/engine -run '^TestBackhaulReleaseIPv6Loopback$' -count=1 -v`
uses real release processes, production rendering and owned listener
evidence for IPv6 control and entry. It separately uses an IPv4 backend and
an IPv6-only loopback receiver selected through an existing hostname that
resolves exclusively to ::1 (the latter explicitly skips if unavailable).
No addresses, hosts file or host-wide settings are changed. Backhaul v0.7.2
uses a colon-splitting destination resolver (upstream
`internal/utils/network/resolver.go:ResolveRemoteAddr`), so an explicit
bracketed IPv6 backend can fail even when IPv6 control and entry work. A
dual-stack hostname is not proof of an IPv6 backend. Preserve the native
contract and document the observed provider limitation; no new admission
restriction or silent endpoint rewriting is introduced.

**Selected existing Agent migration and actual reboot.** The dedicated-guest
`native-reboot-migration.py` fixture has two explicit phases. `prepare` creates
a private, noncanonical existing local-only Agent binary/unit/config/journal,
admits a real owned loopback address, adopts the exact running fragment and
binary without restarting it, performs a selected administrator stop and native
offline backup, removes only the admitted stopped fragment, and installs the
same version through the stable selector. It checks retained history, exact
replay, original configuration/binary and real local payload, then enables the
selected Agent and optional network restore service. Between phases reboot
only the exact authorized guest; `verify` requires a changed kernel boot ID,
actual selected process, independently observed boot restore success, a new
verified boot receipt with unchanged fence/spec and preserved original receipts,
and new receiver-confirmed local payload. It then retires the fixture-owned
address and units, retaining the private evidence for reconciliation.

Use the same exact arguments for both phases: `--expected-host`,
`--candidate`, `--candidate-sha256`, `--root` (new private
`/opt/nodrix-r1-reboot-migration-...`), `--address` (independently selected
unused private IPv4), `--preserve-service`, and
`NODRIX_TEST_NATIVE_SYSTEMD=1`. A failed phase retains its selected resource
locator; do not repeat preparation or reboot blindly. This qualifies an
explicit same-version Agent migration and local address boot recovery, not
arbitrary third-party unit rewrites, Controller migration, cross-node routing,
or surviving TCP sessions through a reboot.

The product-local preparation primitives use exact caller-selected lengths and
SHA256 identities and the existing private atomic no-replace directory
publisher used by Recovery. Source paths are explicitly selected independently
of release metadata. The same stage can hold separately verified executables
and supporting members; publication does not install or activate them. An
unprivileged acquisition can be verified again into a new privately owned
stage before a privileged consumer uses it. A digest from the same mutable
source does not establish provenance. Follow the selected S2 release
verification contract; installer acceptance under restricted international/origin
reachability (reachable accepted mirror or package source, and local artifact
fallback) remains separate from this byte-verification fixture. A complete
air-gap dependency bundle is not a required acceptance scenario.

Exercise the actual preparation and running-executable observer with a
previously verified distinct clean NODRIX build:

```sh
python3 -B validation/stage-b/installed-process.py --artifact-lifecycle \
    --upgrade-from "$BASELINE_NODRIX" --baseline-sha256 "$BASELINE_SHA256"
```

The fixture verifies rejection of a same-length altered executable before
publication, exact private candidate and known-good baseline preparation and
reinspection, clean distinct Go VCS identities, resolution from selected
fixture release metadata, blocked-origin/mirror and local artifact fallback,
immutable host-local version store publication/reuse without the original
source, stable independent
Controller and Agent role selectors, real running executable digest/PID/start
time evidence, independent ordinary Controller switch and rollback, and one
Agent at a time upgrade/compatible rollback/re-upgrade. The fixture exercises
two stores, with a co-located Agent and Controller sharing verified executable
bytes without sharing selection. The actual packaged unit templates are
parsed by the installed systemd-analyze verifier using disposable fixture paths;
the boot restoration template shares the Agent selector.
For each switch a private foreground-process supervisor invokes the real
native application preparation/activation, including the target executable's
Recovery reader, durable capture and restart receipts, and independent worker
status/replay. The Controller's authenticated local readiness is positively
verified. The deliberately unprivileged Agent has no local inspect grant:
its readiness remains denied rather than being promoted to verified. The
fixture then independently exercises real Controller reconnect and exact
delivery with the newly selected Agent. Foreground-process ownership transfer
entails stopping and starting only fixture-owned children; this is not the
installed systemd worker scheduling path. Real PostgreSQL/SQLite/mTLS,
preserved telemetry identity and exact pending delivery are checked while
sibling processes and their management remain active. The fixture only changes its disposable private processes; no host
unit, installed artifact, real engine or public installer is
changed. The compatible lifecycle does not activate an incompatible persisted shape.
To exercise the real incompatible downgrade separately, use the same command
with `--incompatible-rollback-only` and a verified pre-typed-state baseline.
It creates an independent local-only Agent journal with an actual rejected
typed-route receipt (no native route effect), verifies the older target's
native Recovery schema refusal, checks no selector change or target start,
replays without repeating the stop, and explicitly resumes the compatible
predecessor while preserving the original typed receipt and local grant
denial. Neither mode claims complete release verification, automated
self-update, installed systemd activation or independent physical nodes.
Exact candidate/environment evidence belongs to active R1 execution.

**Published STL provider read contract.** Run the focused engine tests for
exact mode/schema discovery, selected public intent and optional guarded
ensure/remove argument/no-effect evidence. For actual released-artifact
read qualification, independently verify the selected published executable
and set `NODRIX_TEST_STL_PROVIDER_BINARY` and
`NODRIX_TEST_STL_PROVIDER_DIGEST` (SHA256). Optionally select a verified
pre-contract artifact with `NODRIX_TEST_STL_LEGACY_PROVIDER_BINARY` and
`NODRIX_TEST_STL_LEGACY_PROVIDER_DIGEST`. Run
`go test -v -count=1 -run '^TestReleasedSTLProviderCapabilities$' ./internal/engine`.
The private fixture invokes static capabilities only, without State/native
effects. It does not relax production root-owned artifact verification,
prove installed pairing/ownership, or qualify actual routed traffic. An
old provider's unavailable capability response remains unknown, not a new
minimum-version gate. Retain exact release and qualification evidence in R1.

**Native WireGuard and directed L3 qualification.** With a verified released
STL artifact advertising the protected provider contract, and a usable
selected `wg` executable, run as an unprivileged user:

```bash
bash validation/stage-b/stl-wireguard-native.sh   /absolute/verified/stl VERIFIED_SHA256 /absolute/wg
```

This Linux fixture requires user, mount, PID and network namespaces,
iproute2, native WireGuard/GRE support, iptables, the normal selected
tools and Go. It builds a temporary worker and the actual NODRIX CLI/Agent from the candidate, uses
two private roots and isolated network namespaces, and does not install
or change a host provider, service, package or interface. It exercises
the shipped local CLI (protected v3/v5 create, preview, import and resume),
exact replay, actual local Agent socket takeover/adopt/release with exact
node and epoch selection, stale central fence rejection, and independent
Journal adoption and ownership, destination-aware routes, bidirectional TCP/UDP
payloads over symmetric and asymmetric GRE/WireGuard paths with selected
FIB and interface counters, managed Ensure recovery without new keys,
and scoped cleanup preserving an independent default WireGuard link.
The separate lifecycle phases exercise native pause across worker and
Journal reopen, exact retry, detach/adopt without removing or activating
a paused instance, start/restart, and stopped removal on selected
WireGuard and keyed GRE instances, with independent routed siblings
unchanged. They require a provider with the guarded activation contract.
For representative fan-in/fan-out, run the same fixture with
`NODRIX_TEST_FLEET=1` (without the composed-service option). It creates
six independent private namespaces, one hub and five peers, with a
shared logical hub address, per-peer native GRE route slots and a
parallel keyed GRE standby for one peer. Independently verified TCP
and UDP payloads exercise both directions at baseline, while the
selected primary is stopped, and after explicit resume. Four unrelated
established TCP sessions and UDP sockets also exchange sequential
payloads continuously during the selected lifecycle; no retry or
reconnect is used. Verify actual interface/FIB selection, exact
activation-drift refusal, retained paused state, explicit detach/adopt,
scoped restart, claim/dependency preservation and cleanup. Five is the
representative test size, not a product limit. This is functional
native namespace evidence, not a physical-fleet capacity benchmark.
Select `NODRIX_TEST_FLEET_PRIMARY=ipip` or `gre-fou` together with
`NODRIX_TEST_FLEET=1` to exercise the same primary lifecycle and
bidirectional application payloads with the corresponding mode, while
the other four peers and the same-peer standby remain GRE. The default
primary is keyless GRE. The fixture checks that the selected native
kernel support is already present (module or observable built-in
configuration); exit 77 and FLEET_MODE_UNQUALIFIED mean the environment
was not qualified. It does not load host kernel modules. The final
cleanup explicitly withdraws the primary route, stops and removes the
selected primary, verifies native absence and, for GRE/FOU, independently
checks the selected receive-port mapping is gone. Test-only mode
selection is not a product prerequisite or runtime policy.

Only fixture-local private handoffs are transferred. Do not interpret
namespace-local evidence as physical-node, WAN, installed-systemd,
or end-to-end Controller/Agent service qualification. The separate
PostgreSQL/mTLS matrix exercises actual negotiated queue behavior with
synthetic native effects. Record exact candidate, artifact and job
evidence in R1.

**Installed managed native carriers.** The existing `native-stl-managed.py`
fixture is for the exact authorized dedicated two-guest lab only. It
uses the actual installed STL provider, separate authenticated fixture
Agents and Controller, native recovery snapshot, protected pairing,
adoption, selected repair/TX Queue/stop/start, receiver-hash-verified
bidirectional TCP/UDP, and scoped removal/retirement. The selected
`--modes ipsec-nat-t` exercises the distinct IPsec NAT-T profile using
the same IPsec CLI and lifecycle; `ipsec` retains the ESP fixture.
Select only the remaining affected mode instead of rerunning previously
qualified modes. `python3 -B validation/stage-b/test-native-stl-managed.py`
checks pure fixture planning and exact IPsec resource selection without
host effects. See R1 #69 for exact artifact, lab authority, recovery,
installed evidence and unresolved acceptance. The fixture's modes and
private test allocations are not product restrictions. No baseline
service replacement, new guest or external measurement is implied.

**Composed native FRP and Backhaul.** The same two-node fixture supports
the opt-in `NODRIX_TEST_COMPOSED_SERVICES=1` with independently verified
`NODRIX_TEST_FRPS_BINARY` / `NODRIX_TEST_FRPS_SHA256`,
`NODRIX_TEST_FRPC_BINARY` / `NODRIX_TEST_FRPC_SHA256`, and
`NODRIX_TEST_BACKHAUL_BINARY` / `NODRIX_TEST_BACKHAUL_SHA256`.
Use the native WireGuard invocation above with those environment inputs.
It composes real selected role-specific release executables with the
existing Journal-owned logical addresses and directed GRE/WireGuard
routes. Both forwarding engines share the logical server address with
independent control/entry sockets. FRP uses explicit native TLS identity
and unreserved dynamic TCP/UDP proxy allocation; only verified process
sockets enter the inventory. Distinct private receiver transformations
prove application association in this controlled fixture, not general
automatic remote registration discovery. It exercises original
provisioner reference retirement, continued exact snapshot readback,
independent stopped-client reconnect for each engine, sibling payload
continuity, source-selected routes, interface counter changes and exact
snapshot cleanup. Native processes are direct fixture children, not
installed systemd services; the real installed role-specific acceptance
remains separate. The full PostgreSQL/mTLS matrix tests singular and
additional FRP-dependent probe queue ordering and exact current catalog.
With the actual selected pre-feature Controller binary, it verifies that an
incompatible retained catalog cannot gain freshness through digest
confirmation or full publication, that independent management still
completes, and that returning to a compatible peer resumes confirmation;
`TestFRPOnlyCollectorUsesExistingSpool` tests independent collector
selection, typed persisted evidence and unchanged effects.

**Typed-route Agent persisted-state downgrade regression.** Run
`go test -count=1 -run '^TestTypedSQLite' ./internal/agent` for the transactional
marker, interrupted pending admission, exact restart receipt, independent writer
binding/handover, oversized or rolled-back telemetry writes, and native
backup/staging/delivery snapshot checks. To qualify actual pre-feature readers,
use a disposable detached worktree of the selected clean baseline (e.g.
`ebdc46011c4ab3915175ca015af617cfa159fad3`), copy
`validation/stage-b/sqlite-reader.go` into the same relative path, and build it
explicitly there (`go build -trimpath -o /absolute/private/reader validation/stage-b/sqlite-reader.go`).
Record that exact baseline and reader SHA-256. Run the same regression with
`NODRIX_TEST_LEGACY_SQLITE_READER=/absolute/private/reader` and
`NODRIX_TEST_LEGACY_SQLITE_READER_SHA256=<verified digest>`. The helper calls
the old source's native Journal/OpenTelemetrySpool, never an emulated decoder.
The fixtures use disposable SQLite and a synthetic effect marker, not installed
nodes. An old reader must accept otherwise compatible legacy-only state and
refuse new typed pending/queue/delivery state without changing the persisted
application evidence. Compatible backup/staging and reopen preserve the exact
fingerprint and delivery bytes. This is a local persisted-state boundary, not
a fleet-wide lockstep upgrade or new engine qualification.

This is real process-level management acceptance, not installed inter-VM engine, service, data-plane or directed-path qualification. Both Agents see the same host resources, and the fixture does not install systemd units, prove independent failure domains, exercise native tunnel effects, or certify protected production enrollment. The remaining dedicated-VM acceptance stays open in Issue #1.

A node configured without a Controller URL intentionally runs in local-only mode; no fictitious remote endpoint or TLS files are needed. The same durable node/epoch identity, operation authorization and journal/fences govern local effects. This does not establish remote trust or enroll the node. A Controller URL with failed trust initialization remains a distinguishable remote-unavailable condition.

The process acceptance also verifies same-native-domain Controller restart with exact retained node-resource source ages before/after, unchanged original bytes/first receipts, strict stale-age policy, and actual delayed offline samples whose poll anchors predate the restarted Controller. It reuses the existing outage/recovery scenario and owner-local compositional reader with detached fixture service intent; no engine, public endpoint or live service claim. This proof test requires a qualified native Linux clock domain and PostgreSQL core random UUID support; unsupported environments retain the conservative Store-local runtime fallback.

### Native Controller recovery bundle (Stage C)

The internal recovery primitive accepts a live Store, coherent configuration and TLS material, a local destination, and optional trusted native client settings. The Controller startup path now binds the exact decoded JSON and loaded management TLS certificate/key/client CA bytes to its internal recovery source. It does not reread or reconstruct these from changing files. Configuration validation checks the opened regular file under the existing absolute-path, ownership and write-permission policy; the Agent shares the same loader and TLS parsing without retaining a recovery source. It validates configuration epoch and certificate/key consistency, uses an exported PostgreSQL snapshot with native `pg_dump`, and writes a private versioned ZIP artifact with a native database dump, the captured configuration, certificate/key/client CA, and a manifest of sizes, SHA-256 digests and external requirements. Publication uses a private same-directory staging file, sync and atomic no-replace hard link; an unsupported filesystem or failed publication is diagnosed, not silently treated as success. A directory sync/cleanup failure after publication can leave an artifact with uncertain completion; reconcile the destination before retrying. Inspect validates the exact member inventory and integrity without extracting or executing the dump. This is a trusted local plaintext artifact, not authenticated encryption; protect its directory and access. No archive-size policy cap is introduced. V4 records the scoped source cluster observation when the base catalog is available, including explicit unavailable optional observations. The same core member names, native database payload and integrity checks are retained. If the base catalog is unavailable, V2 (absent declaration) or V3 (explicit declaration) remains the representation. Supplying an explicit declaration (even empty) in V3 or V4 includes the same additional private member, external-references.json. Each declaration contains a scope and opaque locator, not a credential or evidence of its existence. V1–V3 remain readable; older readers do not understand V4 metadata. The manifest records only the component size and digest, not the private locators. StageExternalMaterial reuses complete verified archive inspection and the shared private atomic directory publisher. The trusted caller independently chooses the exact accepted manifest, destination directory and a subset of reference ordinals with local file paths (optional independently supplied expected SHA-256). No archived locator is opened or evaluated. The same full archive verification preserves the original external-references.json bytes in the private staged set, without copying the database payload or re-encoding the declaration. The whole selection is validated before reading local files; each selected stable regular file is copied once into an ordinal-named private member, synced and measured. A missing, invalid or changed selected file, copy failure, digest mismatch or cancellation prevents publication of the selected set; unselected entries remain explicitly unresolved. Absent versus explicitly empty declarations are preserved. The private external-material.json receipt records source identity, ordinal status and recovered size/digest, not raw locators, selected file paths or recovered bytes. Receipt digests are sensitive (including low-entropy secrets); this is trusted private metadata, not a public report or authenticated proof of origin. ReadExternalMaterialReceipt and OpenRecoveredExternalMaterial use one receipt validator: validate the independently accepted manifest, verify the preserved declaration size/digest against its manifest component, decode the exact reference array, and require exactly one consecutive receipt entry per ordinal. V1/V2 and V4 without a declaration member have zero entries; explicitly empty V3/V4 require their verified declaration and zero entries. Missing/damaged declaration evidence and shortened or expanded receipts are rejected. Historical selection metadata is not proof of current recovered-member integrity; OpenRecoveredExternalMaterial additionally verifies the selected member size/digest on the same descriptor returned at offset zero. The original archive is not needed for reopening; the private declaration remains sensitive and is not embedded in the receipt. Consumers must independently validate semantics and authorization, and keep the directory stable and protected during use. Local files are the implemented retrieval source, not a general limitation on future authorized providers or material formats. V1 remains readable, with no detailed dependency observation. V2 records the connected snapshot exporter network/endpoint, login/effective role, inferred source SSL policy and channel-binding setting, explicit native service file reference (not its contents), and a scoped catalog observation of database owner, encoding/locale, referenced roles, tablespaces, extension versions and foreign servers. An unavailable catalog is distinct from an observed empty list: optional SQL inspection runs under a savepoint and stores a safe diagnostic class/SQLSTATE if it fails without invalidating the snapshot. This is not an authentication or deployment dependency closure: pinned-object catalog omissions, complete role definitions/memberships, tablespace paths, DB connection env/defaults/files, native profile contents, external trust/CA signing and deployment recovery remain external. No unrelated cluster globals or foreign server options are intentionally copied into the manifest; the native dump/config still contain sensitive data. Exact loaded management configuration capture and the scoped database reference inventory are implemented. Internal restore preflight first inspects the trusted local artifact, then opens an independently configured existing target database (never a Store or archive-derived credentials) and observes one read-only repeatable-read target snapshot. It reports source catalog state, actual target connection/version/database OID, shared database property equality/difference/unknown, name-scoped role presence/login flag, tablespace presence, extension exact version availability/installed schema and version/default version, non-system relation count and presence of the public Controller identity relation. It returns the verified source and a diagnostic if target observation fails, not fabricated target values. V1 and unavailable source catalogs retain unknown dependency comparisons. The shared advisory cluster observation in the source exported snapshot uses the collected source role/tablespace names. The independent target transaction adds source ancestors, the destination session login/effective role, database owner/default tablespace and independently selected additional names. Explicit catalog rows use the Repeatable Read snapshot (including database/tablespace owner and grantor joins). The source graph validator also checks that non-root rows belong to the archived ancestor graph. They report missing roots, observed role attributes, direct grantor/member/parent edges across ancestors (not unrelated reverse members), admin and version-dependent inherit/set options, and tablespace presence/owner. Older servers without per-grant options retain absent flags. Native CREATE evaluation for login/current role uses PostgreSQL internal catalog/ACL access, not the explicit catalog snapshot ([MVCC caveats](https://www.postgresql.org/docs/17/mvcc-caveats.html)); the evidence bases are explicitly labeled and may diverge under concurrent changes. A snapshot-present tablespace with missing owner or unavailable native privilege is partial; false is a distinct observed value, and an absent snapshot row is not a positive privilege observation. Implicit membership, authentication settings, complete role definitions, tablespace paths, full ACL/extension/foreign dependency closure and actual object-level privileges remain unresolved; a false CREATE observation may be normal for a default tablespace. Source cluster observation uses the already collected source names and a separate savepoint. V4 preserves the graph and its separate evidence bases; a denied optional query retains the base inventory and native backup. Destination scope adds archived ancestor names even when the destination does not have the source membership. Same-name comparison reports role attribute differences, direct membership differences/missing/target-only grants and unknown version-dependent options, and tablespace owner differences/missing/unknown. Independent destination-only selections are not source deviations; native ACL values are not compared across clusters. Matching fields are not dependency closure, permission equivalence or authorization. The optional catalog uses the same savepoint failure isolation as source inventory. A failed observation reports unavailable with safe class/SQLSTATE and preserves the independently verified base target; no new privilege prerequisite or restore admission gate is introduced. A membership with an unresolvable member, parent or grantor is detected using snapshot outer joins and classified catalog_incomplete through the same optional savepoint; the graph is unavailable, not truncated or reported equal. The two-cluster fixture creates separate scoped role pairs, then reproduces the historical dangling-grantor row shape only inside the disposable clusters (direct catalog update to an actual dropped role OID, not a pre-16 server execution). Both source and target cases verify actual native V4 backup, base catalog preservation, resolved opposite-side ancestry, and unknown comparison without invented grants. See [PostgreSQL upstream](https://www.postgresql.org/message-id/E1oOjHN-00092c-RO%40gemulon.postgresql.org) and [native dump compatibility](https://www.postgresql.org/message-id/E1tlXu6-000Vg6-2h%40gemulon.postgresql.org). Installed extension schema differences are separately reported even when the version matches. The two-cluster recovery fixture tests inherited storage CREATE across a two-edge grant path and actual native restore, independently selected role ancestry, missing quoted names, exclusion of unrelated reverse members, version-dependent options, and a real SQL failure isolated by rollback. A separate bounded experiment in the disposable destination establishes a read-only snapshot, commits a role membership revocation and removes a dedicated empty tablespace through a second fixture-only session, then verifies retained snapshot membership/presence versus native false/unavailable values, distinct login/current role and fresh-snapshot reconciliation. A separate disposable database owner role is renamed after snapshot establishment to verify source/target explicit owner name stability and the fresh observation of the rename. V1/V2/V3 without cluster evidence and unavailable source tests retain unknown source while observing destination-scoped facts. Real native socket/TLS backup fixtures assert source ancestor capture, missing destination ancestor, distinct source/target role attributes, excluded unrelated globals and denied source pg_auth_members metadata with a successful native backup. V4 inspection/staging and absent, explicit-empty and nonempty reference receipts are covered, including actual recovered credentials driving native TLS restore. To validate only the affected catalog/preview consumers without rerunning the native restore matrix, run `python3 validation/stage-b/recovery-bundle.py --preview-only`; its distinct preview completion markers do not certify a full native recovery run. Extension availability describes advertised metadata, not binaries, permissions or an exact native restore plan; filesystem extension metadata is not an MVCC snapshot. The relation count is not a certificate of an empty database, exclusive writer or absence of other objects. Offline recovery staging reuses the exact archive verifier with a private output root; original database/configuration/PEM and any private reference member are streamed and digest/CRC-checked from the same opened archive, and the manifest is re-encoded semantically unchanged. Files are exclusive 0600, directories 0700 (subject to a more restrictive umask), synced before a same-parent no-replace atomic rename. Use a trusted destination parent on a filesystem supporting that operation. Existing destinations, including symlinks, are preserved; an ordinary failure cleans its private unpublished directory. An abrupt crash can retain a private partial directory; a post-publication parent-sync failure returns uncertain durability and leaves the result for reconciliation. The Controller-owned proposal builder shares the strict startup decoder, replaces DSN/listener/socket/local-owner settings with explicit caller input, maps TLS paths to the staged original PEM files or explicitly selected replacement paths, and preserves the original configuration separately, including the epoch, critical budgets and optional retention semantics. The separate controller.candidate.json is not an original archive member, not installed configuration or authorization to start a Controller. Both original and proposal can contain secrets. Explicit new database settings are not a proof of available credentials, TLS/endpoint compatibility or external dependency recovery. No original deployment files, database rows or services are altered. An internal reconciliation preview verifies the archive before accessing independently selected destination inputs. It never parses the source DSN or follows archived paths or locators. The report distinguishes declarations from verified observations and unresolved external obligations. Optional native psql observation reuses the endpoint/role and transport binding and private password-file handling of native backup; it compares the actual separate read-only session identity, database OID, version and required TLS, without invoking pg_restore. Native exit codes and the protected causal failure remain available to trusted local diagnostics; raw stderr is excluded from serialized reports. Offline management TLS checks validate the selected server certificate chain, name and validity against explicitly supplied Agent roots and an optional representative client chain against the selected client CA. Passive socket and listener findings do not reserve or bind paths. No native restore privileges, live management endpoint, service account sandbox, fleet trust, external dependency closure or writer authority are established by these checks. The separate internal RestoreRecoveryDatabase operation requires a caller-selected independent exclusive destination and the exact accepted preview. It re-verifies and stages the archive into invocation-owned private scratch before target access, matches the fresh target observation to the preview, and invokes actual pg_restore using the verified open native payload, the existing pinned native connection and password-file mechanism, exit-on-error and one transaction. It does not use clean/create, overwrite an occupied destination, retry a weaker connection or activate a Controller. This is an independent-target execution path, not a general prohibition on explicitly planned replacement. Stable routing and exclusive ownership remain caller obligations; relation counts and database OID cannot prove either. The result distinguishes not_started, outcome_unknown, restored_unverified and restored_identity_verified (the latter requires the original observation connection to verify database identity and restored epoch/schema). A failed native invocation can have committed before acknowledgement was lost; inspect and reconcile before retrying. The returned causal failure retains bounded protected stderr and a safe exit status, not raw text in reports. Normal completion/failure cleans only invocation-owned scratch; abrupt termination can retain private scratch. RestoreRecoveryDatabaseRecorded wraps the same executor with a private operation directory, new per invocation. It publishes operation.json, intent.json (verified manifest and freshly observed destination before native launch), and result.json (terminal state and safe diagnostics) atomically without overwrite, syncing files and directories. A missing result after intent is outcome_unknown; before intent/result it is preparing. The record is not a replay token. Reconciliation reopens the immutable record and independently connects read-only, reports a separate identity observation and never runs a restore, modifies the record or starts a Controller. Source manifest metadata is sensitive; DSNs, private material, reference locators and raw native stderr are not stored. A corrupt, contradictory or incomplete initialization is diagnosed, not repaired by automatic retry. Non-local provider retrieval and complete external dependency closure and writer reconciliation remain separate. These restore primitives expose no public restore command, writer activation or new product limit. Do not activate a second writer from a restored copy.

Full export remains the default (`BackupOptions.HistoryScope` omitted or `full_database`). The independent option `without_telemetry_history` uses the existing exported PostgreSQL snapshot and native `pg_dump --exclude-table-data=public.telemetry_observations`; all table definitions, constraints, sequences, nontelemetry rows, identities, fences, management receipts, incident policy/domain/transition history and stream frontiers remain. The V5 manifest explicitly records the selected scope and exact number of raw rows omitted from that snapshot (including zero); the catalog summary includes the scope and nonzero omission count. V1–V4 full archives and external-reference contracts remain readable. No history is deleted from the live source. A full backup of a previously restored compact database means all *currently retained* data, not recovery of previously omitted history. The omission count is not a global admission count, spool loss or an increment to pruned_count. Historical analytics may lose coverage or require fresh incident evidence; no historical sample, current health or continuity is fabricated.

The additive schema migration captures the exact retained head sequence/digest from pre-existing stream history once. Ordinary admission atomically advances the independent receipt with the accepted frontier; ordinary retention atomically clears it when deleting the retained head. The independent receipt is small current retry evidence, not raw history; it remains in the native dump even if optional observations are omitted. A compact export verifies the positive accepted frontier and complete sequence/digest proof in the same snapshot before excluding the table data. For a retained head it also compares both stored digest fields against SHA-256 of the actual raw bytes, using the existing digest implementation on only accepted-head rows. For an already omitted head it verifies independent proof structure, while legitimate no-proof pruned/empty heads remain valid. Contradictory evidence is neither rewritten nor exported as compact proof; ordinary full export remains available. No extra database extension or historical payload hashing is required. Snapshot omission counts require a metadata/count scan; no claim of constant-time backup or a fixed saving. On restore, authenticated byte-digest-validated retry of the exact independently proven accepted head can receive its durable ACK without reinserting history. Older absent records, mismatched payloads and normally pruned heads still conflict; no receipt-clock refresh, history resurrection or advancement from an unproven retry. After a compact restore, an already omitted head receipt can remain until the next accepted observation, since there is no raw row for ordinary pruning to delete. Protected database integrity and exclusive writer reconciliation remain prerequisites of recovery, not a defense against arbitrary external mutation. Incident history omission and broader lifecycle management remain separate because unresolved incident proof must be preserved.

Managed on-demand backup, list, verified download and explicit Telegram delivery use the ordinary native ZIP and the shared immutable recovery record, with separate backup execution and current file observations, plus independent delivery attempts and acknowledged receipt/retry diagnostics. No application-level encryption, arbitrary size cap, default deletion or automatic resend. Receipt hashes are computed in the existing output pass; list reads metadata only, selected download verifies the same opened descriptor, and a missing/damaged record does not prevent structural verification of an otherwise valid ZIP. Default tests exercise concurrent creation, native/canceled/uncertain publication, result persistence failure, corrupt/missing/changed files and record, exact descriptor identity, nonregular/unmanaged entries, explicit retry, real loopback TLS/HTTP multipart requests (including configured proxy path/auth), provider 429/413, lost ACK, malformed/inconsistent/pending/early acknowledgements, redirect containment, admission failure, preserved prior intent and immediate receipt on completion-write failure. No live Telegram requests. Full socket/TLS recovery acceptance creates a managed backup while observing the still-running snapshot, reopens and downloads exact bytes, sends the actual ZIP to an isolated loopback Bot API fixture that saves and independently hashes the document, reopens its durable delivery receipt and performs the existing native restore from the received file. Both native negative/rollback/uncertain and loaded-runtime generation checks remain. Record backup/download/delivery/restore timings and sizes; these are fixture observations, not remote provider or production capacity guarantees. Source DB remains live for concurrent management acceptance; installed unavailable-original migration remains unqualified. Public management UI, real provider delivery/retrieval, and installed migration remain outstanding.

The optional private Controller configuration accepts an example (not a default or recommendation) `"backup_schedules": [{"id":"local","catalog":"/private/operator-selected/catalog","interval":"24h","timeout":"30m"}]`. The catalog must be an existing protected directory. Omitted/null/empty section means no schedules; malformed configuration disables only the optional schedules with a safe diagnostic. Each schedule may specify native executable/service/service_file, explicit external references and `history_scope` (`full_database` by default or `without_telemetry_history`) using the existing recovery contract. Interval is a fixed delay after each invocation; timeout is optional, with zero adding no deadline beyond shutdown. Distinct configured identities may run independently. At startup the latest admitted schedule attempt (including failed or incomplete attempts) and its observed completion determine the remaining delay. Manual operations do not postpone the schedule. When overdue, start one fresh attempt, not a backlog; future wall-clock timestamps are diagnosed and use the configured delay. An unavailable catalog is retried at the configured interval. This is one local worker per configured schedule, not cross-process singleton coordination. Backup schedules alone do not enable automatic delivery, deletion or history omission; a compact scope must be selected explicitly. The original archive preserves exact loaded configuration; a separate restore proposal rebinds schedules, backup delivery and backup retention independently, leaving them absent unless selected for the destination.

Optional delivery configuration example (illustrative, not a default or recommendation): `"backup_deliveries": [{"id":"telegram-destination-v1","schedule_id":"local","check_interval":"1m","retry_interval":"10m","timeout":"30m","telegram":{"bot_token":"123:example-placeholder","chat_id":"-100123"}}]`. Keep the configuration and resulting ordinary ZIP private; both may contain credentials. Optional `base_url`, `message_thread_id` and `direct_messages_topic_id` select the provider route/topic. An absent/null/empty delivery section means no automatic sends; invalid settings disable delivery orchestration without disabling local schedules. Use a fresh destination ID when changing the selected route. Plans bind only newly admitted scheduled backups; old or manually created archives can still be sent explicitly. Positive retry intervals opt into retries of known not-started and definitive API 429 attempts, never before the provider's retry-after. Ambiguous effects and other rejections need explicit reconciliation or resend. Catalog evidence retains separate plan and attempt attribution failures without masking valid backup or acknowledgement records. Local archive retention is independent. No minimum copy count, default deletion, encryption, or NODRIX file-size cap.

Multipart transport uses the existing native catalog and Telegram executor.
Default document and part size is 45,000,000 bytes. The optional
`telegram.max_document_bytes` and `telegram.part_bytes` settings select a
compatible document/part size; a standard upload above the selected document
size automatically splits. No total backup-size or part-count quota is
introduced. `recovery merge -archive NEW_ZIP -part ZIP [-part ZIP ...]`
accepts operator-downloaded parts offline; `-archive-sha256 DIGEST` is
optional independent identity evidence. Parts are ordinary Store ZIPs, each
with set identity, range index and digest. The existing native verifier and
private atomic publisher reconstruct the original ZIP, not a new restore
format. The focused tests cover ordering, identical duplicates, missing/mixed/
corrupt parts, expected digest, no-replace publication, cancellation, changed
source, receipt-bound partial delivery, scheduled 429 resume, uncertain
effects, contradictory acknowledgements and storage attribution. Run
`bash validation/stage-b/multipart-recovery.sh` for the separate opt-in
native PostgreSQL fixture: two isolated private socket-only clusters,
24,000 synthetic 4 KiB payloads, actual native catalog backup above 90 MB,
real local HTTP sendDocument fixture, three or more default-sized documents,
provider disconnected and source archive absent during CLI merge, exact
native restore and row-digest verification. The fixture owns its private
clusters and cleans them after stopping. It does not use live Telegram,
installed lab data, Agent ingestion or production resources.

The internal `RetrieveTelegramBackup` consumer uses an independently configured source and selected file ID (or `TelegramFileFromDelivery` with a valid acknowledgement and exact receipt). It uses getFile and verified streaming publication to an explicitly selected private output, or an independently selected local copy when the Local Bot API returns an absolute path. No redirects, credential-bearing diagnostic text or archive-selected routing. A size/digest mismatch, invalid archive or existing output does not publish over an existing file; without expected digest the result is structural/observed identity only. See the [Bot API getFile contract](https://core.telegram.org/bots/api#getfile) and [Local Bot API capabilities](https://core.telegram.org/bots/api#using-a-local-bot-api-server) for current provider limits; a successful upload may exceed the public retrieval limit. Independently downloaded ordinary ZIPs remain usable. Default Go tests use loopback fixtures for selection, rate-limit retry, invalid/uncertain records, remote download failure, private publication and restore rebinding. The native recovery fixture includes configured schedule delivery with restart and receipt-bound retrieval followed by the existing native restore; it makes no live Telegram calls. This is software/fixture acceptance, not installed or production recovery qualification.

`InspectBackupCatalog` combines metadata-only catalog usage and cross-backup delivery history, including last dated attempt and valid acknowledgement even when the local archive is missing, and explicit partial delivery evidence. `PreviewBackupRetention` reports only selection candidates, using explicit exclusive completion cutoff and/or maximum count (newest completed candidates first; zero is an explicit selection). Omitted criteria select nothing; either criterion may select an older candidate. It reports bytes of managed regular archive members, missing/unobserved members and other observed archives separately. A size-matching completed archive is not proven intact by this preview. No archive, journal, delivery record, unrelated file or database row is changed; logical bytes are not guaranteed reclaimed blocks. Both calls are internal management primitives; preview alone never authorizes deletion.

`ExecuteBackupRetention` applies an explicitly accepted preview, reobserved under the selected catalog root. The preview identifies the catalog and each selected archive by filesystem generation (device/inode, modification/change times, logical size and recorded artifact receipt), exact candidate set and remaining completed count. A changed selection is rejected before admission; each selected archive is checked again immediately before unlink. The trusted protected catalog must remain stable against out-of-band replacement while executing. This is metadata identity, not archive-byte integrity, a transactional filesystem snapshot or protection against a hostile writer. Only the fixed managed archive member is unlinked (not a directory or target of a symlink), with containing directory sync before recording success. Backup/schedule/delivery records and unrelated files remain; open file descriptors survive unlink on Linux. No claim of reclaimed blocks or a surviving remote copy.

The same immutable operation journal creates a private `retention-<id>` directory only for a nonempty admitted selection, records the selected preview in intent.json before deletion, records each item result after its effect, and records the final completed/interrupted state. Missing/invalid terminal or item evidence remains unknown/invalid; inspect actual catalog availability independently, never infer a successful historical deletion from a missing file. Cancellation, a changed candidate or a storage/publication error stops further removals; prior completed effects and immediate observations are retained. `ReadBackupRetention` and `ListBackupRetentions` reopen this evidence without rewriting or replaying it. Retention of historical metadata itself remains a separate lifecycle concern.

An independently selected optional private Controller configuration example (not a default or recommendation) is `"backup_retention": [{"id":"local-cleanup","catalog":"/private/operator-selected/catalog","sweep_interval":"1h","max_age":"720h","max_artifacts":8,"timeout":"10m"}]`. Omit/null/empty to disable. Each policy uses explicit nonnegative age and/or count; either criterion selects candidates. Age is measured from a new Controller wall-clock cutoff per sweep. Explicit zero can remove every eligible completed archive, including the newest, regardless of delivery acknowledgement. Operator must choose retention appropriate to their recovery needs; no default deleting policy, minimum surviving copy, forced quota or automatic remote deletion. Each sweep derives a fresh current selection; empty selections create no operation journal, failed sweeps wait for the configured interval, and a restart evaluates current availability rather than replaying previous effects. Optional timeout and Controller cancellation govern cooperative work; filesystem stalls and disk exhaustion are separate qualification concerns. Invalid optional configuration is diagnosed without stopping management. The replacement configuration never automatically adopts an archived backup retention policy. No public UI/API or live-data deletion is authorized by these internal primitives.

Focused tests exercise durable schedule admission, restart calculation, unknown and corrupt metadata, failed attempt retry, optional timeout, cancellation, catalog unavailability, independent schedule identity, restored configuration rebinding and cross-backup delivery/retention evidence. The full native fixture includes the scheduled Controller test in a dedicated source database. To qualify only the affected native schedule path on actual socket and TLS sources, run `python3 validation/stage-b/recovery-bundle.py --schedule-only`. It starts the Controller and its optional workers, obtains a real managed archive and a separate missing-native-tool failure, verifies the exact loaded config from the archive and checks management access and no premature repeat after restart. The same fixture seeds a separate real native archive, activates an explicit retention policy, verifies durable removal while preserving its catalog history, checks the independent successful schedule remains downloadable and confirms restart does not replay cleanup. Focused tests cover serialized confirmation, new backup or changed file identity, stale/wrong catalog, cancellation, nonregular replacement, partial/uncertain operation, concurrent immutable result observation, preserved delivery records, open descriptor continuity and optional worker/rebinding. The focused completion marker is not a new full restore, host-power-loss, disk-pressure or fleet-capacity qualification. The history-scope qualification uses `python3 validation/stage-b/recovery-bundle.py --history-only` on socket/TLS sources: the real PG/SQLite/mTLS intake/retention matrix, the configured compact schedule, and independent full and compact native restores from a populated history fixture. It verifies exact non-omitted tables and schema/sequences, legacy head-proof migration (including pre-migration contradictory digest metadata), retained raw byte/digest consistency, absent-head proof structure, compact failure without publication with full export still available, repeat compact export/restore, actual pending SQLite delivery recovery, matching and conflicting retries without resurrection, post-restore ordinary retention, and source intake after the exported snapshot. Reuse unaffected native restore failure-boundary evidence.

Run the opt-in acceptance on an unprivileged non-production Linux host with Python 3, Go, OpenSSL (RSA/SHA-256 signing for SCRAM channel binding), and compatible PostgreSQL server/client tools available through `pg_config --bindir`:

```sh
python3 validation/stage-b/recovery-bundle.py
```

The fixture creates two isolated disposable PostgreSQL clusters per scenario; use `--source socket` or `--source tls` to run one. The source uses a non-superuser SCRAM role, via private Unix socket or loopback TLS with verify-full and required channel binding. The TLS native service deliberately supplies conflicting endpoint/role and weaker TLS defaults; the live Store's connection identity and policy must win. Native argument construction is checked on both actual source connections for default, environment and service GSS encryption settings. Required TCP TLS pins gssencmode=disable; conflicting effective gssencmode=require or invalid modes are diagnosed without replacing the TLS policy. The real TLS backup runs with GSS encryption preferences in its environment and service profile; explicit conflicts must not launch the native tool or publish an artifact. The socket restore runs with the compatible GSS encryption preference in its environment; the argument-builder test confirms that the TLS-only override is not applied to socket connections, including when an explicit GSS requirement is supplied. Native libpq 17.12 rejects required GSS encryption over a local socket; that native incompatibility is not silently overridden. These checks establish native policy construction and actual restore regression, not a live Kerberos negotiation experiment. Native clients must understand the required connection options; unsupported options fail explicitly without a weaker retry. The existing PostgreSQL/SQLite/mTLS integration matrix populates management, history and incident state. While the exported snapshot is held, it registers another node and verifies continued management; the independent native restore must exclude that later row and reproduce the captured row hashes, schema, indexes, constraints and sequence positions for the fixture. The test verifies no password argument/environment forwarding, invalid executable/format/authentication and TLS trust failures, and reports native dump/restore timings, artifact bytes and exact table/row counts. The fixture also uses a distinct disposable database in the same source cluster for the actual Controller startup loader and native runtime-source backup, without repeating the populated restore matrix. It replaces then removes the live configuration and PEM paths, verifies every archived management configuration/TLS member against the originally loaded bytes, and checks continued Store registration and mutual TLS using the original trust. Default loader tests exercise new-generation startup, old/new CA rejection (including an explicitly presented rotated client certificate), mismatched key, invalid CA, strict configuration and existing config file policy. The self-contained fixture creates matching NOLOGIN role and tablespace globals in both private clusters, with distinct filesystem locations. It grants a representative table ACL and moves that table to the source tablespace, checks the scoped inventory excludes unrelated database globals, restores into the separate target and verifies the restored grant and tablespace. It also checks installed extension metadata, a metadata-only foreign server with a synthetic option excluded from manifest metadata, exact source socket/TLS identity and declared native service reference. A separate private database with denied pg_shdepend access exercises actual native backup with explicit catalog-unavailable SQLSTATE 42501, not a superuser fallback. Default tests cover V1 compatibility, V2 validation, V3 reference preservation and malformed or corrupted reference payloads, unavailable and contradictory inventories. Preflight checks the separate target before and after the existing native restore and confirms unchanged data/schema. Dedicated preview databases demonstrate actual missing source-only role/default tablespace, owner/default tablespace differences, protected non-public relations and unchanged protected data, denied target catalog (42501), unreachable target, unavailable source inventory, and a V1-shaped native artifact. Additional synthetic requested names and extension versions exercise exact absence and parameter binding against the real target catalog; no packages are installed. Default tests cover malformed artifact before any target dial, comparison unknowns and the unchanged historical V2 wire shape. The populated native restore fixture uses the product RestoreRecoveryDatabase execution path with verified offline staging, stale-plan and occupied-target rejection, actual native rollback and post-restore identity checks. The socket scenario restores to a separate private socket database; the TLS scenario restores over verify-full and required SCRAM channel binding to a separately provisioned loopback TLS database with independent CA/password. Wrong native password/CA are tested through pg_restore before successful restore. The socket populated restore uses V4 without declarations; the TLS populated restore uses V4 with actual private declarations and recovers an independently selected local destination DSN into a private material directory, leaves the signing reference unresolved, removes the fixture-owned source credential file, reopens the verified descriptor, parses the recovered bytes with the normal pgx parser, and uses that configuration for actual destination preview/restore. RECOVERY_EXTERNAL_MATERIAL_CREDENTIAL_REOPEN_PASS and RECOVERY_EXTERNAL_MATERIAL_NATIVE_RESTORE_PASS qualify selected local credential recovery and use without deriving a destination from archive data. This does not establish original credential provenance, arbitrary native profile retrieval, CA signing custody or remote secret-store recovery. Default tests exercise ordinal binding (including duplicate declarations/custom scopes), opaque locator non-access, explicit subset and empty/absent semantics, large and empty material, optional expected digest, corrupt/changed source before file access, invalid mappings, missing/nonregular files, private modes, atomic selected-set failure cleanup, existing destination preservation, cancellation, malformed receipts, missing trailing unresolved entries, added consecutive ordinals, explicit-empty/nonempty cardinality mismatches through both reopen paths, preserved noncanonical declaration bytes with original archive absent, missing/truncated/changed declaration or replacement symlink, tampered recovered members and symlink replacement. Shared staging tests retain concurrent no-replace publication and original archive behavior. Additional fixture-owned databases exercise a real event-trigger failure during DDL (all earlier DDL rolls back and the fixture trigger remains), false native success without a restored identity, and real successful native restore followed by a simulated lost acknowledgement (uncertain outcome, exact committed data verified independently). The recorded wrapper is exercised for successful, rollback, false-success and lost-acknowledgement operations. A blocked intent publication prevents native launch. Reopening the record reports original execution state and a separate read-only identity observation; the wrong database is distinguished without reading its identity row. A dedicated disposable subprocess is killed after actual native commit and before terminal publication, then the parent reopens the durable intent, observes matching restored identity without changing the record and independently verifies exact committed content/schema. The test verifies crash-retained scratch and removes only its owned private test directory. This is a real process-loss-after-commit experiment, not a network interruption during COMMIT, a host crash or a power-loss experiment. Default tests cover exclusive concurrent event publication, private modes, incomplete temporary events, contradictory/corrupt records, pre-admission failure and no-dial/no-overwrite on record reuse. Pre-admission tests prove corrupted or changed archive, missing tool/plan and cancellation before launch cause no target dial and clean private scratch. Actual runtime-source and restricted-catalog archives are staged with independently selected replacement deployment settings; normal configuration/TLS loading verifies the proposed paths, original identity/material and optional retention, without opening a replacement Store. The historical V1-shaped native artifact is also staged and its proposal loaded. Default tests cover exact payload and manifest, private modes, existing destinations, symlink and traversal rejection, damaged payload, failed strict proposal preparation, cancellation, concurrent no-replace publication and cleanup. The runtime-source fixture also exercises an actual V4 backup and separate read-only native destination connection. The TLS scenario independently provisions destination credentials and CA, tests correct and incorrect authentication/trust through pgx and native psql, and retains the successful target observation and protected distinguishing diagnostics when native authentication fails. Offline tests cover selected replacement trust material, unknown references, corrupt archive rejection and passive socket collisions without dialing or deleting them. Both private clusters are stopped and verified before cleanup using the existing fixture ownership semantics. Default Go tests separately cover atomic publication/no overwrite, concurrent publication, cancellation, manifest/digest/CRC/member corruption and safe diagnostics. These are real native database backup/restore and software integration tests, not installed Controller recovery, a production migration, a capacity benchmark or a new restore command.

For a direct integration run, the existing `NODRIX_TEST_PG_DSN` source must be an empty dedicated integration database. Set `NODRIX_TEST_RECOVERY_RESTORE_DSN` to a distinct, empty, disposable Unix-socket database with the same role and private fixture authentication; the test intentionally populates it using native restore. Optional `NODRIX_TEST_RECOVERY_NATIVE_SERVICE` and `NODRIX_TEST_RECOVERY_NATIVE_SERVICE_FILE` supply the test's trusted native service profile. Prefer the self-contained fixture above over manually provisioning databases. For the runtime-source consumer the self-contained fixture supplies NODRIX_TEST_RECOVERY_RUNTIME_DSN for its separate empty private database. Complete external authentication/deployment dependency closure and non-local retrieval, arbitrary native-client configuration compatibility, general destination pg_restore compatibility across PostgreSQL versions and TLS/authentication policies, full crash/disk-pressure qualification, installed operational backup and safe writer fencing are not established by this test.

### Explicit-direction paired TCP receiver workload

Use `paired-receiver.py` in an explicitly authorized isolated non-production lab for a matched concurrent TCP workload through a managed service, including direct Backhaul and Backhaul over native logical GRE/IPIP paths. It is a standard-library Python validation fixture, not a product engine, telemetry collector, automatic probe, access policy or throughput limit. The fixture neither provisions instances nor changes routes. Run its local tests with `python3 -B validation/stage-b/test-paired-receiver.py -v`.

A real failure reproduced with iperf3 3.18 `--bidir`: the [client](https://github.com/esnet/iperf/blob/3.18/src/iperf_client_api.c) creates sender streams before receiver streams; the [server](https://github.com/esnet/iperf/blob/3.18/src/iperf_server_api.c) assigns stream direction by acceptance order. A TCP relay can establish backend connections in a different order. Two senders can therefore face each other while two receivers see no payload, even though the tool exits successfully ([upstream issue #2029](https://github.com/esnet/iperf/issues/2029)). Exact installed reproduction, including both application-side socket counters, is linked from Issue #1. Do not rank paths from such invalid runs. The existing one-direction iperf3 evidence decoder and independently identified UDP measurements remain separate; no requirement to replace an operator's compatible installed engine or tool.

Example for a synthetic backend on a dedicated guest, through an existing explicitly private TCP entry:

```sh
# Backend guest; supervise and stop this fixture when measurements finish.
python3 -u paired-receiver.py server --address 127.0.0.1 --port 55201 --bytes 25000000 --rate-bps 50000000 --timeout 25
# Sender/receiver client; use the verified private entry IPv4 and port.
python3 paired-receiver.py client --address "$ENTRY_IPV4" --port "$ENTRY_PORT" --bytes 25000000 --rate-bps 50000000 --timeout 25
```

The byte count and offered rate are matched on both ends (rate zero means unpaced); the timeout is a per-stream monotonic test deadline including setup. Select the workload according to actual lab capacity and the required measurement. The test uses two explicitly role-tagged TCP streams with a shared random run identity, handshakes before concurrent transfer, deterministic direction/offset-specific payload blocks, independent receiver byte and SHA256 checks, and a matching receiver receipt/acknowledgment before socket closure. There is no assumption about backend acceptance order or half-close behavior. Both local data windows must overlap. Failure, incomplete transfer, corrupt data, missing/false receipt or deadline is not success. The fixed small envelope and block sizes are fixture protocol/memory choices, not product limits.

Retain the client JSON and independent backend JSON log (one `stream_complete` per direction for the same run); match the complete receiver record and opposite local roles at the two ends, verify expected byte counts, and require overlapping data windows on **each host's own monotonic clock**. Do not compare absolute monotonic timestamps across hosts. Goodput is the receiver's bytes × 8 divided by its measured elapsed duration. Record actual selected routes, path/engine identities, counter deltas, exact workload and environment, and comparable repetitions, including failed results. A sender's buffered write count is not receiver delivery. A successful paired workload proves that synthetic service during the measured window, not a continuously healthy peer, full capacity, a generally safe automatic failover policy, or production readiness. The deliberately small test protocol is unauthenticated; do not expose its synthetic listener publicly or use it as a production service.

### Passive telemetry collection (Stage C)

The optional experimental Agent config object is `"telemetry": {"sample_delay":"2s","sample_timeout":"5s","buffer_bytes":1048576}` (example values, not defaults or product limits). Omit it (or set it to null) to disable collection; positive values are required to enable. Invalid optional telemetry settings are diagnosed and disable collection without blocking management synchronization or network restoration; the surrounding management JSON remains strictly validated. Delay is the pause **between individual acquisitions**, not a guaranteed fleet-wide interval. The timeout applies to the managed-resource selection and native acquisition, including cooperative executable verification between filesystem calls (not a hard deadline for blocked kernel I/O); the separate local buffer uses the worker context. Additional optional typed sources and isolated node acquisition are described below. Collection proceeds independently of management sync, including in local-only mode. The private spool is the journal path with suffix `.telemetry`; an unversioned existing database is initialized only with an empty schema and no foreign application identity; it retains observations and stream/sequence across restart. SQLite storage overhead and reusable pages can exceed the logical byte budget; provision actual disk headroom independently. Do not delete/restore the spool as a transport retry: its identity and publication sequence are not a native counter lineage. Queue eviction/oversize drops are explicit and critical receipts are not evicted. A missing or unusable spool is diagnosed and retried without disabling local management.

With a configured and working Controller session, enabled telemetry also publishes via the existing authenticated experimental `POST /v1/telemetry` endpoint. The sender uses idle windows after successful management receipt/poll cycles, one request at a time, using the existing request envelope and timeout; the idle permission is checked after durable preparation at network admission, and management does not wait for an already admitted request. The Controller separates compatible identity and management row locks from per-stream storage coordination; revocation is an exclusive transition. Sampling continues during a partition. Delivery may lag collection; observe allocation/drop/accepted sequence separately, never interpret local evictions as proof of remote loss. The Controller stores raw bytes, node/epoch/stream/publication identity, resource, acquisition and first receive time. Typed validation checks the resource namespace and authenticated scope without discarding unknown/retired counter evidence. A status-only publication also carries cumulative loss even with an empty queue. Identical retained retries are ACKed without changing first receive time; conflicting or absent identities below the accepted frontier and regressed new progress are rejected. Older Controllers without this endpoint leave records queued; local management continues. A received HTTP 409 is a durable reconciliation boundary, not a retryable transport outage. The schema-v2 spool retains one exact prepared publication in `telemetry_delivery` (including preparation and conflict timestamps), independently of FIFO eviction and queue-budget reduction. A fresh non-conflict failure releases its snapshot when possible; an interrupted/uncertain attempt is replayed exactly. A failed conflict-marker write leaves the durable pending snapshot and stops further network attempts in the current process until latching succeeds; if restarted before that write succeeds, only that exact attempt can be replayed, and an unchanged conflicting Controller rejects it again. The snapshot adds at most one previously queued observation plus envelope metadata, not an unbounded second queue. On a persisted conflict, startup diagnoses it even offline; normal publication stops for that incarnation, while collection still applies its configured budget. The schema-v1 spool upgrades transactionally without losing stream/sequence/accounting/queued evidence. Older readers may not understand v2; use a compatible backup/recovery plan, not schema edits.

**Explicit conflict recovery:** Preserve the Agent log's stream/sequence/digest and the Controller's matching history/frontier. Stop the Agent normally and verify no other executor owns its journal/spool; retain a consistent backup of the complete private `<journal>.telemetry` database, including any WAL/SHM sidecars that remain. The first rejected snapshot is available in the archived `telemetry_delivery` row; compare it to Controller history and reconcile the reason. If the operator deliberately chooses to retire this stream, move the stopped spool and any remaining sidecars to a new private archive directory with their relative names intact (do not move or replace a live lock file; the empty unlocked `.lock` can remain at the original path). Restart with the original journal/config unchanged; a new spool at the now-vacant original path creates a distinct stream ID. Verify local/remote management remains active, new stream is accepted, and old archive/history remain intact. Do not clear the marker, delete history, or rewrite identity just to silence the error. This does not recover missing historical measurements. No automatic deletion/rekey or proof of invisible rollback is claimed. Controller backup rollback requires explicit recovery and cannot guarantee reconstruction of already acknowledged rows. See the central history and retention section for policy, query and recovery semantics.

The default telemetry tests use real temporary SQLite files, including exact raw payloads, restart, byte accounting, duplicate/foreign ACKs, concurrent append/ACK, transactional failure, contention/timeout, sibling traversal and management-only runtime recovery. `TestNativeManagedLinkCounterEvidence` remains an opt-in read-only test in the existing authorized lab guest. Set `NODRIX_TEST_NATIVE_LINK_COUNTERS=1`, `NODRIX_TEST_NATIVE_EVIDENCE_SPECS` to the exact current managed link resource JSON array, and `NODRIX_TEST_STL_BINARY`, `NODRIX_TEST_STL_IP`, `NODRIX_TEST_STL_DIGEST` to the verified native artifact paths/digest. It seeds only disposable fixture state, runs two traversals through the production collector, reopens and acknowledges the retained observations, and verifies the rate and analytical derivation semantics and unchanged empty operations/claims. Default execution is passive. In the same authorized dedicated lab only, after verifying the actual private peer and route, optionally set `NODRIX_TEST_NATIVE_COUNTER_PING_RESOURCE` to the exact resource key in the supplied specs. The fixture sends eight 120-byte IPv4 ICMP echo requests to that link's private peer between acquisition passes. It checks at least the corresponding 1184 inner bytes and eight packets in each direction, exact native counter deltas and bounded analytical rates; unrelated traffic may increase the measured totals. This bounded load is not a throughput benchmark, deployed-agent or native-to-Controller delivery qualification, application receiver goodput or general peer-health proof.

### Typed telemetry sources (Stage C)

Existing enabled telemetry config remains STL-only when the additional source settings are omitted. For example, to opt into all four sources in the same spool:

```json
{
  "telemetry": {
    "sample_delay": "2s",
    "sample_timeout": "5s",
    "buffer_bytes": 1048576,
    "stl_links": true,
    "backhaul_runtime": true,
    "route_selection": true,
    "node_resources": {"filesystem_paths": ["/", "/var/lib/nodrix"]}
  }
}
```

These are illustrative settings, not defaults, product limits or required filesystem paths. `stl_links` defaults to true when telemetry is enabled; false stops new link observations but does not remove existing queued records. `backhaul_runtime` and `route_selection` default to false. Enable route selection only on an Agent whose Controller accepts the new route kind; it observes currently managed routes without activating, repairing or discovering additional routes. Omit `node_resources` (or use null) to leave node resource sampling disabled; an empty object enables CPU, memory, swap and network with no filesystem reads. Select actual paths whose native read cost and disclosure to the Controller are acceptable. The exact requested filesystem path is functional evidence; no mount enumeration or hidden paths/credential values from engine specs are added. A path that cannot be observed retains the existing explicit per-path unknown reason. Omitting the entire telemetry section still disables its worker and sender.

One scheduling loop uses the existing managed key index to traverse selected Backhaul/route/STL keys and a node-resource singleton fairly, without materializing a fleet-sized inventory. Backhaul and route selection load the current local managed intent and reuses the existing dependency locks and exact digest recheck; a changed/retired/pending/unavailable intent remains a skip or partial observation, not an outage. The observer retains safe failure details, independent local state, unmeasured peer/service state and no credential reference or raw engine configuration. Route publications retain the typed route, exact managed fence and specification digest when available, source anchor, serial managed acquisition order and the existing local slot/FIB evidence (including failures); peer payload remains unmeasured. No new effect, probe or authority admission exists.

Node resource reads can block inside Linux (including statfs on an unresponsive filesystem). The same scheduler owns one optional outstanding read/result slot for that pure native observer; each launch uses its own configured acquisition timeout and immutable selected paths. While outstanding, the scheduler continues managed traversal, even after timeout; a managed-key lookup failure likewise does not prevent independent node acquisition. No replacement is launched until the actual native call returns. A deadline warning is diagnostic, not a fabricated observation or sequence. On return, preserve completed values and cooperative cancellation reasons; a late result uses the original acquisition window. Worker shutdown does not wait on this slot or let it write to a closed journal/spool; a blocked kernel read may survive until it returns or the process exits, but retains no management locks, journal or spool and performs no additional reads after cancellation. There is at most one such in-flight/result object per collector, not one goroutine or backlog per timeout. Managed observer deadlines remain cooperative. Select filesystem scope and sampling/retention budgets with actual I/O, inventory size and capacity; no hard real-time deadline or physical disk quota is claimed.

All kinds share the same exact publication/ACK, durable pending/conflict snapshot, FIFO byte budget and Controller stream frontiers/retention. The existing top-level resource key selects the typed observation: `stl:<link-id>` (unchanged legacy JSON), `backhaul:<instance>` (local managed runtime), `route:<instance>` (managed directed route evidence), `node:resources` (one Agent-visible resource observation scoped by node/epoch). The common acquisition identity is checked against the authenticated session; the implemented typed decoder preserves partial/unknown evidence, optional fields, regressed wall time and exact raw payload bytes. No extra kind column, second spool, migration, endpoint or counter lineage is introduced. History queries accept these resource keys; existing native counter analytics remain scoped to STL keys. New source payloads are advisory; none authorizes an effect or establishes physical-host capacity, utilization or peer health.

The authenticated poll result optionally advertises `telemetry_kinds` from the actual Controller intake implementation. This is diagnostic capability metadata, not a version lock or an extra admission requirement; actual HTTP acceptance and exact ACK remain authoritative. Enable new producers after confirming the Controller accepts their kinds. An older Controller can reject new typed records; an incompatible FIFO head can delay later records until acceptance or ordinary configured eviction. It is not silently discarded, reordered or acknowledged; the actual rejection and missing advertisement (when applicable) are diagnosed, existing management continues, and local loss accounting remains honest. Older Agents can ignore the additive poll response; legacy records and their pending snapshots remain byte-identical across reopen. Preserve compatible backups for any downgrade with new kinds already queued or retained; do not rewrite raw observations or sequence/stream identity.

Tests exercise mixed FIFO exact replay/ACK, scope rejection, typed shape, source config, managed-intent skips and typed safe errors, blocked-node independence and shutdown, management journal failure, capability metadata without gating, and actual management-only configured Agent collection. The real PostgreSQL/mTLS matrix sends node observations from native Linux reads, managed Backhaul and STL fixture observations through the production spool/sender, loses a committed ACK, retries after reopen, verifies raw typed history/filter/pagination, native STL-only analytics, Controller schema reopen, retention/frontiers and continued authenticated management. This is representative software integration, not installed-systemd or deployed inter-VM qualification.

### Central history and retention (Stage C)

The experimental Controller config optionally enables `"telemetry_retention": {"max_age":"720h","sweep_interval":"5m","batch_rows":1000}` (examples, not defaults or product limits). Omitting the section or setting it to null retains history without automated deletion; invalid optional policy logs a diagnostic and does not prevent Controller startup or enable deletion. Positive age, interval and batch count are required when enabled. **Enabling or reducing retention intentionally deletes old raw history**; review storage/retry requirements and archive necessary evidence before making that operator decision. Restart the Controller to apply policy. Each sweep takes one cutoff from the PostgreSQL receipt clock minus max_age; rows with `received_at < cutoff` are eligible, not rows selected by Node observation time. Late arrivals with ancient or regressed Node timestamps are retained for their receipt-age window. Each transaction selects the oldest eligible unlocked stream and deletes up to batch_rows within the existing request timeout; skip busy streams and try again on the next sweep. Seek the globally oldest receipt and try its stream lock once. If busy, skip that stream for this batch and seek successive ordered receipt pages with the existing index, grouping each page to one oldest key per stream before locking one available candidate. Increase the transient page size under contention without limiting total eligible rows or stream count. The fallback uses fresh statement snapshots and the original cutoff, may defer newly arrived older keys or released streams to a subsequent batch, and adds no persistent index, store or policy. Large contested histories still need measured CPU/I/O and timeout qualification. Row deletion and pruned_count/last_pruned_at commit atomically with the durable-commit policy. No stream identity or management receipt/authority is deleted. Zero progress can mean a busy stream rather than no expired rows. A canceled/failed batch rolls back; an ambiguous database commit must be reconciled from durable state, not the log alone. Age-based policy is not a hard physical disk quota: ingest rate, PostgreSQL dead tuples/vacuum, shared pool, indexes and backup capacity need qualification.

Retention preserves the accepted sequence frontier even after the last raw observation is removed. Ordinary pruning clears the independent accepted-head receipt when pruning that head. A previously accepted record whose payload and independent proof are absent still receives the established HTTP 409 reconciliation response (no resurrection or fabricated ACK). The compact recovery scope preserves a separately proven current head as described in the native recovery contract; this is not an exception for ordinary pruned history. Configure an age horizon appropriate to retry/partition recovery; use the explicit archive/new-incarnation procedure when that conflict is observed. A newer publication in the same stream may carry an older observation time; it receives a distinct current receipt time. The cumulative pruned_count counts rows actually removed by this policy, not all historical absences or remote losses. dropped remains local spool loss (including potentially accepted in-flight evictions); accepted_sequence is a frontier, not a count. No precise expiry-vs-never-received claim for each missing sequence is possible from these aggregate fields alone.

Read history via the existing Controller owner Unix socket, not its remote mTLS listener. The experimental GET endpoints are:

- `/v1/nodes/{node}/telemetry/history`: optional `resource=stl:lnk_...`, `resource=backhaul:<instance>`, `resource=route:<instance>` or `resource=node:resources`, `stream=<id>`, `basis=received|observed` (default received), `from` inclusive and `until` exclusive RFC3339 timestamps, `limit` positive page size (default 100, not a fixed maximum), and `cursor` from the prior response's next_cursor. Indexed times have PostgreSQL microsecond precision. Results include stream, sequence, resource, acquisition start/observation and receipt times, exact payload_base64 and payload_sha256. Base64-decode and parse the JSON with a lossless integer consumer; the digest verifies the raw original bytes, including precise counters and acquisition windows. Ordering is by (received_at,stream,sequence) regardless of the time filter, not native acquisition order.
- `/v1/nodes/{node}/telemetry/streams`: optional limit and cursor, ordered by stream ID. Returns allocation/drop/accepted frontiers, last report, pruned_count and nullable last_pruned_at; a fully pruned stream still appears. A registered node with no history has an empty array, an unknown node returns 404. Historical reads include revoked nodes for the local owner only.

Keep scope/time filters identical when following a cursor; page size may vary. Cursor is a position in live committed history, not a snapshot or grant. Deleting the cursor row does not invalidate its position. Concurrent arrivals committed behind a cursor (including Controller clock regressions) or concurrent pruning can make a traversal incomplete; for a changing window requery/overlap and deduplicate by node/epoch/stream/sequence, never treat a missing page as proof of zero or health. Page size and query time budget bound caller-selected work, not total history; choose a suitable page size for payload size and memory. Example (replace the socket and node with actual values):

```sh
curl --unix-socket /path/to/controller.sock 'http://localhost/v1/nodes/node-a/telemetry/history?basis=received&limit=100'
curl --unix-socket /path/to/controller.sock 'http://localhost/v1/nodes/node-a/telemetry/streams'
```

The opt-in real PostgreSQL/mTLS matrix includes a populated telemetry schema upgrade, production local Unix peer authorization/remote route denial, raw digest, time basis and cursor boundaries/ties, pruning during stream contention, full stream expiry and old replay rejection, late new publication, atomic failure and cancellation, ordinary management progress while deletion is held, exact retained retry and worker-driven draining/reopen. Native tests remain independent of the central fixture. These are software/representative integration results, not deployed capacity or native-to-Controller qualification.

### Native offline Agent state recovery (Stage C)

The internal `agent.BackupOfflineState` takes the actual configured journal path of an independently selected stopped Agent, its expected node/epoch and a new trusted private destination directory. It reuses the runtime's exclusive per-database ownership locks, holding both journal and spool locks through publication. Supply the actual configured path, not an alias; out-of-band SQLite writers must already be absent. It does not stop a process, mutate source management state, run migrations or apply telemetry retention. A present telemetry database is included even if collection is now disabled; an absent spool is explicitly recorded, while an absent main file with a surviving recovery sidecar is diagnosed. Creating/holding the ordinary lock files is not a source data change. Read-only native SQLite backup copies committed WAL pages via the pinned driver's backup API; a locked, sidecar-free source uses immutable read-only access to avoid creating empty sidecars, while a WAL source can use native shared-memory files. No raw file-copy consistency assumption or cross-database online snapshot claim.

The artifact is a private directory, distinct from the Controller ZIP: `agent-state.json`, `journal.db` and, if present, `journal.db.telemetry`. Each standalone database is normalized only on the destination, checked with native integrity/foreign-key checks and the supported version-specific table/column, primary/unique-key and foreign-key structure derived from the Agent's actual runtime DDL in a transient empty in-memory reference, then synced and recorded with exact size and SHA-256. The read-only native verification reuses normal startup's node/epoch, spool accounting/frontier, pending delivery and interrupted journal checks. It also verifies that each unresolved pending/uncertain operation matches its own resource reference in the V1 flat or V2 source-qualified namespace, with no orphan, terminal or duplicate references; a V1 spool must have its delivery migration namespace available. No runtime migration, generated receipt, queue trimming or historical effect replay is performed during verification. Reject inconsistent evidence for explicit reconciliation without modifying the source. The original SQLite version, management claims/fences/operation and outbox bytes, stream identity, queued records and durable delivery snapshot are preserved. The existing private staging publication syncs files and directory and atomically renames without replacement. An ordinary failure removes only its unpublished partial; publication with uncertain parent durability is diagnosed and retained for reconciliation. Artifacts and their metadata are sensitive plaintext, not authenticated against an adversarial replacement, not complete Agent deployment/trust/engine backups and not proof against loss that preceded capture.

`recovery.ReadAgentStateManifest` reads private metadata only. `agent.StageOfflineState` accepts the independently accepted exact manifest and a separate new destination. It streams and verifies the same opened component bytes, checks the copied native databases against the accepted identities and versions before publication, rejects contradictory spool/sidecar inventory, and leaves the original artifact and existing destinations untouched. Capture and staging protect the selected source database/component, sidecar and ownership-lock names even when absent, by comparing the normalized destination basename and actual parent-directory identity (including aliases). The configured source directory is resolved as supplied, without lexical simplification of symlink/parent components; the destination alone uses the staging publisher's normalization. Staging also protects its manifest. Unrelated names and independent storage destinations remain usable. The stable trusted-parent contract and no-replace publication are unchanged. No use of archived filesystem paths, in-place overwrite, automatic startup, new incarnation, epoch change, ACK rewrite or writer authority transfer. Normal startup of a separately authorized candidate is still responsible for runtime migration, pending-effect reconciliation and selected spool budget. Never run restored and original writers concurrently; reconcile actual host effects, local trust/deployment, old Controller generation and stale snapshot/receipt frontiers before operational activation. An old local snapshot cannot by itself establish that subsequent local or central effects did not occur.

Run `go test -v -count=1 -run '^TestOfflineState' ./internal/agent`. A real abrupt child exit at the existing effect boundary leaves both committed SQLite WALs, a pending external-effect receipt, a local fence and claim, a sent receipt, and an evicted but durably conflicted telemetry delivery. Native backup captures them without changing source main/WAL bytes. The independently staged copy is reopened through the normal Journal/TelemetrySpool paths; it preserves fence, pending ownership and ACK state, rejects a foreign epoch, reconciles the real fixture effect without repeating it, and preserves exact telemetry bytes, stream, queue and conflict. Negative cases cover active writers, absent/orphan/foreign spool, wrong epoch, cancellation, unchanged clean source, existing destinations, unexpected sidecars, nonregular member, digest mismatch and native corruption even with matching metadata. Native-integrity-valid regressions with incompatible required columns/unique keys, inconsistent spool accounting and delivery identity/digest, or missing, duplicate and mismatched journal pending references are rejected in both capture and staging even with accepted matching byte digests. Reserved destination name collisions (including absent spool/sidecars/lock under aliased parents) cannot publish, while valid sibling destinations and identical names under independent parents work. A configured path containing an intermediate symlink followed by a parent component is tested with native database and lock identity, reserved-name rejection in its real parent, independent capture/staging, unchanged original journal and ordinary source journal/spool reopening. Populated V1 journals and spools preserve flat operation keys, terminal receipts, pending claims and exact queued observations through capture/staging; normal startup upgrades only the explicitly selected candidate and reconciles without repeating effects. The test records actual small-fixture sizes and capture/stage durations, not deployed-node, power-loss, capacity or end-to-end Controller migration qualification. No installed Agent modification, CLI/UI or new runtime admission policy.

### Restored management evidence without the source Controller (Stage C)

The internal `agent.StageOfflineManagement` reuses the existing verified private Agent staging path and additionally projects resource and operation evidence from the same immutable staged journal. It preserves V1/V2 operation identity and source qualification, fence/local authority, managed and pending references, canonical typed resource/command/receipt digests, and receipt delivery bookkeeping. A malformed historical row produces a separate unavailable observation with a safe diagnostic; ordinary staging continues to preserve the original bytes when its existing validation succeeds. No runtime initialization, generated receipt, queue trimming, extra copy or mutation of the original source/artifact. Evidence is available only after successful staging; publication uncertainty remains the existing error boundary.

The internal `controller.ObserveRestoredManagement` uses the independently selected recorded restore operation and connection, reusing its target/epoch/schema observation in the same read-only repeatable-read transaction as the management rows. The caller selects the trusted staged observations; manifests and unkeyed semantic digests do not authenticate them. The report includes Controller node registration/enrollment/revocation observations, selected Agent snapshot identities and separate comparison states. Unselected nodes are not observed, not assumed offline or failed. Multiple selected snapshots for one node and different epochs are not silently combined. A node absent from the Controller snapshot stays explicitly unregistered, even if Agent evidence is available. A failed per-node Controller projection preserves other successful comparisons through a read-only savepoint. A changed restore target/identity cannot yield comparisons.

Each comparison includes both actual saved authority rows and separately labeled historical desired/returned records, local managed/pending evidence, and differences in operation/receipt evidence including sent receipts, missing rows, changed command fingerprints, absent/different receipts and matching uncertainty. The same local and remote wire ID are distinct. Matching terminal receipt pairs are counted; matching authority is not equivalence of desired state or host effects. Digest comparisons use canonical typed command/receipt/spec semantics, not raw JSON encoding or proof of authorship. Neither absence, equality, the Agent sent bit nor timestamps alone establish causality or permission to replay, clear claims, change fences, revoke, enroll or activate a writer. Reports are protected local recovery evidence, not raw secret/command/receipt exports, current liveness or an activation plan. Management projection reads selected nodes' retained management rows; memory/scan/large-history costs remain unqualified.

The same staging/restore report projects optional spool evidence independently. Distinguish an absent spool, missing selection, failed projection, V1 without durable pending state, V2 durable status-only or data attempt (including conflicted and evicted attempts), current FIFO/status position, queued count/bytes/highest sequence and cumulative local allocation/loss. The current FIFO head can still be the pending attempt; it is not a post-ACK prediction. Reuse the runtime saved publication and delivery readers without startup, budget enforcement or ACK. The Controller reads selected node/epoch stream frontiers, pruned counts and recorded head proof, preserving separate stream incarnations. For the exact pending and FIFO/status positions only, observe whether the stream exists, the counters regress, the sequence lies above the accepted frontier, actual retained bytes hash to the saved digest (check the recorded digest separately), or a missing raw accepted head has a matching, differing, malformed or absent independent proof. Earlier absent sequences never inherit the accepted-head proof. No raw payload in the report, no all-history comparison, inferred remote loss, invented ACK, replay, clearing a conflict, or permission to activate. A valid proof does not authorize sending or acknowledging; matching digest is not authenticated authorship. Independent management and telemetry observations use separate savepoints within the same outer snapshot; safe stages/classes and PostgreSQL SQLSTATE identify failures. Failed outer transaction or savepoint recovery cannot become a successful report. Actual telemetry repair/transfer, native effects, endpoint/trust, writer generation and unreachable-node operational decisions remain separate.

Run `python3 validation/stage-b/recovery-bundle.py --source both --management-only` in the existing unprivileged validation environment. The first phase makes a real old native Controller backup, advances actual Agent and Controller receipts and fences after that snapshot, then captures selected native SQLite journals. The harness stops and verifies/removes the exact private source PostgreSQL cluster before the second phase; no source connection credentials are supplied to the restore/observation phase. The product recorded restore consumes the independently accepted old full archive on another socket cluster, and a compact archive on an independently authenticated TLS cluster. The native V2 spool fixture distinguishes an accepted-but-unacknowledged pending head evicted after the snapshot, a new queued head above the restored frontier, separate retired stream metadata and an ACKed post-snapshot position whose payload is no longer queued. It checks real retained-byte digest in the full case, saved compact accepted-head proof in the compact case, contradictory digest/proof and absent proof in disposable target fixtures. Compare verified staged Agent evidence with actual saved Controller rows (including stale desired/returned fences, post-snapshot already-ACKed and uncertain local operations, unobserved/revoked/orphan nodes), reject ambiguous selections/different epochs/different target observations, preserve independent evidence on malformed historical rows and actual PostgreSQL statement errors (division-by-zero SQLSTATE 22012 isolated in each management/telemetry scope), and compare database and artifact contents before/after. Separate default focused SQLite tests cover V1/V2 management and spool projections, retained/evicted/conflicted and status-only attempts, invalid queue-head evidence, historical projection failure without lost staging, digest/identity boundaries and comparison categories. This is native source-unavailable database recovery and saved management-state comparison, not installed fleet migration or activation. No public UI/CLI/API, runtime admission policy, dependency or new persistent service is introduced.

### Selected restored Controller writer handover (Stage C)

Run `go test -v -count=1 -run '^TestWriterBindingPreservesJournalAndSpool$' ./internal/agent` and `python3 validation/stage-b/recovery-bundle.py --source both --writer-only`. The latter reuses the two-phase native fixture above: actual old source PostgreSQL cluster is removed, the independently selected full socket or compact TLS archive is restored, and the original selected Agent journals/spools remain on the fixture host. The internal consumers prepare the selected restored writer, bind and capture the stopped Agent under existing locks, stage the exact accepted artifact, and admit one node at a time. Check exact preparation/admission retries, invalid source key and retired-key rejection, no mutation on contradictory fence/admission, real post-snapshot takeover receipts in disposable integrity-valid native Agent copies with regressed current fence, contradictory equal-fence local authority or missing current authority (accepted manifest/digests; ordinary capture/staging preserved; no partial Controller history, eligibility or handover record committed), valid older receipt fences and independent node admission, generation-independent local evidence (actual authenticated release evidence accepts the ordinary empty field and rejects current/other nonempty generations without database changes; historical remote receipt retry remains valid), saved post-snapshot receipt import, old dispatch exclusion, retained historical desired/returned/telemetry rows and pending local authority, independently delayed node and explicit orphan enrollment, unreachable/revoked isolation, real HTTPS mutual TLS and old endpoint key rejection despite ordinary TLS trust, exact readback and subsequent new-generation effect execution without repeating an old effect. The existing sender resolves the saved pending telemetry proof through its normal ACK path and continues FIFO. A subsequent native backup binds the actual loaded writer key and unchanged data epoch. The lifecycle-aware fixtures also verify a full source schema 3 to bound schema 4 recovery and a compact source schema 1 backup followed by post-snapshot lifecycle evidence from bound Agent journal 11. Admission upgrades the restored Controller marker atomically with history and authority; intentionally stopped state remains stopped, and only an explicit current-writer action starts it. The engine adapter in this integration fixture is simulated; native Linux effects, full installed service migration, deployment trust distribution, automatic rollback, global exclusivity and representative fleet capacity are not thereby qualified. The default SQLite regression separately covers populated V1/V2 journals, unchanged receipt/claim/spool evidence, existing/foreign/locked selection, exact retry and fresh-successor binding.

The shared certificate-history variant is `python3 validation/stage-b/recovery-bundle.py --source both --writer-only --writer-certificate`. It extends the advanced Backhaul writer fixture with an independent FRP certificate consumer and the same actual PostgreSQL, SQLite, native backup/restore and mTLS paths. The full source schema 7 image prepares bound Controller schema 8; the compact source schema 1 image predates the retained Agent certificate and lifecycle history and upgrades the bound Controller atomically during admission from schema 2 to 8. The bound Agent journal is schema 15 in both. The fixture checks the exact acknowledged certificate receipt/fingerprint and retained native generation and claims, deliberately stopped activation, contradictory admission rollback, old-writer rejection, explicit current local authority return when central intent is stale, new-writer certificate application exactly once, preserved historical desired state until an actual verified new action, and subsequent bound backup. Markers `CERTIFICATE_WRITER_HANDOVER_PASS` in both modes and `RESTORED_POST_SNAPSHOT_CERTIFICATE_INTENT_PASS` in compact mode qualify the real management/data recovery contract; the native engine adapter is deterministic and does not substitute for installed TLS peer/payload qualification.

### Local operator recovery (Stage C)

The [local recovery guide](../../docs/RECOVERY.md) owns the operator commands and
recovery boundaries. Default tests exercise offline plan inspection, protected
plan publication, exact selected material and menu cancellation, including
real CLI subprocess SIGINT/SIGTERM while idle with open stdin. Run
`python3 validation/stage-b/recovery-bundle.py --source both --operator-only`
for the existing disposable socket/TLS native source-unavailable fixture
consumed by the new command dispatch. The socket case also captures a real
ordinary version-1 source without writer or compact-history proof fields
using the CLI, verifies full backup without source schema mutation and the
actionable compact fallback, then restores that exact legacy archive.
A separate valid native archive with an unsupported Controller schema verifies
source-only inspection, actionable incompatibility and absence of plan,
native child, admitted restore record or destination mutation, including an
older published plan; original archive bytes remain unchanged. The socket
case also prepares and resumes a V2 successor in a separate empty database.
The TLS case retains the existing compact source capture. It verifies the real PostgreSQL restore,
explicit confirmation and exact resume, selected TLS trust, private SQLite node
backup/bind/capture, separate node admission/retry, mismatched manifest and
active-lock failures, absent/revoked nodes, new-generation contact through the
actual Controller/Agent service functions and a subsequent native backup. The
TLS case simulates missing terminal publication after actual commit; prior #39
owns actual child process-loss evidence. This fixture has a simulated source
engine history, not installed native Linux data-plane or fleet acceptance.

### Native database storage inspection (Stage C)

Use `python3 validation/stage-b/recovery-bundle.py --source both --storage-only` on the existing unprivileged validation environment. This creates isolated native PostgreSQL fixtures and runs only `TestNativeControllerStorageInspection`; it does not rerun native restore or install anything. The fixture compares database and every owned table's reported size against independent PostgreSQL size calls, observes history growth, verifies an unclassified foreign table is not assigned a managed category, observes storage while a management row is locked, and checks that missing relations and cancellation cannot become zero measurements. It verifies retained history and stream frontiers are unchanged. Socket and independently authenticated TLS modes emit `NATIVE_CONTROLLER_STORAGE_PASS` and `DATABASE_STORAGE_ACCEPTANCE_PASS`, followed by `DATABASE_STORAGE_ACCEPTANCE_COMPLETE`. The ordinary Go tests compare SQLite page counters and database/sidecar file lengths and allocated blocks against independent native PRAGMA/stat, preserve pending receipts and spool evidence, distinguish reusable pages after an actual ACK from logical database size, and cover cancellation, absent files and nonregular final paths. These observations do not certify a host-wide total, installed fleet reporting, deletion eligibility, free disk or physical reclaim after pruning. Backup storage inventory tests use actual private catalog artifacts, delivery/retention records, publication hard links (including across selected roots), a sparse staging file, partial/unknown/nonregular selections and canceled observations. They compare independent stat file lengths and allocated blocks, preserve retained receipts and archive availability, distinguish conflicting role/size observations, and exclude unrelated content. The existing `recovery-bundle.py --source both --schedule-only` native Controller fixture additionally measures the real catalog roots after the scheduler/retry/restart/retention sequence and compares retained archive lengths against the independent catalog status, reporting `NATIVE_BACKUP_STORAGE_PASS`. The explicit native mount-view regression is `sh validation/stage-b/backup-storage-mounts.sh`: an unprivileged private user/mount namespace with private propagation creates and then discards disposable bind mounts only. It compares the original root with a nonrecursive bind alias exposing the underlying recognized backup directory rather than its mounted descendant, another equivalent bind view, ordinary path/symlink aliases and reversed selection. Independently observed native file lengths/blocks must yield the same three-archive/two-record union; native unique mount IDs also verify the actual duplicate-root optimization when available. The ordinary Go tests cover unavailable mount identity and cancellation after prior successful collection, preserving scope ordinals and evidence. The explicit fixture requires user namespaces and mount tooling in the test environment only; no host mounts, runtime privilege or production prerequisites. These are regular-file union measurements, not complete directory/device/host usage or shared journal allocation.

### Central native counter analytics (Stage C)

The internal Controller `Store.ReadCounterHistory` accepts a node, managed STL resource and a `CounterRange` (boot ID, network namespace, nonnegative from_ns and greater until_ns in native boot-clock nanoseconds). It is a backend consumer, not a new public route, CLI, dashboard or monitoring policy. The caller provides a cancellation/deadline budget. The read validates resource scope and payload digest, and obtains node existence, node-wide stream frontiers and all retained observations for that node/epoch/resource in one read-only PostgreSQL repeatable-read transaction. It releases the transaction before analytical CPU work. Separate calls see separate snapshots; no live history cursor is used for analytics. Returned observation and reference arrays align by snapshot-local index: stream/publication sequence, original payload digest, first receipt time and typed native evidence including exact uint64 counters, native windows and original wall timestamps. The raw history API remains the byte-exact source while the row is retained. Stream allocation/drop/accepted/pruned metadata is node-wide, not loss attribution to a resource or native sequence. A known node with no retained evidence has unknown coverage, not zero; unknown node is an error.

- Native counter sequence is sorted **within each lineage across spool streams**, never by arrival, indexed wall time or publication sequence. Intervals return deterministic lineage/sequence order; lineage identifiers themselves do not order different incarnations in time. All observations of the resource participate in detecting missing/ambiguous positions; there is no unsafe wall-time or range prefilter. An absent predecessor, skipped native sequence, duplicate position (even equal payload in distinct publications), unqualified/retired observation, domain change and observed discontinuity never fabricate a bridge. The duplicate position and edges touching it are excluded; the next unambiguous pair can qualify. A later retained sample may fill an earlier gap on a new read; a pruned sample may remove coverage. The per-sample domain/predecessor disposition and per-interval reason preserve missing/ambiguous evidence without assigning an unrecorded cause or timestamp. The existing `DeriveLinkCounterInterval` remains the sole pair qualification/rate implementation.
- Rollups select one recorded boot/network namespace for one resource. Other clock domains and unplaceable observations remain visible, not included. No UTC mapping, cross-host clock alignment or proof against an unrecorded boot-clock offset change is implied. Pair rates use native elapsed bounds, not observation/receipt time; wall regression remains diagnostic. Continuity is inferred, not proof against unseen recreation/reset/wrap. Exact interval provenance refers to both source observations. Conflicting possible overlap of qualified adjacent native intervals (including timed unavailable/reset intervals) is excluded from rollups on both sides, not resolved by receipt order. Adjacent edges sharing the exact same endpoint acquisition are allowed; their shared uncertain window is not counted twice. Native sequence allocation precedes the actual acquisition: a third retained observation with a valid window in the selected domain that can lie strictly inside a pair's outer span excludes that pair from the rollup (intervening_acquisition_evidence), even if the third observation is reversed, overlaps an endpoint, has a conflicting identity or ambiguous/retired lineage, or never forms a timed interval. The pair result and exact source references remain available; no replacement rate is inferred. A separate observation merely touching the outer boundary, invalid/unplaceable windows and other clock domains do not establish an intervening timed acquisition. Genuinely disjoint pairs retain coverage. Untimed/missing/gap evidence cannot itself supply a covered interval.
- The requested range is half-open in elapsed-time accounting. Include an interval only if its entire possible acquisition envelope lies inside the range (previous start >= from_ns and current end <= until_ns); an exact zero-width endpoint at until is a permissible closing boundary. A straddling interval is reported but contributes nothing: no interpolation, prorating or zero filling. A sample is not a timestamped event count; this convention assigns the measured read-to-read change to its elapsed span, not individual packet times. Adjacent exact boundaries can partition covered intervals without duplication; uncertain crossing intervals can leave coverage missing in adjacent buckets.
- Per direction and metric (bytes, packets, errors) sum qualified deltas as an exact decimal integer, including totals beyond uint64, and divide by **covered** elapsed time, not number of samples or whole requested duration. For contiguous edges sharing endpoints, elapsed uncertainty telescopes using the outer two acquisition windows. Sum min/midpoint/max elapsed bounds of disjoint runs only; the rate estimate and inverse-duration bounds are counts/s. `unknown` means no qualifying interval for that metric (no delta/rate/elapsed); `partial` means some covered time but not provable full requested duration; `complete` means the lower elapsed bound equals the requested duration. Measured zero is an exact delta "0" with positive coverage. Report elapsed bounds, requested duration and used interval count alongside any estimate. Local ingress and egress bytes/s are not application receiver goodput, peer health or an application traffic direction.
- Query-time derivation retains no additional rows and does not extend raw retention. Initial cost is proportional to one resource's retained observations and node stream metadata, with sorting/overlap analysis O(n log n); memory scales with the retained evidence. Measure representative history/cardinality, request budgets and concurrent management/storage contention before adding persisted rollups or native indexing. If future derived history survives raw pruning, resolve retention and reproducibility explicitly rather than silently retaining it. No fixed sample cadence, maximum history size, forced TSDB or new storage quota.

The default evidence tests cover out-of-order sequences, per-metric coverage, exact and uncertain boundaries, missing/duplicate/reset/other-domain evidence, overlap (including randomized pairwise cross-check), weighted elapsed/rate bounds and exact wide totals. The real PostgreSQL/mTLS matrix additionally tests late cross-stream native positions, raw provenance, snapshot consistency across a committed deletion/frontier change, cancellation and independence from management/stream locks, actual retention, and pruned retry rejection. Health/alert policies, UTC presentation, deployed capacity and native-to-Controller transport remain separate qualification scopes.

### Management contact freshness and failure diagnostics (Stage C)

The internal Controller management-health read uses one statement for enrollment/revocation, existing authenticated join/poll `last_seen` and the evaluation database wall clock. With a positive caller-selected freshness duration, it reports administrative states `not_enrolled` / `revoked`, `unknown` for missing or future contact evidence, and `recent` / `stale` for known nonfuture contact. The exact freshness boundary is recent. Contact age and evaluation/contact timestamps preserve the evidence; age is omitted if unrepresentable. This is not a new heartbeat, admission check, proof of present reachability, node clock measurement, process/link/service assessment, alert action or externally exposed endpoint.

Runtime diagnostics use the existing structured logger. For handled Controller failures, inspect the service logs for `stage`, `class`, `cause`, `error_type`, applicable `sqlstate`, schema identifiers, request route/status and node/epoch/resource/operation/stream/sequence context. The response includes a server-generated `X-Request-ID` matching `request_id` in Controller logs; the Agent records that ID for a valid header and retains status-based retry classification. Missing IDs (older Controller, transport failure or failure before the handler) are not fabricated. Inspect both service journals using the actual configured unit names and time range. The first changed telemetry failure is logged with correlation; a changing random request ID alone does not defeat existing repeat suppression. SQLite synchronization/delivery diagnostics retain typed result codes; publication reads and ACK accounting reads, record deletion and accounting updates identify their failing stages, with stream/sequence when the publication is known. A failed local completion after a valid remote ACK keeps the durable pending publication for exact retry; no fabricated identity from an incomplete read. Request body errors distinguish the existing configured byte envelope (including its actual limit), cancellation/timeout, read failures, malformed JSON and additional documents; handled response status/body and correlation remain unchanged. Driver messages containing data, SQL values, DSNs, private payloads and arbitrary remote response text are not copied into these diagnostics; the original typed causes remain available internally. Unknown external errors retain type and stage rather than making unsupported claims about cause. Existing response bodies, authority, receipts and conflict/retry rules remain intact.

Focused tests cover freshness boundaries and clock inconsistencies, typed error propagation, correlation and sensitive-data handling, actual SQLite publication/ACK-path faults and rollback/exact retry through worker logging, and bounded request decode failures (including trailing input and reads returning bytes with an error). The opt-in PostgreSQL/mTLS matrix additionally verifies actual lock and check-constraint failures with matched Agent/Controller request IDs and meaningful SQLSTATE/stage, and management freshness reads under node writer contention. This is targeted diagnostics work, not an exhaustive audit of every runtime/upstream log, nor a complete incident/notification implementation.

### Local runtime evidence (Stage C)

The existing identity-verified STL native reading optionally includes `admin_up` (the Linux UP flag) and `oper_state` from the same `ip` inventory row as counters and MTU. Missing/malformed flags omit administrative state; observed false is distinct from missing. Missing/non-string operational state is omitted; an actual UNKNOWN or an unfamiliar state string is retained as observed, not interpreted as down. The projection still requires the exact verified link interface name/index/native mode, and optional state changes neither effect readback nor counter lineage/rate qualification. Existing passive spool and raw Controller history carry these additive optional fields without a new route or schema; historical samples can lack them.

Internal `Journal.ObserveManagedBackhaul` accepts a validated Backhaul intent and binds the observation to the exact managed node/epoch/resource, fence and stored spec digest. It takes the existing operation dependency keys as shared nonblocking read locks, checks the managed intent and pending local-address dependencies in one short SQLite transaction, and releases the transaction before native I/O. Unmanaged, stale, pending, contended or unavailable evidence is not an outage. A pending dependency never authorizes or schedules an effect. Use the existing operation/receipt diagnostics to reconcile ownership. Errors retain typed causes, safe stages and partial observations; no configuration or credential references are copied into runtime evidence.

The adapter uses the existing verified executable/template/effective unit, owned configuration/removal proof, process identity and native `ss` inventory. Unit activity and enablement are separate observed facts; a main PID without verified ownership is not a verified process. A verified process can be observed independently of enablement. Visible configuration absence is advisory only; the effect reader still requires the existing parent-directory durability confirmation and exact prior operation predicates. The server listener reading separates control TCP, entry TCP and required entry UDP. Each is verified, absent, unknown or conflicting; disabled UDP is not applicable. A missing PID association is unknown, not a proven foreign owner. Positive exact socket matches are retained alongside conflicts or incomplete inventory. Inventory completeness describes parser coverage, not remote reachability. Missing entry sockets can coexist with a successful local engine start and do not diagnose peer handshake or payload failure. Client role has no server-listener requirement. All observations are sequential local read windows, not atomic snapshots or proof of present reachability. Peer and service availability remain unmeasured.

Default regressions exercise optional state/identity, listener ownership/scope/malformed inventory, shared legacy vs advisory readback (including durable vs visible absence), managed intent/dependencies/locks, partial errors and real SQLite read failure. The opt-in existing Backhaul release loopback test checks actual typed socket state after separate synthetic TCP/UDP receiver echo; the existing dedicated-VM systemd fixture additionally checks runtime evidence before install, after start, after stop and after removal when its authorized environment is available. The PostgreSQL/mTLS counter-history fixture checks preservation of the optional local fields; this is not native-to-Controller or deployed host qualification. The local Backhaul reader does not schedule or publish observations, add a public route, or infer a service-health/alert action.

### Node resource evidence (Stage C)

The internal `Journal.ObserveNodeResources(ctx, filesystemPaths)` reads the current Agent-visible Linux view on demand, independently of adapter configuration, managed resource ownership and Controller contact. The on-demand observer itself has no scheduler, delivery envelope, endpoint or authority effect; the existing optional scheduler can use it through the typed telemetry source selection. It does not open a journal transaction, run a subprocess, change namespace, probe traffic, or enumerate filesystem mounts. The caller selects the absolute filesystem paths; no paths means no filesystem read, exact repeat paths are read once, and distinct paths are not canonicalized or deduplicated as physical disks. A relative path produces an individual unknown result without losing other observations.

- CPU: [Linux procfs](https://docs.kernel.org/filesystems/proc.html) aggregate `/proc/stat` CPU counters in USER_HZ ticks, plus the count and sorted exact IDs of unambiguous per-CPU rows observed (not CPU quota or affinity). User/nice already include guest/guest_nice, and iowait can decrease. Retain individual exact uint64 values, not a summed total or a utilization percentage. Missing/malformed/ambiguous fields are absent, observed zero is a value.
- Memory: `/proc/meminfo` MemTotal, MemAvailable, MemFree, SwapTotal and SwapFree, with checked kB-to-byte conversion (1024). Available is the kernel estimate, not simply free; no fallback to zero or guessed utilization if fields are absent. Impossible relationships are partial/inconsistent while independently observed values remain available. Procfs can be virtualized or expose the host view, not necessarily cgroup limits or the Agent's allocatable RAM/CPU.
- Filesystem: [statfs](https://man7.org/linux/man-pages/man2/statfs.2.html) on the exact requested path, with local filesystem type/FSID, raw block and inode counts, positive fragment size and independently checked byte conversions. Free blocks and blocks available to unprivileged users remain distinct. An inconsistent/unrepresentable count is retained as raw evidence, not used to invent capacity bytes. Zero inode counts can mean the filesystem does not report inode capacity. FSID is neither a global identity nor proof that different paths or mounts can be safely aggregated. This is path-visible filesystem capacity, not disk/device capacity, I/O performance or a quota promise.
- Network: [Linux interface statistics](https://docs.kernel.org/networking/statistics.html) `/proc/net/dev` maps receive/transmit header columns to per-interface bytes, packets, errors and drops. Unknown/reordered/additional columns do not cause guessed offsets; malformed rows and ambiguous names do not erase qualified siblings. Drops have procfs's folded counter semantics, not peer packet loss. A complete empty inventory differs from unavailable/incomplete evidence. Names are exact local name-scope. Optional native interface inventories before and after the procfs read qualify a unique positive ifindex only when both agree for that exact name. Missing, ambiguous, failed or changed identity leaves counters intact but does not qualify an interval; inventory failures retain typed diagnostics. Name/index agreement is not instance ownership or proof against unseen index reuse. Stacked/tunnel/virtual/physical interfaces can count the same traffic, so no sum or inferred peer throughput. Managed STL rate evidence retains its existing stronger identity/lineage contract and is not replaced. Non-UTF-8 Linux names and requested filesystem paths use exact byte identities (JSON base64 `name_bytes` / `path_bytes` with empty text field); no lossy name normalization.

Each reading identifies its source, observed/partial/unknown state and reason. Native I/O failures use the shared safe diagnostic stages and typed causes; the returned error can coexist with successful independent observations. Unattempted reads after cancellation are unknown, not failed resources. The Agent's node/epoch and wall-clock acquisition bounds identify the observation; boot ID and network/mount/time namespace identities are retained only when both boundary observations agree. A missing optional time namespace is unknown without rejecting the kernel. CPU and network sources each have a separate optional CLOCK_BOOTTIME read window, not a wall-clock duration or a cross-namespace continuity guarantee. Missing clock/identity, identity change or incomplete source does not erase raw values or qualify a rate. Sequential reads are not atomic and the view can change between them; no physical-host capacity or live health verdict is asserted. Cancellation is cooperative; a native syscall (including statfs on a remote/unresponsive filesystem) may block until the kernel returns, so future recurring acquisition must account for its selected paths and I/O budget. No new goroutines or automatic filesystem scan are used here.

Focused default tests cover exact wide/zero counters, optional fields, duplicate and malformed records, conversion overflow, partial native I/O, safe diagnostic causes, scope drift, clock failure, cancellation, exact raw byte identities and no unsolicited filesystem reads. The opt-in `NODRIX_TEST_NATIVE_NODE_RESOURCES=1 go test -v -count=1 -run '^TestNativeNodeResourceEvidence$' ./internal/agent` observes actual Linux procfs and statfs on the current authorized non-production worker and a disposable SQLite journal, checking independent windows and unchanged operations/claims/outbox. Its expected host capabilities are fixture expectations, not new product prerequisites. It does not qualify every filesystem/kernel/container, cgroup capacity, recurring resource budgets, deployed health publication or native inter-VM operation. Typed collection/delivery is described in the shared telemetry section; the qualified analytical consumer is described below.

### Qualified node resource analytics (Stage C)

The internal Controller `ReadNodeResourceHistory` uses the shared native counter history snapshot reader (read-only PostgreSQL repeatable-read), selecting the current node/epoch and typed node-resource key. It returns aligned raw observations, exact publication provenance and node-wide stream frontiers; digests are checked before decoding and raw bytes are not rewritten. Calculation happens after releasing the transaction. Retention may change future answers. A nil counter range requests capacity snapshots only. A counter range selects the observed boot/mount/time domain and a positive CLOCK_BOOTTIME interval; exact selected interface names additionally require the observed network namespace. The range is caller-selected, not a prescribed cadence or limit on collection.

- Capacity is a per-observation gauge, requiring observed measurement scope but no previous sample: RAM unavailable is MemTotal minus MemAvailable (no MemFree substitute); swap used is SwapTotal minus SwapFree; zero total has no percentage. Filesystem used is total minus free; unavailable is total minus available to unprivileged users. Independently checked bytes, exact selected paths, unknown/impossible operands and distinct filesystem scopes are preserved. No cgroup entitlement, physical-disk capacity or FSID deduplication is implied.
- The collector allocates a process-local native series and sequence before each node acquisition, independently of spool incarnation and publication order. Legacy/on-demand observations without lineage remain valid raw evidence. The shared counter timeline sorts within series, detects missing/duplicate native positions, separates observed clock/scope domains and excludes competing/intervening acquisitions. CPU and network windows are evaluated independently. Only qualified adjacent pairs wholly covered by the requested native range contribute intervals; no extrapolation, interpolation, or silent gap bridging. Wall-clock regression is diagnostic, not a duration.
- CPU uses exact nonnegative deltas of the eight base aggregate tick fields and the same exact observed CPU row set. Execution includes user/nice/system/irq/softirq; idle, iowait and steal are separate. Guest ticks are already included in user/nice; when present their subset relationships must be consistent. A decreasing counter (including iowait), changed CPU set, missing operand or zero total delta does not establish a utilization estimate. Exact tick totals are retained even above uint64 range; fractions describe recorded aggregate tick accounting, not entitled CPU time.
- Network derives independent ingress/egress byte, packet, error and folded drop rates for each selected interface with qualified name/index identity and nondecreasing counters. Shared native elapsed minimum/estimate/maximum bounds account for independent acquisition windows. Observed zero delta is valid; missing fields remain unknown; a detected decrease invalidates sibling rates for that interface. Neither stable sampled identity nor monotone counters excludes unseen recreation/reset. Continuity is inferred, not certified. Local counters are not peer goodput, packet loss, or a sum across stacked interfaces.

The default tests cover wide exact deltas, accounting/identity conflicts, gaps, late and competing observations, native ranges, zero vs missing, and legacy compatibility. The existing opt-in native Agent fixture checks actual CPU IDs, interface observations and independent acquisition lineage; the PostgreSQL/mTLS matrix exercises native collection through the SQLite FIFO and authenticated intake, exact retained provenance, late acquisition completion across streams, pruning and management independence. There is no new external endpoint, persisted derived series, aggregation across interface incarnations, probe, scheduler, threshold policy or health verdict. Native host and isolated database/TLS checks are representative software validation, not deployed inter-VM, cgroup-capacity or fleet-scale qualification. The advisory evaluation layer consumes these qualified observations as described below.

### Advisory health, threshold and incident evaluation (Stage C)

These internal read-only consumers do not schedule probes, change management or data-plane effects, publish notifications, persist incidents or expose a new endpoint. The existing `ReadManagementHealth` retains independent authenticated join/poll contact, enrollment, revocation and caller freshness policy. It is not node or service liveness.

- Local runtime: `Store.ReadRuntimeHealthHistory` reuses the exact typed retained-history snapshot/digest reader and binds the selected node, current epoch, resource, fence and specification digest to an explicit caller expectation of local running requirements. The caller supplies the Backhaul role and whether entry UDP is required. Each publication separately retains raw typed evidence and reference, local component decisions and the Controller receipt-age assessment. STL exact observed presence, administrative UP and operational UP are separate; observed UNKNOWN/unfamiliar operstate is not down, and counter-lineage retirement alone does not erase verified local state. Backhaul configuration, active unit, verified main PID/process and required control/TCP/UDP listener identity are separate; enablement is not a live running requirement. Client listeners are not applicable; a server UDP entry is not applicable only when the exact runtime observation confirms that applicability and agrees with the caller's expectation. Missing or contradictory UDP applicability cannot certify readiness. A definite observed unmet requirement can coexist with unknown siblings; incomplete/contended/unowned/revision-mismatched observations cannot certify readiness. Local readiness is not peer handshake, receiver payload health or proof of present reachability. Raw and assessed peer/service states remain unmeasured. Historical readings are not selected as current by arrival or node wall time.
- Freshness: the shared read-only repeatable-read snapshot also returns the database-clock evaluation timestamp from its first node read. Receipt age is evaluated separately from reported acquisition timestamps; a delayed old sample accepted recently has a recent **receipt**, not a recent source measurement. Future/inconsistent receipt timestamps are unknown. No cross-node clock mapping or source-age guarantee is implied. Management retains its existing independent contact freshness semantics.
- Point capacity: `NodeResourceHistory.EvaluateGaugeThresholds` classifies the retained RAM unavailable, swap used or exact requested filesystem used/unavailable fraction. A zero denominator has no percentage. Unknown/ambiguous/missing path or unavailable operands do not become normal. Each result is aligned to the original observation and reference; point measurements have no confirmed continuous duration or incident transitions.
- Interval thresholds: `NodeResourceHistory.EvaluateIntervalThreshold` and `CounterHistory.EvaluateIntervalThreshold` consume the existing analytical snapshot for one selected CPU accounting fraction or local directional counter metric. Network selection uses an exact interface name; STL and node rates preserve their different qualified identity contracts. Multiple policies can reuse the same history without another DB query. The existing repeatable-read reader decodes/digest-checks each raw publication once into a sealed, typed source with its exact ordered publication references. The qualified snapshot owns that source and analysis; the advisory methods accept only metric and policy, not independent observations, references, derived values or ranges. Results carry immutable reference provenance (scope, ordered stream/sequence, original payload digest and first receipt), usable independently of later history reads or retention. Explicit inspection views retain the original typed raw/analytical shape but are detached; inspection copies only requested data and cannot be used as the evaluator. The policy path neither clones nor reserializes the retained history, and detached result elapsed/window values cannot mutate the original. Each analysis retains its original exact native domain, range and interface selection (detached from caller-owned mutable selection); a different query, even of identical duration, requires fresh qualification rather than reinterpreting the old intervals. The caller supplies finite enter/recovery boundaries in the metric's units (fraction, bytes/s, packets/s, errors/s or folded drops/s where supported), high/low direction, severity label and nonnegative confirmation/recovery durations; no default thresholds, fixed cadence or policy cap. For high conditions, breach requires the entire possible band >= trigger and clear requires the entire band < recovery; low is symmetric (<= trigger, > recovery). Equal enter/recovery boundaries mean no hysteresis band. A wholly intermediate band is hold; a band straddling a decision boundary is unknown. Comparisons use exact ratios of qualified integer operands against the round-trip decimal representation of the policy number, compiled once per policy evaluation, not rounded display values. Bounds are acquisition-window uncertainty, not statistical confidence.
- Historical incident episodes: only fully qualified, wholly in-range adjacent intervals ordered by native acquisition time can accumulate confirmation. Use the minimum possible elapsed span across contiguous qualifying interval averages, telescoping shared uncertain endpoints; do not sum sample counts or infer continuous instantaneous violation. One episode opens after the caller-selected minimum breach duration; repeated breach or hold on the same continuous qualified run does not open a duplicate. Consecutive clear averages can resolve after the recovery duration. Ambiguous threshold evidence interrupts pending duration and makes an open episode unconfirmed; later qualified same-identity evidence can confirm/resolve it without asserting what occurred during that uncertainty. Missing acquisition/metric identity, excluded intervals, reset, incompatible identity or discontinuous runs end the preceding episode as unresolved, never recovered by a different run. A later run may establish a separate episode. The result retains source observation indices, elapsed bounds, decisions, qualified interval count, last qualified native window, and the minimum uncovered tail (nil if no qualified metric). An open episode with a provably unobserved tail is unconfirmed, not automatically closed. All times and indices are snapshot-local evidence, not exact physical onset/recovery timestamps, durable incident IDs or current alert state. Retention and late data can change a subsequent answer; no evidence is extended beyond the raw retention contract.

The default tests cover exact boundary/uncertainty, wide arithmetic, missing versus zero, duration telescoping, hysteresis, duplicate suppression within a qualified run, ambiguity, recovery, identity/gap/reset/tail behavior, runtime revision/ownership/components and UDP applicability, exact native query and observation/publication snapshot binding, detached nested source/analysis/result views, repeated/concurrent policy evaluation, receipt freshness and cancellation. The existing actual PG/mTLS matrix exercises runtime and analytical consumers on exact retained raw evidence, row-lock independence, late cross-stream acquisition, pruning and separate management progress. Native node gauge/interval evaluation is exercised through the real collector-to-history path; managed engine fixtures in that matrix remain synthetic. The optional prior PR #17 native log wording now reports observed available byte intervals without claiming that a zero delta occurred; deterministic zero/missing assertions remain. Current-source qualification is described below. Current-state selection, receiver/service and path health, notification lifecycle and external delivery, operator-approved UI, sustained load and installed-host qualification remain distinct subsequent work. The durable historical incident consumer is described below.

### Durable historical incidents (Stage C)

Internal `Store.ReconcileLinkIncidents` and `Store.ReconcileNodeIncidents` persist decisions from the same sealed retained snapshot and qualified threshold edge builder as retrospective interval evaluation. They accept no caller-supplied rates, evidence references, transition state or effects. Point gauges and runtime/contact observations do not establish duration-based incidents. There is no background incident scheduler, external API, UI, current-source-health assertion, delivery queue or notification sender.

- A policy ID/revision is immutable and binds Controller epoch, node, exact resource, selected metric and threshold (including severity and confirmation/recovery durations); changed definitions conflict and require a distinct revision. Each exact native boot/namespace domain has an independent checkpoint and initial native origin. Advancing its horizon processes only forward eligible intervals. The committed forward watermark is the end of the last processed native interval, not the maximum previously requested horizon. A request strictly behind it is a no-op with no retained-history read or checkpoint write; the validated node, policy, revision, domain and origin and the database-clock receipt-age assessment still apply. Such a result explicitly does not reconcile the anchor or attest retained-history integrity. A shorter-than-previous but forward horizon may process new evidence; an equal horizon still checks late or contradictory retained evidence. Other domains and revisions never imply recovery of the former. Retrospective analytical reads remain available for arbitrary valid native ranges. Receipt max age is an assessment parameter, not a policy admission limit or source-age guarantee.
- Confirmation uses the shared exact boundary comparisons and conservative elapsed bounds across exact shared endpoints, not observation counts, reported wall-clock order or arrival order. Pending duration is requalified against retained evidence before advancement; only an eligible suffix through the exact previous endpoint can survive loss or contradiction. Older/replayed intervals do not rewrite committed historical decisions or create another opening. Previously recorded transitions describe the decision on their original snapshot; they do not certify the whole original run after late evidence/pruning. A gap, overlapping late interval, ambiguous/lost anchor or incompatible identity yields unresolved, not recovered; a new qualified run can open separately. Pruning only the prior prefix may retain the exact terminal anchor, allowing a new eligible shared-endpoint interval to continue the same inferred lineage. Uncertain threshold evidence interrupts pending duration and may mark an open incident unconfirmed; recovery requires new confirmed clear duration on the same continuing identity. A hold does not reconfirm. Missing tail coverage, unknown/unqualified intervals, pruned-only anchor and receipt freshness are returned independently of the last historical condition. Source freshness remains unknown. Neither a recent receipt nor a historical open/resolved transition is a current health verdict.
- Each opening has a stable digest identity over policy/revision, domain and the exact confirming endpoint publications. Transitions use a strictly increasing per-domain sequence; they retain the original snapshot clock, reason, exact native windows, publication stream/sequence/digest/first receipt, native lineage/sequence and, for opening/recovery, a compact ordered hash-chain commitment to all confirming edge endpoints. Raw telemetry remains the sole measurement store: the ledger does not copy payloads or hold foreign keys that block retention. Pruned intermediate observations cannot be reconstructed from the commitment. Internal checkpoint and event bytes preserve the serialized decision even for legal JSON source strings not representable in PostgreSQL JSONB. `ReadIncidentTransitions` uses a caller-selected page size and per-domain cursor, not a global commit-order cursor or an incident-count limit. All records are explicitly historical and not eligible for live delivery.
- Internal `ReconcileLinkIncidentBatch` / `ReconcileNodeIncidentBatch` accept any caller-selected collection of independent requests for one exact resource and native range. All valid checkpoint versions are loaded before one shared sealed read/qualification; node CPU and network domains remain separate and only the active selected interface union is derived. Each policy uses its own threshold, receipt age, immutable identity, proof and independently committed checkpoint; input-aligned results report failures or conflicts without undoing another successful policy. Duplicate same-domain requests compete under the same optimistic version check, rather than silently overriding one another. A shared read failure affects active evaluations; obsolete requests need only a valid node and database-clock assessment, provided their context remains live. No batch-wide atomicity or new global cursor is implied. Single-policy operations reuse the same implementation.
- Read the checkpoint version before opening the repeatable-read history snapshot; evaluate outside the write transaction. A single per-domain row lock and optimistic version comparison atomically commit the compact checkpoint and batch of new transitions, with the existing durable commit policy. A conflict requires a fresh read/evaluation; a lost reply can be reconciled with the stored cursor and replay without duplicate transitions. Independent domains and ordinary management need no shared incident row lock. One checkpoint per domain and only state transitions are retained, not a row per sample. This initial explicit reconciliation reads the full retained scope to detect late/ambiguous evidence; batch reuse removes redundant reads and qualification for a shared range; repeated scans across ranges/resources, fleet-scale concurrency, incident retention/archival and current-health/source contracts still need qualification before scheduling or live delivery. No arbitrary data cap is introduced.

Default tests exercise confirmation/recovery, uncertain and hold states, loss/ambiguity, pending requalification, native gaps, replay and compact proofs. The opt-in actual PostgreSQL/mTLS matrix adds populated additive migration, native CPU/interface ingestion to durable transitions, deterministic STL observations, independent Controller reopen, revision conflict, retention, failed checkpoint transaction, durability under asynchronous session settings, competing reconcilers and verified management progress. It verifies obsolete requests while the retained-history table is locked, shorter-but-forward and equal-horizon behavior, shared snapshot replay, independently committed mixed policies with injected rollback/conflict, and native CPU/interface scope parity. It also compares separate and batched policy replay, retrospective and durable evaluation on a real 10,000-interval PostgreSQL history with synthetic fixture bytes and checks event/checkpoint storage cardinality; this is not an installed fleet throughput or source-health qualification. See the exact candidate PR for measured results and environment.

### Exact source freshness and recent local evidence (Stage C)

Internal source qualification is independent of the historical receipt-age, native counter continuity and incident contracts above. An authenticated successful management poll optionally returns a Controller-issued causal anchor bound to the node and epoch. The existing collector captures it **before** the selected managed/native acquisition or asynchronous node acquisition launch; a later poll, spool append, publication or replay never re-anchors that sample. No extra poll, per-anchor database row, scheduler, credential, transport or effect is introduced. A Controller/Agent without this optional evidence continues existing management and telemetry; missing, malformed, foreign or unsupported anchors never gate admission. Raw bytes and their digest remain authoritative.

On first admission the Controller retains one optional elapsed-clock receipt stamp alongside the existing exact history row, bound to its node, epoch, resource, stream, sequence and original payload digest. Exact retries preserve both first receipt and stamp. The HMAC key authenticates the causal anchor/stamp in distinct domains; these are advisory proofs, not grants or protection against a dishonest authenticated measurement producer or a compromised Controller/database. Both times use Linux `CLOCK_BOOTTIME` (includes suspend), not the Agent wall clock or the database receipt clock. A single optional 32-byte advisory seed in the existing Controller identity row is generated using PostgreSQL's native strong-random v4 UUID generator (two binary UUIDs, 244 random bits, no extension or secret bind parameter). Initialization uses the existing durable commit policy and preserves the committed winner of concurrent starts. A domain-separated HMAC derives the in-memory proof key from that seed, the Controller epoch, native Linux boot ID and canonical BOOTTIME namespace offset. On trusted Linux procfs the process leader's child and current namespaces must match the current thread; the kernel's offsets file refers to the child namespace ([Linux time namespaces](https://man7.org/linux/man-pages/man7/time_namespaces.7.html), [kernel implementation](https://kernel.googlesource.com/pub/scm/linux/kernel/git/netdev/net/+/146cc263e457ff6055fe7829e4f4b0b5d5dd86/kernel/time/namespace.c)). Equal native domain and seed preserve existing age bounds across Controller process/Store restarts; they do not reset age or re-stamp rows. Changed boot, offset, epoch or database seed cannot verify prior stamps. Older process-local tokens remain unqualified after upgrade/restart. Missing native domain support, absent seed-generation capability or failed optional initialization fall back to the previous independent Store-local proof with safe diagnostics; management and telemetry admission remain available and malformed non-NULL seeds are not silently replaced. The seed is protected database/backup material, not exposed by the API or application logs, and has no authority role; read access to it can forge advisory clock proofs, so do not distribute it in diagnostic exports. No per-poll/intake query, extra request, scheduler, new credential, or token format change. Controller VM snapshot rollback, cloned kernel clock/identity, fabricated procfs or out-of-band clock namespace changes are not qualified. Restore/host migration and writer fencing remain separate recovery requirements.

`Store.ReadSourceObservation` binds a caller-selected exact node/current epoch/resource/stream/sequence/digest in one indexed raw-history read. It reuses the typed digest/scope decoder. For a verified same-clock first receipt, elapsed time since admission is a lower bound on source age; elapsed time since the verified pre-acquisition poll anchor is an upper bound covering the entire acquisition. Recent requires the complete upper bound within the caller's positive age policy; stale requires the lower bound strictly beyond it. A straddling, inconsistent, absent or unverified bound remains unknown; a fresh receipt never proves a fresh source. Database-wall receipt freshness is reported independently. Neither value establishes uninterrupted sampling or absence of later changes.

`Store.ReadRuntimeObservationHealth` additionally applies the existing exact fence/spec/role local-runtime assessment to that publication, exposing recent local evidence only when source age qualifies and the node is enrolled and not revoked. It preserves historical partial components and independent unmeasured peer/service state. It does not select the latest observation, prove present liveness/continuity, infer a peer or application success, trigger alerts, or authorize repair. See the retained runtime selection contract below for scoped selection across managed observations. Actual peer/service probes remain subsequent work.

Validation covers exact clock bounds, scope/domain and incarnation substitution, native boot/offset parsing, same-domain restart and foreign-domain rejection, concurrent additive seed initialization and malformed-seed management fallback, missing/malformed anchors, source capture before delayed acquisition, first-receipt replay, actual native node acquisition and authenticated SQLite/PostgreSQL/mTLS transport, exact runtime revision/partial semantics, database wall-clock independence and populated additive migration. Existing history/ACK/management tests remain applicable. The proof adds a small optional token to raw telemetry and one nullable stamp to the existing row, without duplicating measurements; measure actual end-to-end storage and capacity before fleet scheduling.

### Retained runtime selection (Stage C)

The existing single managed collection loop optionally attaches one serial acquisition position (`runtime_order`, collector incarnation and increasing ordinal) before each STL/Backhaul observation attempt, including contention/partial attempts. It is independent of publication order, receipt/Agent wall time and native counter lineage. Different managed resources share that ordinal allocator; a gap does not prove a missed sample of a particular resource. A new Collector starts a distinct series; no persistent counter, additional polling, scheduler, index, schema or observation store. The separate asynchronous node source retains its existing native position, not another managed ordinal. Missing/malformed/future representations are unqualified, never admission requirements; legacy readers can ignore additive raw fields. This evidence assumes the authenticated collector honestly reports its serial attempts, not remote attestation.

Internal `Store.ReadRuntimeSelection` selects retained evidence for the caller's exact expected runtime scope, not a presumed active revision. One read-only repeatable-read snapshot binds enrollment/revocation, verified raw history and the exact selected publication. Iterate the resource history using the shared digest/scope validation and common acquisition projection; keep one compact frontier per collector series and aggregated unordered evidence. Validate every raw digest and common identity; fully decode and qualify the selected publication, not every historical engine inventory (already checked at admission). This selection read is not a full typed-history audit. Within a series the unique highest ordinal is later than lower retained positions; an equal highest position in separate publications or a proven contradictory earlier start leaves that series unqualified. Across series/unordered observations, require the candidate's verified pre-acquisition anchor to strictly follow all other competing verified receipt bounds. This is sufficient, not exhaustive; overlapping bounds cannot be ordered by arrival, and a proven competing start after the candidate receipt prevents even a partial head. Missing receipt proofs outside a known serial cohort cannot silently be discarded. Old same-series samples remain orderable across Controller clock incarnations. A same-domain Controller restart can now preserve existing causal bounds across collector series; different native domains or legacy missing proofs remain incomparable without actual causal proof.

Return `unique_retained`, `partial_retained`, `ambiguous_retained` or `no_retained`. A partial head preserves its independently assessed exact recent/local/receipt evidence but cannot promote the selected recent local state. A unique retained head is assessed through the existing exact revision and source freshness contracts; never substitute an older matching or healthy observation for a newer mismatch/partial/failed one. Revoked/unenrolled nodes and unqualified source freshness cannot qualify recent local readiness. A unique head covers **only retained evidence at the snapshot**, not absent/pruned/undelivered/newer native observations or uninterrupted sampling. Continuity, peer/service health and authority effects remain unmeasured; no live incident delivery or external API/UI. No history deletion is required to read exact comparable evidence. Mixed legacy/clock-domain/Agent incarnations can remain globally incomparable until actual ordering proof exists; preserving a native Controller clock domain across a process restart does not imply proof across a reboot or remove older incomparable history.

The initial reader streams the complete scoped raw history, using compact per-series summaries rather than a materialized history/Cartesian comparison. It releases the snapshot before final exact assessment, uses the caller's cancellation context and takes no writer/management locks. No row/series limit. Full-scope scan cost, raw payload verification, per-series memory, sustained contention and repeated fleet reads require measured qualification; do not infer a capacity guarantee or add speculative persistent indexing. Tests cover permutation-invariant order, partial and contradictory evidence, serial attempts under contention and asynchronous node isolation, actual authenticated PG/SQLite/mTLS publication, reverse delivery/wall order, exact replay, legacy/duplicate/cross-incarnation ambiguity, stale/revoked evidence, pruning and independent management. Synthetic managed samples do not prove installed peer/service behavior.

### Configured adapter inventory

A node with no configured engine can start its local executor, enroll and synchronize. The Agent reports its registry through the authenticated POST /v1/poll request (experimental matched Controller/Agent contract). The Controller stores the configured adapter names and last authenticated join/poll contact time; its local owner-only GET /v1/nodes/{node}/inventory distinguishes never reported (null) from a reported empty list. The inventory is historical and advisory, not a health check, installed-version proof, or extra admission gate. The actual adapter and journal still decide whether an effect can run. Existing configurations can select compatible paths and adapters; a route adapter requires the STL implementation it calls. Reported names are not limited to the current engine portfolio. Adding a supported adapter to the configuration and restarting the Agent updates inventory on the next poll without requiring a source edit. No engine-installation automation or version negotiation is claimed by this inventory.

### Backhaul bind and dial endpoint profiles

The TCP adapter distinguishes local listener identity from dial destinations. Server control and entry bind endpoints accept explicit numeric unscoped IPs or a wildcard (`:port`, `0.0.0.0:port`, `[::]:port`). Client tunnel destinations and server-declared backend destinations accept IP or ASCII DNS hostname with numeric port. Name resolution occurs in the actual engine at connection time, not in Controller admission. This is neither a DNS availability check nor proof of peer/backend reachability.

Native Backhaul uses generic Go TCP/UDP sockets, not a guaranteed family-exclusive bind. The wildcard profile reserves its protocol/port across potentially both address families, including while the resource is absent-but-managed or its previous effect is unresolved. Specific address aliases (including IPv4-mapped IPv6) share one canonical claim. Disjoint specific addresses and different ports/protocols are not serialized by this claim. The journal checks overlap in the existing SQLite reservation transaction, with indexed wildcard lookup for specific binds. It retains existing exact claims and fences, and does not introduce a new store, peer limit, or engine version lock. Native bind preflight holds both TCP sockets until preflight finishes; actual listener readback checks wildcard overlap, interface scope and PID ownership, including missing/ambiguous owner evidence. A listener is still not a service payload test.

The independent upstream v0.7.2 source at `df7966f8f725837a680ea7b90bd37ea52666c277` uses generic `net.Listen` and destination resolution; its client backend parser `internal/utils/network/resolver.go` splits on colons and is not a valid literal IPv6 backend parser. Do not claim literal IPv6 backend support for this reference build. Newer/other compatible versions are not forced to match it; actual backend/transport/address-family capability and independent-version qualification remain open. The hostname test uses only OS loopback names and an IPv4 backend. The optional wildcard test can prove IPv4 and, if available, IPv6 **entry** traffic to that IPv4 backend, not IPv6 backend, inter-node, or production reachability.

Run `TestBackhaulReleaseWildcardIsolated` only in an authorized isolated network namespace with only loopback connectivity (the test requires an up loopback interface and all other interfaces down and unaddressed before opening wildcard sockets; default inactive Linux tunnel interfaces are permitted). Set `NODRIX_TEST_BACKHAUL_ISOLATED_WILDCARD=1` and `NODRIX_TEST_BACKHAUL_BINARY` to the verified executable. This fixture restriction is **not** runtime policy. Do not open wildcard test listeners on the shared Dev host. Test actual systemd lifecycle separately using the existing dedicated guest fixture above. Native systemd template identity, installed executable integrity and explicit ownership remain required; arbitrary drop-ins, multiple independently versioned executable profiles and full cross-version management negotiation are not qualified by this endpoint slice.

### Independent management fault matrix

The opt-in PostgreSQL/mTLS integration suite also runs a multi-node scenario using two independent temporary SQLite journals, distinct authenticated loopback clients, and synthetic address adapters. The client-side fault injector deliberately drops a successful receipt response **after** Controller persistence and independently disconnects one test node. It verifies cross-node receipt rejection, agent journal reopen and idempotent resend, continued peer progress during partition, local removal with durable fence, centrally owned boot recovery and receipt upload, explicit authority return, stale command rejection, and fresh fenced reapply. This isolates coordination and recovery from native host provisioning and network setup; it does not generate deployed trust material, modify the lab interfaces, claim actual inter-VM Controller enrollment, or qualify a combined Backhaul/STL service path. The earlier native evidence remains separate. The whole suite continues to use one dedicated empty database. Its telemetry-history subtest uses the same real PostgreSQL and mTLS fixtures: exact raw bytes, lost committed telemetry ACK and spool reopen, cross-node/epoch and revocation denial, local eviction versus remote receipt, partition and independent peer progress, status-only loss, database failure and lock contention, conflicting/restored identities, new spool incarnation, simulated history pruning with retained frontier, and Controller reopen. Run with a disposable DSN using `synchronous_commit=off` to additionally exercise the per-transaction durable-commit override; the fixture checks the effective commit setting during observation inserts. The real PostgreSQL matrix also holds an admitted telemetry INSERT behind a fixture relation lock, verifies enqueue/poll/receipt/local-evidence completion before release, reverse ordinary writer compatibility, exclusive revocation ordering, canceled admission rollback and exact retry, populated pre-telemetry schema upgrade, and a real restored SQLite copy with conflicting bytes, eviction/restart and explicit archive/new incarnation. Normal tests exercise sender ACK checks, real blocked-SQLite idle-window admission across active/failed/canceled cycles, durable conflict/latch-write failure/status-only/eviction/restart, v1 spool migration, backlog draining and runtime wiring.

### Management evidence admission

The experimental join request includes the intended Controller epoch; an unexpected generation is rejected before the one-use enrollment credential is consumed. For a verified remote ensure/adopt/remove receipt, the matching structured present/absent observation is required before advancing central desired state. New exact inspect and reconcile receipts report present/absent separately from the diagnostic detail. Earlier local-only journal receipts lacking that field remain uploadable as historical local evidence, not proof of a current observation or central desired state. A late acknowledgment of an older uncertain receipt cannot clear a newer reconciled result from the outbox. HTTP synchronization errors identify the endpoint stage and status without exposing request content.

### Native logical address and route binding (initial implementation)

With `route_bindings: true`, the route adapter is registered independently of STL. It preserves the selected STL native ip client when present, otherwise uses the selected logical-address ip client or installed native ip on PATH. Actual route effects still require the explicitly selected provider to verify the attachment; an absent tool/provider does not disable independent Agent management. With a configured STL provider, an Agent admits typed `engine: "route"` resources containing `route: {"link_id": "...", "source": "...", "destination": "...", "metric": 20}`. The source and destination are explicit logical IPv4 addresses. With agent config "logical_address_ip": "/usr/sbin/ip", an independent "address" resource can manage the source using payload {"ip":"..."}. This adapter is not dependent on STL. Existing external loopback /32 sources remain usable without adoption; address ownership requires the exact qualified permanent loopback profile and explicit adoption of preexisting state. The route adapter does not own or mutate the source. Each route is an independent main-table host route via a verified native STL identity. Metric is explicit (including zero); alternative metrics permit staging separate eligible routes. The SQLite claim covers destination/metric, not just the route instance name. Existing identical routes require explicit adoption; foreign or ambiguous slots are not replaced. An interrupted first add with exact matching state still needs explicit adoption when ownership is unproven. A dependent managed or unresolved route prevents NODRIX from removing its STL link. Before removing an STL interface, inspect attached IPv4/IPv6 routes across tables and refuse removal if a non-kernel or unknown route is observed. This complements the journal dependency check, not a general inventory of every external dependency. Native external administrators must coordinate changes to the same slot and interface during operations; Linux route attributes do not uniquely identify a writer and the inventory is not an atomic lock against external changes.

The address adapter inventories all IPv4 interfaces, rejects duplicate or different allocations, uses exclusive add and exact removal, refuses shadowing an existing native host route or a managed route destination, and shares the existing SQLite claims/fences and uncertain-first-creation adoption rule. Address allocation/deletion coordinates with managed and unresolved route sources, STL local allocations/underlay sources and Backhaul server binds. Shared link/address users take shared dependency locks; allocation/removal takes exclusive locks in deterministic order. Address removal also checks native IPv4 routes referring to the address as preferred source, allowing its ordinary kernel local route to disappear. These checks are not a complete inventory of external applications/sockets, a peer dependency graph or an atomic lock against outside writers; coordinate changes to external consumers explicitly.

Use the authorized resource status to recover its exact saved `spec` or `pending_command`. After absence (including a reboot), ensure the owned logical address first (or verify an external source), verify the STL dependency, then submit fresh authorized route ensure operations using exact owned specifications/current fences. The qualified native peer route also checks that its destination is not assigned locally; local route presence and actual selected path/peer payload remain separate facts. Resolve pending effects first. Optional boot restoration is described below; there is no automatic failover, and no implication that a verified local route is selected or that peer/application traffic succeeds. Check the actual selected bidirectional path and receiver payload before retiring the predecessor. IPv6, other routing domains, continuous automatic recovery and automatic switching remain unqualified. Manual/assisted recovery stays within the existing authority and does not silently take over centrally owned resources.

The opt-in `TestNativeRouteBindingLifecycle` exercises the actual production route adapter and a separate SQLite fixture journal inside the dedicated Stage B guest only. Supply `NODRIX_TEST_NATIVE_ROUTE=1`, the existing `NODRIX_TEST_ROUTE_LINK_ID`, private nonconflicting `NODRIX_TEST_ROUTE_SOURCE` and `NODRIX_TEST_ROUTE_DESTINATION`, and a new `NODRIX_TEST_ROUTE_STATE` directory directly below `/root/nodrix-stage-b`. Run `go test -v -count=1 -run '^TestNativeRouteBindingLifecycle$' ./internal/agent`. It uses the recorded STL artifact, a journal-owned temporary loopback source and two metric slots on the existing link; verifies dependent address removal rejection, simulates loss of volatile kernel state, reopens SQLite and invokes the production boot recovery policy to restore the address before the routes. It leaves a fixture journal for evidence. Successful completion removes both routes and the managed address; failure retains state for exact readback and scoped recovery. It does not start Backhaul, generate deployment credentials or prove a two-path service switch.


### Boot recovery and effect outcome

Install the packaged nodrix-network-restore.service alongside the Agent and Backhaul units, and explicitly enable it when the local administrator wants last-verified network state restored on boot. It is an ordering dependency, not a mandatory Agent/Backhaul requirement: a failed recovery does not stop an independently running service, and starting/stopping the Agent does not restart engine services. The one-shot runs after network-online and STL's native restore unit, before queued Agent and Backhaul starts. It uses the same private Agent config, exclusive SQLite lock, typed adapter registry and per-effect timeout. It does not need a Controller, credential provisioning or external artifact source. It must not be started as a second executor alongside a live Agent; use authorized local operations for runtime repair. The initial boot profile assumes underlying STL links can be restored independently of NODRIX logical service addresses; deployments with logical addresses as link underlay need additional dependency-order qualification.

It restores only managed logical address and route specs from the last verified local journal, addresses first, then routes with their existing metrics and exact recorded fence/claims. It does not replay pending operations, adopt foreign state, create a new topology, switch the chosen path by policy, restart Backhaul or take over central authority. Each attempted restore has a fresh local-evidence receipt with actor local-recovery:boot; normal API callers cannot invoke this internal authority. Unresolved operations and missing claims block only dependent repair; independent resources are still attempted and failures are logged, with a failed one-shot result. Controller queued changes are processed after startup against the actual local fence; the one-shot is not a new central desired-state authority. Native restoration is not proof of application connectivity or established session survival.

Known pre-mutation failures from native address/route preflight, STL removal preflight and Backhaul inspection/preflight are distinguished from unknown outcomes after an effect may have occurred. A proven no-effect rejection clears the in-flight marker, preserves existing ownership and releases a newly reserved unowned claim; fresh authorized retry is permitted. Errors after invoking an actual mutating command or publishing/starting a service retain uncertain state and require reconciliation. No blind retry or additional daemon is introduced.

## Historical evidence — 2026-11-29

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

## Historical route-binding follow-up — 2026-11-29

Code under native test: `b409d128bd3272bcf1fc3202a2d4ec8c9e0fcbeb`, tree `d5e52d35276d37f96b3b98a4bf87c4ad027696ca`. Both original guest UUIDs and ownership verified; both Agents remain local-only with the previous deployed build `6c992cc`. Controller inactive. VM A existing checkout fast-forwarded to the tested commit, not a deployment.

- Actual opt-in `TestNativeRouteBindingLifecycle` on A: PASS (1.91s, request `req-a1fd59e5a203ba3ef5ac765083ea5946`). Existing GRE `lnk_86c0498500f348c6a15130bd31541b01`, temporary logical source 10.231.43.1/32 on lo, two static routes to 10.231.43.2/32 via `stl86c0498500f3`, metrics 20 and 100. Actual kernel readback showed protocol 4, scope 253 and exact source. Repeated ensure verified, simulated external disappearance of primary route, real SQLite close/reopen and authorized recovery succeeded; removing primary preserved alternate. Both routes and source removed. Retained separate fixture journal `/root/nodrix-stage-b/route-binding-r1/journal.db` on A. This is local ownership/effect/recovery evidence, not actual reboot of the new route implementation, two different links, inter-node Backhaul or a managed service switch.
- Deep read-only inspection of pinned STL GRE removal shows interface deletion can implicitly retire dependent native routes. Added non-kernel/unknown attached-route preflight with parser tests for both ordinary kernel routes and external static/dynamic/unknown entries. A post-fixture IPv4/IPv6 inventory showed only ordinary protocol-2 kernel routes (requests `req-87a0440074a2178ff7c6fd86255a5f7a`, `req-56b5877783426a6ca63b47dd6a5dd232`); the new preflight was unit tested, not used to delete the retained primary link.
- Current normal tests include route claims, dependency exclusion, interrupted-add adoption, retained spec/pending command and recovery; broad verification also exercises the pinned real Backhaul loopback test when its opt-in executable is set. Prior real PostgreSQL/mTLS fixture integration and native systemd evidence remain valid for their recorded commits, not a new deployment acceptance.
- Protected operations previously stopped by the tool remain unresolved. The documented guest-bound Service Access and native exec workflows were already tried; no alternate executor or secret disclosure used to circumvent the refusal. Use supported tool operator remediation or authorized local provisioning, verify trust and exact guest state before resuming. No new deployed credentials or inter-VM Backhaul instance.

## Managed two-node switch and boot recovery — 2026-11-29

Exact code under build and lab deployment: aaa134c66dc146468623a94059704b9e7325bbae, tree 8f8e1ba69ef655d5fa01c520a71e2c4ea4270bd0. Both existing task-owned Debian 13 VMs received the same A-built executable, SHA256 adf5b8d16be088c32ceddfe5a45bfb019c29c4e4fbb94b581c23e1efa5558ac0, exact VCS revision and clean build. Source-restricted private artifact transfer SHA256 d01025ba42b40b26499a067d0f44b9744204791e9a91c8e558969a43e6f77998; both verified before scoped install. Packaged units verified with systemd-analyze verify. Existing Agent identity/journal and prior runtime/config backup retained. No Controller URL, deployed trust credentials or Backhaul pair enabled.

Reproduction on the authorized lab only (identities, current fence/ownership and exact retained state in Issue #1):

1. Reuse native GRE (inner 10.231.41.1/2) and ensure the existing compatible IPIP peer pair (inner 10.231.42.1/2) with the typed local API. Verify both links; do not assume reachability from a native receipt.
2. On each node, provision the logical address resource (10.231.43.1/32 on A, .2/32 on B) using its current local authority. Stage separate managed peer /32 routes: GRE metric 20, IPIP metric 100. Check actual kernel route get and both directions of logical/standby reachability. Never reuse historical operation IDs.
3. On B run an independently supervised, private-bound iperf3 receiver (10.231.43.2:55201); from A bind to 10.231.43.1, target 5 Mbit/s, 30 seconds, JSON including receiver evidence. During the established stream, remove only the owned GRE route via the typed local API on B then A. Check route get switches to IPIP and the existing connection remains. Stop and start A's Agent while the stream is active. Preserve both native links. Verify the actual receiver result, not only sender traffic.
4. After the stream finishes, cold stop/start B via its exact managed VM identity with the optional boot restore unit enabled. Verify changed boot ID, native STL restore, logical address and IPIP route recovery, absence of retired GRE route, unchanged resource fences and active Agent. No manual network restoration. Start a new private-bound receiver on A (port 55202), and from B test reverse-direction 3s TCP and 3s UDP, target 5 Mbit/s; verify receiver payload and UDP loss. Stop temporary listeners.

| Actual result | Observed evidence |
| --- | --- |
| Two distinct native tunnel links and stable logical pair, both configured by deployed Agent | Local typed ensure receipts and actual route selections; both directions GRE-logical and IPIP-inner probes had 0% loss. |
| Managed warm switch GRE to IPIP, including A Agent stop/start | A and B route get changed from stl86c0498500f3 to sti86c0498500f3. B verified the same established TCP ports after both switches and A Agent stop. One 30s stream, receiver 18,874,368 bytes, 5.032546 Mbps; all 30 one-second receive intervals nonzero, minimum 4.194002 Mbps. Receiver process CPU 0.188%, sender 0.247% (iperf3 measurement, not total VM CPU). |
| Real cold stop/start B, Controller absent | Boot ID 8c4a3024-fbf6-4252-9ab0-4d0eb39ee7bc -> 39d6a534-b01b-4ad6-bfcf-3b3e46d261cb. STL restore and NODRIX restore exit 0; latter reports verified address and IPIP route, Agent active. Route metric 100 selected, retired metric 20 absent; fences unchanged at 1 and pending empty. |
| Post-boot B-to-A receiver-confirmed TCP | 1,966,080 bytes, 5.233416 Mbps, 3.005425s. |
| Post-boot B-to-A receiver-confirmed UDP | 1,876,392 bytes, 4.998187 Mbps, 0/1314 lost, jitter 0.137809 ms, 3.003316s. |

The modest paced workload is functional continuity evidence, not capacity, universal losslessness, p95 repeated switch or Backhaul session/throughput evidence. No Controller session or Backhaul-over-STL pair was established. Both nodes are on the same test host and underlay; distinct links do not imply independent physical failure domains. Boot of B ends prior sessions; post-boot tests establish new sessions. Retained receiver evidence on A and B under /root/nodrix-stage-b (managed-switch-sender.json, managed-switch-receiver.json, postboot-tcp.json, postboot-udp.json), exact execution references and runtime in Issue #1. Temporary transfer and measurement listeners verified absent; current lab logical IPIP route and both links retained for the remaining actual Backhaul/Controller acceptance, not production.

## Historical corrections and then-outstanding acceptance — 2026-11-29

The initial adapter inherited a restrictive umask on the engine directory: fixed explicit group traversal and atomic configuration publication. Readback now distinguishes exact absence, owned partial effects and unverified drift, allowing explicit recovery without a blind retry. A missing local adapter yields a durable rejection. Receipt admission checks action/fence, dispatch, current node authorization and consistent authority transitions; returned local state remains separately visible from historical central desired state. These fixes are not an independent review or a completed security audit.

A correctly scoped direct guest-local key-generation invocation was still rejected by the tool safety control; the rejection did not expose its reason or execute. The earlier protected credential-reference injection had also been blocked. This is not a proven product or VM failure, and no protected credential was exposed or transferred. The independent, explicitly nonsecret synthetic Backhaul data-plane fixture reached the actual server Listener on A; the B client ensure call was stopped before execution. Passive readback showed B had no instance/pending effect. A removal verified absence; B released its local authority, A's follow-up authority-release call was blocked (historical local fence remains on an absent resource). Both fixture directories/configurations, temporary listeners, routes and test grant/user were verified removed. There is no completed inter-VM Backhaul payload test or deployed Controller/Agent PKI evidence.

At this historical checkpoint the protected enrollment and combined installed Backhaul/Controller path, outage and reboot evidence were still missing. The later dedicated two-VM lab and its current qualification status are recorded in Issue #1; do not interpret this older failure or review state as the current program blocker. Direct native switching, a local loopback pair or successful compilation alone do not prove combined acceptance.

## Independent-review remediation and directed-path scope — 2026-11-30

Prior review on d7d5d38f92a4391172c923fb57ce26a775623201 (tree c5a88037ec2b3ccba7d8a07ab4d288dc8c64f6d6) returned CHANGES_REQUIRED. Issue #1 owns the new acceptance, including directed/asymmetric service path pairs and adaptive selection requirements. PROJECT-SPEC and ARCHITECTURE define that future behavior and incremental validation, not a claim that the current adapter registry implements automatic selection, MTU/MSS tuning, role reversal, WireGuard or Paqet. Native IPv4 GRE/IPIP route bindings are the first representative L3 path-pair consumer. Do not treat earlier symmetric switch evidence as asymmetric-path qualification.

- Backhaul deletion: stop/disable and read back the exact unit, verify full owned configuration and publish a root-private, fsynced sibling removal record before the first deletion. The record binds the resource/spec/binary/config digests and directory device/inode; it contains no credential value. On interruption the remaining known files must match the attested identity; foreign files, changed files, replacement directories and untrusted paths prevent deletion. The incomplete effect is present/owned/non-exact, not absent or successful. Reconcile the old effect, retaining claims, then use a fresh authorized remove to finish; ensure does not silently restart an incomplete removal. After verified unit/configuration/record absence, the Journal releases claims. No recursive deletion. A fresh removal can safely resume after deletion of either file, the directory, or the proof, and sibling effects are unchanged.
- Second independent review of f9cf820 identified the last durability gap: a proof unlink visible before its final parent-directory fsync was not itself durable absence. Both Remove and exact-absence Inspect now use the same scoped confirmation (instance and proof absent before and after successful parent synchronization). A failed confirmation returns unknown/error, not an exact absent observation; reconciliation cannot release the pending managed resource or its claims. Recovery retries readback after storage synchronization is available. TestBackhaulRemovalAbsenceDurability injects final sync failure using real directory entries and checks foreign-artifact preservation. The native journal fault matrix also injects failure of the final synchronization and of independent reconciliation after proof unlink, reopens the same SQLite Journal, proves claims and pending ownership remain until successful confirmation, and recreates the same instance. These are deterministic software durability-boundary tests, not actual power-loss qualification.
- Local and remote IDs use distinct internal SQLite keys (trusted source plus original wire ID). Same-source fingerprint/replay, fence and receipt semantics remain; pending references, outbox acknowledgement and reconciliation target the qualified operation. Schema v1 -> v2 is a single transaction preserving commands, receipts, order, sent flags, ownership/claims and pending linkage; no Controller/wire schema change. Existing journals are migrated on open; a v1 executable cannot open schema v2. Preserve a compatible pre-upgrade backup/recovery path before any actual deployment; this candidate does not perform a live migration.
- Listener observation distinguishes missing entry sockets and unmeasured handshake/reachability; independent server start is still valid.
- Default tests: TestOperationIdentitySeparateSources, TestOperationIdentityMigrationAndPendingReconcile, TestBackhaulInterruptedRemovalBoundaries (before and after each of four deletion boundaries), TestBackhaulRemovalPreservesForeignArtifacts, TestBackhaulRemovalJournalRecovery, and the existing crash/replay/ownership suites. Filesystem tests use real private temporary directories; the standalone journal test uses a synthetic partial-owned adapter. TestNativeBackhaulRemovalJournalFaults opts in on the previously authorized dedicated VM via NODRIX_TEST_NATIVE_SYSTEMD=1. It calls the actual production deletion sequence with a test-only injected error in the filesystem deletion call, actual native systemd and same reopened SQLite Journal; loopback-only disposable target/replacement/sibling instances. TestControllerAgentPostgresTLS now collides the central stale job ID with a local takeover during partition; test fresh queue progress after reconnect and authority return using actual PostgreSQL, SQLite and loopback mTLS. Use a fresh explicitly task-owned disposable PostgreSQL integration DB as documented above, not the deployed Controller DB. Actual results and environment identity belong to Issue #1 and PR #3.

### Backhaul runtime, peer and service monitoring (Stage C)

The existing optional Backhaul runtime acquisition includes a passive numeric TCP control-socket inventory for the verified main process. The adapter filters Linux `ss` by the configured control port and brackets the read with process identity checks. Socket tuples are normalized and deduplicated. Numeric destinations (including IPv4-mapped IPv6 forms) and native socket acquisition share one canonical endpoint parser; reject scoped addresses before unmapping and unspecified/multicast addresses afterward. Retained tuples must already be canonical. Configured numeric control/backend spellings are compared by canonical address and port, but managed Resources, their exact digests/revisions, and original workload captures are not rewritten. Foreign, ambiguous or incomplete inventory cannot establish absence; unsupported hostname/zone identity remains unknown without changing managed configuration or doing DNS/active probes. The optional `peers` field travels through the same spool, authenticated intake and raw retention. Old or unqualified representations retain their local evidence. The existing effect readback and legacy peer/service state fields are unchanged.

The Controller's experimental **owner Unix socket only** accepts `POST /v1/monitoring/backhaul` with `{"query": ...,"capture": ...}`. This is an advisory internal machine interface, not an effect or public API. Use `controller.BackhaulMonitoringQuery` and optional `evidence.PairedServiceCapture` (Go JSON field names; durations in nanoseconds, timestamps RFC3339, IP/port strings, byte slices base64). Supply an explicit service ID/revision, exact server/client NodeRef, fence and typed Resource for each end, and positive ManagementMaxAge, SourceMaxAge and ReceiptMaxAge. Optional Links select exact STL runtime expectations; NodeResources and ExactPeer identify retained rows by node/epoch/resource/stream/sequence/payload digest. Optional Path supplies the native L3 pair. Per direction use the existing trusted inline Forward/Reverse observation, ForwardRef/ReverseRef addressing an exact authenticated retained route publication (node/epoch/resource/stream/sequence/payload digest), or SelectForward/SelectReverse set to true for qualified retained-head selection. These alternatives are mutually exclusive per direction; omission preserves the existing unmeasured source. A selected direction uses the same complete-scope repeatable-read, exact digest and acquisition/causal order proof as managed runtime selection, without filtering out newer partial or wrong-revision samples. ForwardSelection/ReverseSelection retain the selection state, counts, independent snapshot time, exact candidate and historical CandidateAssessment. Path.Routes reports that historical candidate only for a unique retained head; ambiguous/partial/absent history reports unknown, even when a partial candidate is independently inspectable. SelectedRecentRouteState is separately qualified only for a unique retained head with exact managed intent, source-recent evidence and an enrolled/unrevoked node; the receipt age has its own independent policy. A stale or revoked unique head can still have a historical native assessment. No proof of current route, uninterrupted acquisition, application flow, simultaneous pair or permission to activate is inferred. The report includes the original retained observation, independent source/receipt freshness and enrollment/revocation facts in ForwardSource/ReverseSource; missing rows are exact_not_retained and preserve the other direction and unrelated facts, whereas digest/read errors remain errors. A retained route requires the exact managed fence, typed route and specification digest before reporting a selected/absent/different slot or FIB. These are historical independent observations in the Agent's local IPv4 FIB context (including UID, no flow selectors), not automatic latest selection, actual packet path proof or attestation. The prior inline contract remains available and is not mislabeled as retained evidence. These are query qualifications, not new operation admission restrictions. The existing local authorization, request budget and timeout apply; there is no remote monitoring route, second store or new collector.

The response preserves separate management and runtime states, selected/independently addressed retained observations, source versus receipt freshness, reciprocal TCP tuple matches (from independent reads, not a simultaneous or authenticated engine handshake), and historical workload results. Only uniquely retained, source-recent enrolled/unrevoked observations can support SelectedRecentPeerState. Independent ExactPeer evidence remains readable when a restart makes retained series incomparable; it is not substituted for current selection. An optional exact peer or node-resource reference with no retained row is explicitly exact_not_retained, with the requested identity and other independently available facts preserved; this does not identify why the row is absent. A digest mismatch or actual read failure remains an error, not fabricated absence. No matching tuple in complete reads does not establish continuous disconnection, and a match does not certify payload service. No global snapshot or continuity guarantee.

For the existing paired-receiver fixture supply trusted executor provenance: exact ServiceScope, origin/backend node identities, attempt ID, entry/backend endpoint, capture time, known exit status, exact client JSON and independently acquired backend log bytes. Positive qualification requires the matching run, explicit endpoint/profile, two distinct directional roles, identical receiver records on both ends (bytes/digest/elapsed), one matching backend listener generation and overlapping local data windows at each end. Goodput is computed from receiver bytes and local elapsed time. A known fixture failure is a failed attempt without verified payload, not proof of a specific root cause or present outage; corrupt/missing/inconsistent captures are unknown. Captures are not automatically acquired, authenticated by their JSON, persisted, or treated as a current health lease. The raw log digests allow external retention and verification. No new UI, automatic probe, alert, activation or production change is implied.

The paired receiver fixture also records one optional versioned receiver-local progress summary in each receiver-side stream (not in the on-wire receipt): block size, number of verified completed blocks, largest monotonic interval without completing a verified block, and its ending offset from the receiver start. The first interval begins at the local receive acquisition start; the last completion defines the receiver end. The producer retains constant-size progress state and emits no per-block logs. The Controller exposes optional `ReceiverProgress` per direction only after the existing exact independently matched payload receipts qualify. It validates the block count, time bounds and feasible interval partition against the receiver-local elapsed window; missing legacy metadata remains absent, malformed or unsupported metadata is independently unknown, and sender-only metadata cannot supply receiver progress. Verified goodput and other evidence do not depend on this optional summary. These durations include offered pacing, receiver scheduling/processing and transport stalls: compare only like workload profiles and block sizes; they are neither packet loss nor an isolated network outage duration. The maximum gap offset can be compared with independently recorded transition timing only in the same established local monotonic clock domain. Even a verified finite transfer with small gaps does not establish current service liveness, authenticated engine handshake, continuity outside its capture window, or automatic recovery authority. The fixture protocol, archived payload records, and Agent transport/schema are unchanged.

Run `PYTHONDONTWRITEBYTECODE=1 python3 validation/stage-b/test-paired-receiver.py` for actual local paired receipt/progress verification, direction permutations, a deliberately delayed block and negative receiver/protocol cases. When qualifying repeated managed path changes in the dedicated lab, retain the paired client/backend captures, exact service scope, pre/post native route readbacks, typed operation receipts and receiver-local transition brackets; compare paced transfers under the same profile with an unchanged path. Keep both existing links and the working route available, restore the original binding, and verify the temporary backend is stopped. This is a finite workload experiment, not continuous monitoring or a WAN/capacity claim.

The default unit tests exercise ownership, numeric/mapped endpoints, partial and legacy peer evidence, scope and receiver-record validation, duplicate/conflicting/split-generation records, and failed versus unknown workload. The opt-in PostgreSQL/mTLS suite additionally verifies actual authenticated typed admission, local report composition and exact historical addressing, stale/ambiguous heads, delayed samples, missing optional exact observations versus integrity failures, native node resource evidence, and absence of a remote route. Synthetic fixture evidence in that suite is not installed path qualification. Reuse installed positive/negative captures only with their exact original service scope and provenance; a new installed read is independent of the earlier workload window.

The route telemetry tests include actual scheduler key traversal, skipped/pending/failed acquisition, exact spool identity and authenticated PostgreSQL/mTLS publication/ACK, raw history and retained-reference monitoring, source age independent from route facts, missing/foreign/wrong revision and digest, and legacy inline observations. Synthetic adapter tests are not installed native FIB qualification.

The retained-head tests reuse the authenticated route fixture and shared runtime proof: newer partial and mismatched revisions, delayed arrival and wall order, exact retries, incomparable and causally ordered series, missing receipt proof, stale source, Controller restart, revocation, corrupted unselected history and cancellation. Selection adds no scheduler, database schema or effect path; selecting a retained head on demand can scan the full resource history, so use explicit selection only for needed directions and qualify large histories/concurrent reads separately.


## Operational workspace qualification

Run `bash validation/stage-b/operational-workspace.sh` with the existing Go and
PostgreSQL tools as an ordinary test account. The script creates and removes
its own private Unix-socket PostgreSQL cluster, and runs the real Controller
Store, owner HTTP/Unix APIs, embedded templates and CLI. It tests inventory,
pagination, exact preview/submit and replay, authority fencing, independent
desired/returned state, native telemetry admission, session and CSRF, and
readback of synthetic verified/rejected/uncertain Agent receipts. Synthetic
receipts do not prove native network effects. The FRP operator workspace
test also exercises signed server/client and GRE/FOU preview/submit/edit,
structured multi-proxy and range inputs, optional settings, language-switch
input preservation, counterpart selection, dynamic and historical
registration and exact read-only Unix API/CLI authorization. Its synthetic
registration rows are distinct from native FRP acceptance. Use
`frp-browser.mjs` with the same private browser fixture for role switching,
repeatable rows, conditional UDP port, exact record navigation and
EN/FA, RTL/LTR, light/dark and responsive layout checks.
For a disposable real Chromium
session, set `NODRIX_OPS_BROWSER=1`; the test prints the loopback URL and its
private completion-marker path, and exits after the marker. Use the fixture
credentials defined in the test, exercise the accepted UI flows, then close the
browser and signal that exact marker. The fixture is not an installed lab or
production service. The native operational workspace also exercises the
entire instance lifecycle via signed owner HTTP preview/submit/replay,
with durable PostgreSQL projections for stop, detach, adopt, start,
restart and subsequent stop. Agent-side native receipts in this
workspace are synthetic; real engine effects are qualified separately.

The same script runs `TestNativeConfigurationOperatorPG` with the race
detector against a separate empty private PostgreSQL database and the real
owner Unix API. It exercises the guided TUI native editor for both Backhaul
representations and FRP roles, including retained credentials, explicit
zero/false values, rows, active/stopped state, cancellation, exact reviewed
submission, private prepared files and stale selection rejection. Its Agent
receipts are synthetic; this qualifies the operator workflow and durable
Controller state, not installed engine changes or network payload.

For the focused instance lifecycle browser matrix, run
`NODRIX_LIFECYCLE_BROWSER=1 bash validation/stage-b/operational-workspace.sh`.
Use the exact emitted `LIFECYCLE_BROWSER_READY` loopback URL and
`lifecycle-browser-done` marker. Execute
`validateLifecycleBrowser(page, base)` from `lifecycle-browser.mjs`
in an isolated installed Chromium session. It tests inventory, historical
active/detached inspection, current stopped inspection and signed preview
(60 EN/FA, light/dark, desktop/tablet/mobile combinations), navigates
away from an unsubmitted preview, and confirms one fresh Start.
Keep the returned matrix and exact canceled/submitted IDs. After successful
browser completion and closure, atomically publish a JSON object with
`canceled` and `submitted` equal to those actual IDs at the exact
marker. The native PostgreSQL fixture independently verifies that the
canceled ID is absent and that the submitted ID is queued with the
exact selected command fingerprint. A failed browser run must not be
reported as successful or signaled with invented IDs. This is real
browser and Controller admission evidence, not installed systemd or
physical-network acceptance.

Use `panel-management.sh` for affected native backup-policy
and recovery regression checks; the existing live multipart qualification need
not be repeated merely for caption formatting. Bind any installed-agent checks
to the actual candidate, VM identities, receipt/native readback and cleanup.

### Machine access and prepared runtime configuration

The operational workspace script also exercises owner Web Client issue/edit/
rotation/revocation, signed exact preview, CSRF/tamper and bilingual secret-free
view, scope-filtered Recovery metadata via HTTP/MCP, existing Client
authorization/rotation and actual HTTPS with verified CA. The same isolated
runtime fixture publishes a protected Controller configuration and observes
the empty PostgreSQL database read-only before starting the selected binary;
it separately prepares and starts a local-only Agent with its private SQLite
journal and Unix socket. These checks do not create OS accounts, activate
systemd units, or qualify a physical network path. Configuration unit tests
also cover cancellation, no replacement, malformed selections, private
publication, Node identity template and EN/FA guided local-only preparation.

`NODRIX_ACCESS_BROWSER=1 go test -count=1 -v ./cmd/nodrix -run '^TestAccessBrowserFixture$'`
serves only the actual embedded access templates, stylesheet, JS and font
on a disposable loopback endpoint. Use `validateAccessBrowser(page, base)`
in `access-browser.mjs` with isolated Chromium, then close the browser and
signal the exact printed private completion marker. This synthetic fixture
checks both languages/themes, three widths, six states, grant repeat rows
and focus, explicit confirmation and no submitted bearer field. No POST,
real credentials or Controller store is provided.

### Add node presentation fixture

`NODRIX_ONBOARDING_BROWSER=1 go test -count=1 -v ./cmd/nodrix -run '^TestOnboardingBrowserFixture$'`
serves only the actual embedded templates, stylesheet, JS and font on a
disposable loopback endpoint. The fixture prints its URL and private
completion marker. Use `validateOnboardingBrowser(page, base)` in
`onboarding-browser.mjs` with the isolated managed Chromium session,
then close the browser and signal the exact marker. Its synthetic
presentation checks cover six stages, both languages/themes, three
viewport sizes, independent target/jump conditional controls and
completed-state actions. No POST operations, Controller store, login,
SSH effects or installed native verification are provided. Treat the
browser observations and any captures, not a fixture exit alone, as
the presentation evidence.

### Explicit native link diagnosis and independent receiver evidence

Native STL diagnosis is an optional adapter capability, not a requirement
for generic probes, Backhaul service evidence, or receiver-local TCP/UDP
evidence. The existing asynchronous measure operation, cancellation,
durable journal/receipts and Controller queue are reused. For STL, the
selected exact managed resource and fence replace the probe configuration
revision. The existing adapter runs the verified native diagnostic command
between exact owned-interface observations; it does not change MTU or
start a throughput workload. RTT variation, completed packet counts and
sampled MTU are scoped observations, not one-way payload, current
availability, or a failure verdict. Unknown/partial native sections and
interruption stay distinct. The current Controller withholds native
diagnosis commands from an older Agent before selecting the next
resource operation. A current Agent defers both not-yet-admitted native
diagnosis commands and typed receipts if the authenticated Controller
does not advertise that capability; an admitted attempt may finish and
its exact cancellation remains available. Local diagnosis does not
require remote support.

**Ordinary rollback boundary:** a legacy Controller using the same
database may dispatch a previously queued/dispatched native diagnosis
and keep selecting it ahead of later ordinary operations on that
resource. A legacy Agent cannot admit the new command; the current
Agent preserves it and any completed result without re-execution or
fabricated acknowledgement. Independent resources, management contact
and local diagnostics remain independent. Transparent same-resource
queue progress on that legacy Controller is not supported while the
diagnosis is outstanding. Prefer completing or canceling and
synchronizing these jobs on a compatible Controller before a planned
rollback; after an interrupted rollback, return to a compatible
Controller with the same authorized writer/database and allow exact
receipt synchronization and pending work to resume. Do not delete jobs,
strip results, rewrite fingerprints or activate a retired writer. This
is a compatibility boundary of the old queue implementation, not an
additional product usage policy or a forced upgrade.

Doctor's existing JSON query accepts an optional
`diagnosis_operation_id` selecting one retained central measurement
against the exact selected record. Receipt age is independent of source
age (the latter remains unknown without a qualified receipt clock).
This does not change the panel or select a latest result, and it never
authorizes an effect. Direct directed receiver decoding can use explicit
numeric endpoint and run identities without a planned STL route; proxy
translation and path continuity require their own evidence.

The normal suite includes native response projection, exact scope,
cancel, interrupted journal reopen, concurrent resource retirement and
engine-neutral IPv4/IPv6 receiver tests. The existing PostgreSQL/mTLS
matrix also verifies new/old capability dispatch, receipt and scoped
Doctor history. To qualify the reverse rollback boundary, set
`NODRIX_TEST_LEGACY_CONTROLLER` to an independently built and verified
absolute path of the legacy Controller executable and
`NODRIX_TEST_LEGACY_CONTROLLER_SHA256` to its actual digest when running
`TestControllerAgentPostgresTLS` on the documented fresh private DB.
The optional subtest uses an actual legacy Controller process with the
same disposable DB and ephemeral mTLS, current Agent Syncer/SQLite and
a synthetic diagnostic adapter. It verifies the legacy queue boundary,
unchanged operation identity, independent progress, compatible recovery
and lost ACK replay. It does not start a deployed or retired writer.
For native qualification on the existing authorized
Issue #1 dedicated lab, build the Agent test binary with
`go test -c ./internal/agent`, copy it to an isolated guest directory,
and run `TestNativeLinkDiagnosisDurable` with
`NODRIX_TEST_NATIVE_LINK_DIAGNOSIS=1`,
`NODRIX_TEST_NATIVE_EVIDENCE_SPECS` (the exact existing private link
resource JSON array), `NODRIX_TEST_STL_BINARY`, `NODRIX_TEST_STL_IP`,
and `NODRIX_TEST_STL_DIGEST` independently verified for the guest.
This test uses an isolated temporary journal and never ensures,
adopts or removes the installed resources. It generates only the
native finite diagnostic probes. For the dedicated lab's direct
10.189.189.11 to 10.189.189.12 receiver, run
`TestNativeDirectReceiverReport` with
`NODRIX_TEST_DIRECT_RECEIVER_REPORT` pointing at the actual receiver
JSON retained independently of the client. These opt-in tests do not
qualify automatic distributed traffic generation, mixed-engine
selection, automatic failover or production use.

### Coordinated native workload qualification

The existing `TestControllerAgentPostgresTLS` matrix has
`coordinated_path_native` (set `NODRIX_TEST_NATIVE_PATH=1`) and an optional `coordinated_path_recovery`
subtest. Use a fresh private PostgreSQL database whose name is
`nodrix_stage_b_test` or starts with `nodrix_stage_b_test_`. The recovery
fixture requires actual selected current/legacy Controller executables:
`NODRIX_TEST_PATH_CONTROLLER`, `NODRIX_TEST_PATH_CONTROLLER_SHA256`,
`NODRIX_TEST_PATH_LEGACY_CONTROLLER` and
`NODRIX_TEST_PATH_LEGACY_CONTROLLER_SHA256`. Select a legacy commit
predating coordinated workload support. Use native iperf3 and ss;
the race fixture exercises actual Controller process stop/restart, management
partition, SQLite reopen, old Controller deferral, ordinary independent
management, compatible return and exact lost-ACK replay. It also exercises
occupied foreign listener ownership, unexpected-source report rejection
and receiver expiry. A real small configured receipt envelope rejects
independently captured native reports with HTTP 413; the Agent retains
their exact bytes, completes independent management and replays them
after return to a compatible envelope. The fixture does not restart
the installed Agent process or modify the installed lab.

The `coordinated_path_schedule` subtest uses the same fresh private
PostgreSQL and mTLS fixture and native UDP (enable
`NODRIX_TEST_NATIVE_PATH=1`). It verifies atomic concurrent admission,
actual receiver correlation, cadence, pause/resume, nominal per-run
and cumulative reservation, unknown historical reservations and
independent manual operations. The operational workspace fixture also
exercises the signed bilingual schedule review, invalid draft recovery,
paused save, duplicate rejection, actual loaded configuration-generation
worker activation, reserved status and pause versus independent cancel.
These are not installed-fleet scheduling or browser visual acceptance.

The `coordinated_path_service` subtest additionally uses an exact
existing Backhaul executable selected by `NODRIX_TEST_PATH_BACKHAUL`
and `NODRIX_TEST_PATH_BACKHAUL_SHA256`, with
`NODRIX_TEST_NATIVE_PATH=1`. It starts disposable Backhaul processes
on isolated loopback endpoints with private per-test credentials.
It exercises translated TCP in both directions, distinct connection
and payload roles, same-run shared backend listener, multiple streams,
independent payload digest comparison, capability deferral, ordinary
management, lost ACK replay, cancellation and scheduled admission.
For the direct-only Controller compatibility case, also select an
independently built prior direct-path-only executable via
`NODRIX_TEST_PATH_DIRECT_CONTROLLER` and
`NODRIX_TEST_PATH_DIRECT_CONTROLLER_SHA256`. The distinct service wire
action prevents accidental direct workload dispatch and preserves exact
receipts while ordinary management continues.
The same integration includes a small, bounded incomplete-header
fixture on the actual backend listener, authenticated independent
management on that Agent before connector admission, reclamation for
the selected legitimate Backhaul streams, and cancellation of an
incomplete connection. Unit tests additionally cover stale and
duplicate identities (including pending handoff), foreign bind ownership,
normal selected parallelism, scope shrink and sibling continuity,
fragmented headers without pressure, expiry, shared descriptor-pressure
observations, injected temporary Accept error recovery, active payload
plus pending-header cancellation, buffered handoff, larger-than-buffer
blocks and incomplete frame evidence. These use small local fixtures,
not host exhaustion or altered host limits. This is not an installed
two-host service upgrade or a general load/capacity qualification.

For actual separate Controller and Agent executable lifecycle acceptance
on one disposable host, reuse `installed-process.py --path-only`.
With an independently built clean pre-path baseline executable and
`--upgrade-from /absolute/baseline --baseline-sha256 SHA256`, the
same private PostgreSQL/PKI/SQLite fixture uses a current Controller,
one current Agent and one old Agent, then upgrades the old Agent.
It observes native simultaneous TCP/UDP roles and ordinary management,
actual Controller stop while workload processes run, exact local
receipts and compatible replay after restarting both Agents, actual
fixture Agent SIGKILL while an owned receiver listens, listener release,
uncertain restart reconciliation and no repeat, and a native UDP
size rejection without a fabricated throughput result. It captures
native executor identity and local MTU observations in the receipts.
This is not the installed two-guest service upgrade or a PMTU test.
Use an unprivileged fixture worker with the existing Go, PostgreSQL,
OpenSSL, iperf3 and ss prerequisites; no deployed service is touched.

For distinct-host component qualification build the engine test binary
with `go test -trimpath -c -o /private/test/engine.test ./internal/engine`.
On each already authorized private node run the opt-in
`TestNativePathLabRole` with `NODRIX_TEST_PATH_ROLE_DIR` pointing to a
new private role directory containing `command.json`: an object with
`Command` (the exact protocol.Command/path task derived from a shared
PathRun) and `ReceiverProcess` (empty for the receiver; the receiver's
actual token for the sender). The receiver publishes its `ready` file
only after native owned-socket observation, and each role writes
`attempt.json` once. Start the selected receiver first; respect the
selected window, verify process termination/listener absence and
independently retain exact command, readiness and attempt bytes and
their source host/artifact hashes. To correlate a direction, collect
both roles into a private directory as `sender/{command,attempt}.json`
and `receiver/{command,attempt}.json`, set
`NODRIX_TEST_PATH_CORRELATION_DIR` to that directory, and run
`TestNativePathLabCorrelation`. This exercises the actual NODRIX native
executor and decoder on distinct hosts, not the installed end-to-end
Controller/Agent deployment, and does not prove cryptographic
data-plane authentication or synchronized cross-host timing.

For owner UI acceptance, use the isolated operational workspace fixture
with `NODRIX_OPS_BROWSER=1`. It additionally generates real UDP, TCP and translated TCP relay
loopback reports through PathRunner and admits them through the disposable
PostgreSQL Store. `path-browser.mjs` is the managed Playwright scenario for
list/form/direct results/translated results/comparison (60 combinations),
EN/FA, light/dark, desktop/tablet/mobile,
preview/confirm/cancel (direct and translated) and filtering. Run it against the emitted
loopback URL, retain the actual browser observations and representative
screenshots, then close the browser and signal the exact fixture marker.
The scenario also exercises the signed schedule preview, paused save,
activation, pause and independent cancellation, and local native/MTU
provenance. For human-run acceptance on a dedicated test host, use two
terminals under the same unprivileged fixture account and exact checkout:

```sh
# Terminal 1: wait for BROWSER_FIXTURE_READY url=... marker=...
NODRIX_OPS_BROWSER=1 bash validation/stage-b/operational-workspace.sh
```

```sh
# Terminal 2: substitute the exact printed URL and marker, and select
# a new output directory. Use the existing installed Playwright module.
node validation/stage-b/path-browser.mjs 'http://127.0.0.1:PORT' \
  '/tmp/nodrix-ops-XXXXXXXX/browser-done' '/absolute/new-evidence-dir'
```

If Playwright is not resolved from the checkout, set
`NODRIX_PLAYWRIGHT_MODULE` to the absolute installed module directory.
The local entrypoint uses the existing browser runtime; it does not
install a browser or package. It closes the browser and signals the
marker on completion/failure, retains result.json and screenshots when
successful, and returns nonzero on browser failure. Keep the printed
fixture and browser output. `NODRIX_TEST_NATIVE_PATH=1` with the same
operational fixture (without the browser flag) verifies populated
native evidence and comparison templates in EN/FA, not rendering in a
real browser. A successful fixture exit alone is not browser
visual/interaction acceptance. No production or installed Controller
state is touched.

### Configured probe health and historical incident operations

`go test ./internal/controller ./cmd/nodrix` includes configuration
qualification, malformed requests, and owner CLI routing tests.
The disposable PostgreSQL/mTLS `TestControllerAgentPostgresTLS` suite
exercises configured probe health using actual scheduled TCP evidence,
pause/resume with the same measurement specification but new revision,
retirement, and preserved historical evidence. Its durable incident
history scenario additionally exercises owner-local domain listing,
transition pagination and idempotent reconciliation after source pruning.
The configured health set scenario uses two authenticated fixture Agents
and actual source-bound HTTP (200 versus 503) plus native TCP success.
It verifies protocol/layer separation, same-node counting, exact
revision/declared scope, unresolved native dependencies, paused/missing/
revoked observers, one evaluation snapshot/elapsed instant and skipping
unrelated measurement history. The native link diagnosis scenario
exercises the same selected set on two actual scheduled TCP probes
sharing one exact native dependency record, an unrelated successful
probe and optional historical pagination. The native resource effect
adapter in that diagnosis fixture is synthetic; neither scenario proves
WAN/ISP coverage or physical path independence.
These are owner-local operations; they do not establish notification,
automatic repair or live path health acceptance.


### Sampled probe policy confirmation

`go test ./internal/controller ./cmd/nodrix` covers explicit rule
validation, distinct-observation confirmation, conservative elapsed
bounds, gaps and incarnation/domain changes, unknown and recovery,
typed compact proof integrity, CLI/API routing, and optional configured
worker generation/restore decoding. The disposable PostgreSQL/mTLS
`sampled_probe_health_policy` scenario uses the actual local Agent
scheduler, SQLite spool and real HTTP 503/200 responses. It exercises
baseline, repeated reads without writes, shared policy snapshots,
wrong revision exclusion, two concurrent Controller Store instances,
current-writer fencing, unknown observer, exact recovery and sequence
pagination, recurring worker start/stop with no extra network traffic,
and durable decisions after scoped raw pruning. It does not establish
full installed worker fleet performance, geographic reachability,
uninterrupted health, or live notification/repair authority.

### Alert routing and delivery acceptance

The native controller unit suite exercises exact matching, maintenance
suppression/deferral, retry arithmetic, real loopback Bot API responses
(accepted, 429, rejected, contradictory, redirect and lost response),
and SMTP via actual plain relay, TLS and STARTTLS with selected trust
and authentication, temporary/permanent DATA rejection and lost final
acknowledgement. The PostgreSQL/mTLS sampled-policy scenario verifies
only new configured transitions are admitted, atomic rollback on
outbox failure, exact route dedup, test isolation, persisted provider
delay, concurrent claims, uncertain explicit retry, post-acceptance
completion failure, attempt pagination, suppression/deferral,
activation/writer isolation and no credential in status. All providers
are local fixtures; no real Telegram or mail recipient is contacted.

`TestConfiguredAlertOwnerWorkflow` uses an explicitly selected empty
private Unix-socket `nodrix_stage_b_test_alert_config` database via
`NODRIX_TEST_ALERT_CONFIG_DSN`: real existing generation lifecycle,
disabled/paused automatic processing, targeted owner-local test, stable
replay, redacted configuration discovery and enabled fixture worker
dispatch. The native storage test includes both alert relations.
`recovery-bundle.py --source socket --history-only` exercises full and
compact native archive/restore with representative real admitted
delivered and queued notification records and exact attempt evidence.
Configuration tests verify that staged restoration removes archived
alerting configuration. These checks do not establish real external
delivery, installed fleet throughput, or Web/MCP acceptance.

### Native FRP release prequalification (R1)

`TestFRPReleaseLoopback` is an opt-in unprivileged Linux fixture for exact
upstream `frps` and `frpc` artifacts. Obtain the release from its authoritative
source and verify the archive against the published checksum before extracting.
Pass absolute executable paths and independently verified executable SHA256
values through `NODRIX_TEST_FRPS_BINARY`, `NODRIX_TEST_FRPC_BINARY`,
`NODRIX_TEST_FRPS_SHA256`, and `NODRIX_TEST_FRPC_SHA256`. Run:

```sh
go test -race ./internal/engine -run '^TestFRPReleaseLoopback$' -count=3 -v
```

The fixture creates only disposable protected credentials, certificates and
loopback processes. It uses the shared native owned-instance publication and
removal transaction with typed FRP Resource projection, role-specific configuration and material
snapshots. The original credential references are removed before starting the
native processes; verified snapshots remain usable for reconnect and exact
retirement. It checks native configuration validation, literal JSON data across FRP's native template
pre-parser (including the rejected raw-JSON counterexample), authenticated TLS
identity, rejected token and name, distinct control and proxy binds, explicit
client source, executable/configuration/process identity, exact TCP and UDP
receiver bytes, and release/reacquisition of both proxy listeners with the
control listener preserved. It also verifies remotePort=0 allocation inside
an explicit reservation and exact receiver bytes. Unknown/conflicting socket snapshots during
transitions do not establish ownership or success. The default FRP protected
file tests exercise before/after interruption at every deletion boundary,
wrong ownership/digest/permission, unexpected files and nonregular paths,
and the unchanged Backhaul marker encoding.

The private FRP native supervisor reuses the existing exact executable,
systemd template, effective UID/GID and configuration-argument checks.
Its local server activation requires the verified control socket; client
activation is local process evidence only. Neither is a remote proxy or
service-payload receipt. Separate client-driven proxy registrations and
native optional port ranges do not by themselves identify a managed service
or establish remote registration authorization. Typed FRP Resource, compact claims, exact shared-address dependency checks,
local telemetry and Controller negotiation use the existing shared paths.
The opt-in PostgreSQL/mTLS matrix exercises the new codec, dispatch/receipt
compatibility and telemetry retention/readback using fixture adapters;
it is not evidence of actual systemd or inter-node forwarding.

For the opt-in TestFRPNativeSystemdLifecycle, select only the explicitly
authorized dedicated guest with its existing scope marker. Provision
task-owned, root-owned verified frps/frpc binaries and the two unique
nodrix-frp-server@.service / nodrix-frp-client@.service test templates
with ExecStart pointing to the corresponding binary and the selected
instance root's %i/config.json. Use a separate nonroot test service
identity and a root-owned instance root traversable by that group.
Set NODRIX_TEST_FRP_NATIVE_HOST, NODRIX_TEST_FRP_NATIVE_ROOT,
NODRIX_TEST_FRP_NATIVE_USER, the artifact paths/digests above and
NODRIX_TEST_FRPS_TEMPLATE_SHA256 / NODRIX_TEST_FRPC_TEMPLATE_SHA256
to the exact independently verified fixture identities. Run the test
as root inside that guest. It exercises two independent loopback pairs
(including native unspecified and explicitly selected port ranges),
actual payload, idempotent Ensure, stopped-client Repair after original
credential references are removed, and scoped native removal preserving the
other pair. Stop and verify absence of owned fixture units/instance files
before retiring the test templates/binaries. The loopback fixture alone is
not this systemd qualification; neither test establishes inter-node
composition, remote registration ownership or installed NODRIX acceptance.
Exact artifact identities, results and remaining acceptance are maintained in
[Issue #69](https://github.com/AChWorks/nodrix/issues/69).

### Native FRP registration evidence and compatibility

`TestFRPNativeRegistrationEvidence` uses exact independently verified OLD
and NEW release server/client artifacts from the FRP migration fixture
(`NODRIX_TEST_OLD_FRPS_BINARY`, `NODRIX_TEST_OLD_FRPC_BINARY`,
`NODRIX_TEST_OLD_FRPS_SHA256`, `NODRIX_TEST_OLD_FRPC_SHA256`, and
the equivalent NEW variables). It creates a disposable loopback-only
authenticated native dashboard and two independent client processes;
no existing service or production dashboard is configured. The fixture
reads paginated v2 clients/proxies through authenticated GET only, checks
the exact observed logical identity and native prefixed proxy names,
fixed and assigned dynamic TCP/UDP ports, independently verifies the
server process and socket ownership, and checks receiver bytes. It
distinguishes historical offline rows (no active remotePort or runID)
from active registrations and checks reconnect with explicit clientID
and a new runID, preserving the other client. Without explicit clientID
the observed fallback is runID. These are native API observations, not
per-client authorization, managed ownership, an atomic registry snapshot,
or installed end-to-end NODRIX qualification. The production optional
registration telemetry uses the same advisory evidence boundary. The
fixture page and time bounds are not product limitations. Run:

```sh
go test -race ./internal/engine -run '^TestFRPNativeRegistrationEvidence$' -count=3 -v
```

The ordinary `TestFRPRegistrationMultiPageAcquisition` checks the real
page reader against a synthetic registry larger than one native page,
including duplicates, changed totals, short pages, session churn and
later-page authentication failure. `TestFRPRegistrationForeignSocketNoAuthentication`
uses actual loopback connections and process/socket attribution: an owned
positive control must authenticate and a foreign accepted TCP connection
must close without receiving HTTP bytes. Neither is a native capacity test.

`TestFRPRegistrationActualPredecessor` is opt-in. Select the exact clean
pre-registration and compatible Agent executables via
`NODRIX_TEST_PRE_REGISTRATION_AGENT`, `NODRIX_TEST_REGISTRATION_AGENT`,
and their corresponding `_SHA256` variables. The private local-only
process fixture qualifies both unbound and bound Journal schemas (8/9),
compatible rollback before first new record, actual process interruption
at a synthetic file effect, predecessor startup refusal, and exact
pending command recovery by a compatible process. An independent spool
fixture checks schema 4 with a retained delivery and queue: the previous
Agent leaves its local executor available, refuses the incompatible spool
without modifying it, and the compatible process resumes without loss.
This tests actual executable/storage compatibility, not new native effects
or installed remote registration. The PostgreSQL/mTLS negotiation fixture
and previous actual native-migration process evidence remain separate.

The `frp_registration_negotiation` subtest of `TestControllerAgentPostgresTLS`
also exercises the internal Controller correlation read using exact verified
server and client records in a single read-only database snapshot. Check
absent history, empty registry, dynamic-port match, offline historical
registration, explicit stale history, incomparable acquisition positions,
partial registry and invalid exact selection/digest. Separate mTLS Agent
fixtures share a resource key with distinct intents, including independent
registration matches and explicit central/returned selections after a local
authority return. Freshness is advisory;
no match proves peer authorization or payload health, and the read cannot
change either receipt or invoke native effects. This is not a new public
API, CLI or UI contract.

`native-frp-registration.py` is an opt-in dedicated-guest fixture using
`native-connected-lifecycle.py` for exact native deployment and service
ownership. Select exact candidate, FRP server/client and test assessor
artifacts with their SHA256 values; build the test-only assessor from
`frp-registration-assess.go`. It creates a private PostgreSQL, actual
Controller and Agent with mTLS and fixture-owned systemd FRP units, then
checks managed admission, exact retained owner-local history, production
correlation of an explicit stable identity and ambiguous implicit identity,
assigned remote port, offline history and reconnected run identity. TCP
receiver bytes are separate from correlation; an independent client remains
operable during the selected client's stop and repair. It retires its own
units and stops its own database; preserve the private evidence root until
verified reconciliation. This fixture does not imply a new public assessor
interface, inter-host acceptance or authorization to activate production
registration listeners.

### UDP forwarding peer stability diagnostic

`udp-peer-stability.py receiver <backend-port>` runs at the loopback backend;
`udp-peer-stability.py sender <entry-port>` runs at the forwarding entry.
Use a dedicated authorized fixture, a new port, and start the receiver first.
It sends one handshake response, then counts 209 synthetic 1200-byte sequence
datagrams by observed backend source. It preserves the distinction between
delivery to an unconnected receiver and delivery compatible with a UDP socket
connected to the handshake peer. Compare direct and proxied tests, source-port
stability, native RTT, and clock-offset evidence. This is not a throughput,
loss-rate SLA, or a claim that all connected UDP applications are supported.
Historical Backhaul evidence and unresolved qualifications belong in Issue #69.


### Single-node Remote Update (private process qualification)

Run `python3 -B validation/stage-b/installed-process.py --remote-update-only`
on the unprivileged isolated fixture worker. This uses real PostgreSQL,
SQLite, mTLS, Controller, Agent, source acquisition, immutable versions and
an independently launched deployment-worker. A private manager shim controls
only the supervisor's two selected child process identities (Agent and
worker), never installed systemd services. It deliberately loses the worker
submission reply, performs one stop/restart and checks the retained backup,
new authenticated artifact, stable operation admission across another Agent
restart and changed companion, and unchanged sibling process. The fixture
does not grant root-owned local inspect authority: activation readiness
remains denied and must not be falsely verified. Separate actual PostgreSQL
mTLS integration covers matching activation/reconnect evidence, immutable
terminal replay, negotiation, conflicts, node isolation and revocation.
After the worker exits, the fixture proves local resolution refuses an active
journal and missing confirmation, records/replays the exact decision offline,
preserves the original worker plan/activation record, and dispatches the next
request only after authenticated local resolution. Both native status and the
Controller's resolution remain explicitly unverified. With
`--upgrade-from /absolute/previous-update-capable-binary --baseline-sha256 DIGEST`
use a clean previous revision that supports initial Remote Update but not
resolution (e.g. fe397df); actual mixed Controller/Agent processes reuse
populated PostgreSQL/SQLite and defer closure without re-execution.
Installed native positive readiness and real two-machine acceptance remain
separate.

### Native Engine migration qualification

The PostgreSQL/mTLS matrix includes FRP and Backhaul migration with
fixture native effects, an earlier Agent's advertised feature set, and
an optional actual previous Controller binary independently built from
a pre-migration revision (NODRIX_TEST_PRE_MIGRATION_CONTROLLER and its
NODRIX_TEST_PRE_MIGRATION_CONTROLLER_SHA256). It verifies same-resource
queue ordering, independent progress, exact Preview fence, committed
receipt loss/reopen, deferred incompatible commands and receipts, local
authority, explicit reconciliation, exact prepared submission and
retirement. A feature-shaped authenticated poll is not a running old
Agent binary. This matrix does not substitute for native service tests.

The independent `--lifecycle-compatibility-only` mode reuses the real
PostgreSQL, mTLS, two-Agent process fixture with the actual pre-lifecycle
candidate as the pinned baseline (use the ordinary `--upgrade-from` and
`--baseline-sha256` options). It checks compatible pre-record Agent and
Controller rollback, older Agent deferral of instance-lifecycle commands
and their successors, exact durable rejection when the native adapters are
intentionally absent, actual predecessor refusal of Journal 10 (including
offline backup) and Controller schema 3, and compatible process recovery
without changing retained jobs/receipts or restarting the sibling Agent.
It checks the predecessor's offline recovery-plan finding against a
native Controller archive, and invokes the existing private version-store
activation worker on both populated stores: no incompatible selector
change or repeated native stop/restart, explicit known-good Agent resume,
and the Controller remains running during refusal. The optional
`NODRIX_TEST_PRE_LIFECYCLE_BINARY` and `NODRIX_TEST_PRE_LIFECYCLE_SHA256`
inputs extend `TestInstanceLifecycleJournal` and the existing
`recovery-bundle.py --writer-only` qualification to exercise actual
predecessor startup/recovery refusal of the bound Journal 11 and
Controller schema 4 without modifying selected data. This is isolated
persisted-state and protocol qualification, not an installed systemd or
native engine effect test.

The independent `--migration-only` mode of `installed-process.py`
consumes the exact clean pre-migration executable selected through the
existing baseline/digest options. The private real Controller, two Agent
processes, PostgreSQL, SQLite and mTLS fixture first proves ordinary
compatibility before any migration record, then submits both engine
migration heads and their same-resource successors. Exact independent
probe-inspect receipts and continuing authenticated old-Agent contact
must not dispatch the new jobs. After an explicit isolated process
upgrade, the actual current Agent durably rejects the intentionally
unconfigured fixture engines, preserving exact command/receipt bytes and
independent old sibling progress. Reopening the resulting incompatible
Journal with the previous executable must fail without changing the
selected Journal bytes; compatible restart must preserve all receipts.
This proves actual process/codec/storage compatibility, not native
migration success; the latter has separate installed qualification.

TestBackhaulInstalledJournalVersionMigration uses the same private
Journal and installed adapter in a specifically authorized lab guest.
Provide the exact NODRIX_TEST_BACKHAUL_MIGRATION_HOST, ROOT (the dedicated
instances directory), USER (unprivileged service account), and OLD/NEW
BINARY, SHA256, TEMPLATE and TEMPLATE_SHA256 fields with the same prefix.
Both binaries and native templates must be independently verified and
distinct. The prepare phase creates two independent loopback TCP/UDP
pairs, retires the provisioner credentials, migrates client then server,
reopens and verifies receipts and unchanged sibling service identities.
The protected native snapshots, exact Journal and private phase record
persist across reboot. The phase record contains the boot identity,
public specifications, selection IDs and exact receipts, not credentials.
The after-reboot phase requires a different actual boot ID and verifies
boot-selected native units and independent TCP/UDP payload before replay
or ensure. It then reverses the server and client separately and retires
both pairs, verifying absence. The harness does not reboot the guest or
perform unconditional cleanup on failures. Only the scoped test assets
should be retired after successful verification and evidence capture.
Exact installed qualification and unresolved approval/acceptance are
recorded in Issue #69, not inferred from compilation or prepare success.


### Protected native handoff delivery

Run `go test -race ./internal/agent ./internal/engine ./internal/controller -run 'TestProtectedHandoff|TestHandoffRemoteDecodeDiagnostics' -count=1` for exact five-family native preview/import dispatch using public projection fixtures, HPKE context/key binding, byte-preserving private publication, replay/restart, receipt-bound private snapshot after restart, changed-file reconciliation, foreign receipt/current writer/tamper rejection and safe malformed/over-envelope diagnostics. The existing native provider executable verification is unchanged.

The opt-in PostgreSQL integration subtest `TestControllerAgentPostgresTLS/protected_handoff` uses the same disposable test database contract (`NODRIX_TEST_PG_DSN`) and real owner Unix socket, authenticated Agent channels, PostgreSQL and local Journal files. It exercises asynchronous transfer with an offline source selection, recipient key publication, lost publish and receipt acknowledgments, exact durable local bytes and receipt, restart/key continuity, foreign Agent denial, replaced-key recovery, cancel before/after publication and an exact late receipt. Run it with `go test -race -v ./internal/agent -run '^TestControllerAgentPostgresTLS$/^protected_handoff$' -count=1` against an invocation-owned database. Check the terminal `PROTECTED_HANDOFF_PG_MTLS_PASS` marker. Native preview in this integration is synthetic; no real native tunnel creation, import, service activation, or traffic is inferred. Complete pairing orchestration and private local recovery remain separate.

For the actual native WireGuard composition, select the existing isolated
dedicated-guest fixture with
`NODRIX_TEST_STL_PROTECTED_DELIVERY=1 NODRIX_TEST_STL_PLAIN_MODE=wireguard bash validation/stage-b/stl-native-plain.sh VERIFIED_STL SHA256 EXACT_AGENT_TEST_BINARY`.
For native mutation fixtures on a guest with a managed STL installation,
select its verified installed executable (normally `/usr/local/bin/stl`),
not a retained copy with the same SHA256 but a different inode. STL
v0.1.41's native maintenance gate checks the running executable against
the installed identity after acquiring the lock. A copied binary can pass
read-only preview and digest checks while native Create fails before
staging. Keep that guard intact; verify the installed artifact and use the
existing private network/State mounts. Do not replace the installed
binary, alter the install record or mutate the live State for this test.
Unmanaged or separately selected compatible provider environments
retain their native admission behavior.
The selected released provider creates the original offer on the sender.
Only the recipient public key and HPKE envelope cross the fixture's
endpoint boundary. The recipient restarts its Journal/key, reopens the
same delivery, selects the exact durable receipt, checks the native
public endpoint preview, rejects changed bytes, imports the original,
and explicitly replays the original native import without rekeying.
Both sides use existing lifecycle-aware Journal adoption and readback,
repair/stop/start, bilateral private traffic smoke checks and exact
fixture removal. Observe `NATIVE_PROTECTED_RECEIVE_IMPORT_REPLAY_PASS`
and `STL_PLAIN_TWO_PEER_PASS wireguard`; neither is evidence of the
automatic Controller stage driver, actual production/field operation
or other protected native families. The existing isolated network and
provider State mounts keep the live installed baseline outside the test.


### Private SSH bootstrap and saved credentials

`go test -race ./internal/deployment -run TestSSH` exercises the actual Go SSH protocol on private loopback fixtures (password, passphrase-protected private key, jump, independent pin verification before authentication, fixed typed lifecycle requests, native failure/lost response/cancellation, and no raw stderr propagation), opaque credentials and authenticated encryption. For the actual private PostgreSQL and exact executable composition, run `bash validation/stage-b/ssh-bootstrap.sh EXACT_NODRIX_BINARY SHA256` from the repository root as the ordinary test account. Requires the existing native PostgreSQL tools; creates only an invocation-owned Unix-socket database cluster with separate source/restore/flow databases and private loopback SSH fixtures. Checks real credential revision CAS/replacement/removal, active writer, separate key and tamper/wrong-key behavior, Store reopening, native dump/restore, and the private composed SSH first-install consumer using actual SSH-authenticated exact candidate stage/preview/prepare/replay, independent saved/one-shot peer selection, shared configuration and Controller epoch binding, exact retained worker digest readback and typed submission, node-local registration and native PostgreSQL admission/reconciliation (including expiry and revocation). The native manager acknowledges only the fixture's selected typed submission; no installed activation is inferred. Synthetic process receipts and authenticated-poll Store inputs exercise runtime evidence matching, not native process or real mTLS acceptance. The service manager remains the existing private fixture; no host account, installed systemd service, package, sudoers, public listener or guest changes. Exact private SFTP stage publication, inventory and byte readback, reuse/conflict handling, and separate credential-key recovery from a native product ZIP are covered by the corresponding private qualification. No real credentials are used. The same candidate fixture exercises actual
authenticated owner HTTP forms, EN/FA rendering, saved and operation-only
SSH selection, first exact SFTP transfer, read-only preview, preparation,
stale manifest/revision and phase refusal, ordinary registration and
retained-worker submission, and explicit unconfirmed observation without
claiming activation. The separate generated-profile local contract tests
(TestGeneratedOnboardingProfileIdentity and TestGeneratedOnboardingCandidateCLI)
exercise real private HTTP catalog and detail reads, stale profile form
refusal after a referenced file changes, the production form parser and UTC
conversion, exact local profile compilation/publication, dedicated and
external synthetic issuers, durable identity-view binding and native
preview/preparation. The candidate CLI variant uses an explicitly selected
verified executable. They do not submit a valid profile creation through a
live database-backed Controller, establish SSH, or activate a service.
Reuse these local results together with the separately qualified
prepared-bundle SSH path; do not claim a single generated-profile Web/SSH
journey has been observed. Check exact terminal markers and authoritative
R1 evidence: a default opt-in skip is not a pass. The private
fixture is not proof of installed systemd scheduling, actual installed
operator elevation, public provider behavior or installed Agent activation.

The opt-in `ssh-installed.go` validation helper (excluded from the product build) composes the production typed transport, stage verification, preview/prepare/enrollment, retained worker observation and native submission/status operations against an independently selected protected fixture manifest. It provisions neither access nor accounts, packages, TLS material or services outside those selected typed operations. Installed evidence requires an explicitly authorized disposable fixture on an existing native target: observed private SSH scope and pin, exact binary, distinct unit/database/journal paths, native effective service credentials and process digest, durable worker completion, ordinary enrollment and reconnect without initial join material, continued Agent contact after SSH retirement, and owned-unit retirement with state preserved. The selected-account probe must work even when the bootstrap executable is private to the existing root caller; do not widen its permissions for the daemon account. Record actual native observations and fixture disposition in Issue #69; do not infer other elevation mechanisms, public operator workflow, or real Internet-origin failure from this bounded acceptance.


### Installer trust, native package preparation and advanced console qualification

The default race suite covers generated independent Controller serving
and client authorities, actual mutual TLS and Node CSR issuance, wrong
client/server trust rejection, replay and private publication integrity.
Native package tests exercise exact APT selection, local archive byte
identity, reuse, alternatives, changed preview and unconfirmed/single
native apply using a synthetic package manager. To qualify native APT
metadata, simulation and download-only acquisition on an authorized
APT test host, set `NODRIX_TEST_APT_PACKAGE` to an explicitly selected
available package and run
`go test -race -v ./cmd/nodrix -run '^TestNativeAPTSelectedPackage$' -count=1`.
This does not install the package. Compare native package database
identity before/after. Privileged native package effects and the actual
service-account readiness check remain separate field acceptance.

Console unit tests cover exact path/probe preview, confirmation, retained
bytes and cancellation, wrong actor/changed path rejection, protected
local WireGuard cancellation and role menus. The operational workspace
fixture exercises owner-local path dependency/prepare/submit against
real PostgreSQL and Unix peer authorization, wrong actor rejection,
preview without admission and exact replay. Native packet effects and
installed terminal rendering are not established by these tests.

### Local protected handoff recovery
Run `go test -race -v -count=1 -run '^TestProtectedHandoffOfflineRecovery$' ./internal/agent`.
This uses real SQLite offline capture/staging, private file publication and
HPKE with a synthetic native preview. It checks the unchanged receiving
key, original and receipt, pending envelope after recovery, preserved sender
selection without copying the external source file, partial local state,
exact layout/digest checks and the separate SQLite-only writer artifact.
Legacy format 1, native binding and reserved destination tests remain valid.
It does not prove installed native pairing or full automatic creation.


### Human accounts and linked authority

Use an authorized disposable PostgreSQL instance with an ordinary dedicated
non-superuser database owner and Unix socket (no existing/live database).
Create an empty `nodrix_stage_b_test_human_access` database, set
`NODRIX_TEST_HUMAN_ACCESS_DSN` to that private connection, and run:

```sh
go test -race -v -count=1 -run '^TestNativeHumanAccess$' ./internal/controller
```

For native product ZIP restoration in the same fixture, also prepare
independent empty `nodrix_stage_b_test_human_same` and
`nodrix_stage_b_test_human_new` databases on that same private PostgreSQL
instance with the same role, and set `NODRIX_TEST_HUMAN_SAME_RESTORE_DSN`
and `NODRIX_TEST_HUMAN_NEW_RESTORE_DSN` respectively. The test requires
both when exercising restore. Observe all applicable terminal markers:
`HUMAN_SHARED_GRANTS_CHANNELS_AND_TRANSACTION_PASS`,
`HUMAN_LINKED_ROTATE_DISABLE_REVIEW_CONTINUATION_PASS`,
`HUMAN_EXPIRY_ACCOUNT_DISABLE_REVIEW_PASS`,
`HUMAN_SAME_WRITER_NATIVE_RESTORE_PASS`, and
`HUMAN_DISTINCT_WRITER_NATIVE_RESTORE_PASS`. Run the existing
`TestNativeDelegatedAccess` with a separate empty
`nodrix_stage_b_test_access` database and `NODRIX_TEST_ACCESS_DSN`
to verify standalone compatibility.

For the browser account/connection lifecycle, use an independent empty
`nodrix_stage_b_test_human_panel` database on the same type of private
PostgreSQL fixture, set `NODRIX_TEST_HUMAN_PANEL_DSN`, and run
`go test -count=1 -v ./cmd/nodrix -run '^TestNativeHumanPanel$'`.
This exercises independent cookie jars against the same actual panel,
CSRF, current grants, scoped metadata, one-time secret presentation,
exact confirmation/retry, channel controls, linked expiration/revocation
and disabled-account session invalidation. It is not a physical network
test. To also qualify the populated browser interface, set
`NODRIX_HUMAN_PANEL_BROWSER=1` for the same test, use the printed
`HUMAN_PANEL_BROWSER_READY` loopback URL with an isolated Chromium
session and call `validateHumanPanelBrowser(page, base)` from
`human-panel-browser.mjs`. After successful browser verification, close
that browser and signal the exact printed private completion marker.
This browser fixture uses only synthetic accounts; it exercises real
login, forms, readback, responsive EN/FA themes, mobile navigation,
repeat-row focus and a populated linked-credential lifecycle (issue,
rotation, expiration and revocation), plus populated scoped resource/job tables,
search, page continuation and exact authorized/denied job detail,
separate retained Controller intent versus returned local observations,
synthetic receipt and missing-receipt presentation, and preservation of
Owner-only inspection actions. The same fixture exercises the shared Owner
catalog regression and human logical-service list/history, revisioned
metadata save and exact retry, participant scope, contextual association,
failed-draft locale recovery, independent save-only grants for both node
metadata and logical services, and current grant changes. Exact successful
save-only replies include the recorded revision, while failed existing-record
drafts and their expected revision survive locale changes without independent
detail access or an invented current observation.
The native panel verifies cross-account/stale cursor and signed-view
rejection, durable catalog readback and absence of new native Jobs.
The optional Chromium journey also edits a synthetic logical service,
reconciles a competing revision across two tabs, changes locale on the
failed draft, selects a historical record and creates a logical association.
It also submits synthetic prepared stale existing-service and metadata edits
under save-only authority and verifies mobile EN/FA draft recovery without
current detail readback. The same fixture exercises scoped connection lists, historical
association detail and independent member-evidence/workflow-history grants,
including browser navigation and live grant changes. A separate synthetic
retained workflow adds only two fixture Jobs; no Agent or worker runs.
For the scoped monitoring/Doctor extension, the same fixture seeds
synthetic capacity observations, native runtime evidence and a retained
associated probe. It verifies independent capacity, stream and exact
history grants, partial evidence, native cursor continuation, dependency
authorization, contextual selection and unchanged native Jobs. Set
NODRIX_HUMAN_PANEL_BROWSER=monitoring for focused Chromium qualification;
call validateHumanMonitoringBrowser(page, base) from
human-monitoring-browser.mjs on the printed private listener. This mode
checks only the affected UI and unchanged workflow/Job readback. Mode 1
retains the full earlier catalog journey and its durable mutation checks.
The non-browser native fixture also exercises ordinary scoped human connection
preview/confirmation without read grants, tampered or foreign review rejection,
current grants, exact retry, post-logout continuation, settled partial selective
correction, and save-only association creation/retirement with stale-draft locale
recovery. All engine receipts in this test are synthetic. Use
`NODRIX_HUMAN_PANEL_BROWSER=connections` and call
`validateHumanConnectionWorkflowsBrowser(page, base)` from
`human-connection-workflows-browser.mjs` for the focused shared-form matrix,
signed locale, logical create/edit and historical read-only journey. This
browser mode must preserve the native Job queue and verify the saved group.
The native panel fixture additionally verifies operation-scoped existing
resource selection without inventory access, separate read-only grants,
current grant edits, exact retained-reference confirmation/save, and stale
or unauthorized selection rejection. Set
`NODRIX_HUMAN_PANEL_BROWSER=connection-reuse` and call
`validateHumanConnectionReuseBrowser(page, base)` from the same module
for the focused existing-resource checkbox journey without list/detail
grants; the native fixture checks the recorded member and unchanged queue.
Close the isolated browser before signaling the printed marker.
The completion marker is accepted only after the selected journey's
durable readback, unchanged workflow revision and unchanged fixture queue. These are retained synthetic
management records, not installed engine or data-plane qualification.
Never use an existing/live database or production URL.

This fixture uses real PostgreSQL, verified Unix peer administration,
TLS HTTPS/MCP, the shared in-process human application adapter,
ordinary Jobs, real SQLite journals and synthetic native effects. It
exercises grant edits without token reissue, transaction rollback on stale
authority, independent accounts/channels, durable cross-channel review
and continuation, expiry/account disablement and fresh review, retained
credential/review state, native compact ZIP restore, writer handover,
exact retired credential revocation/retry, and historical receipt
preservation. It is not a browser login/session or installed native
tunnel/traffic qualification. An opt-in skip is not a pass.

### Shared presentation regression (R1)

`go test ./cmd/nodrix -run TestPanelSharedPresentationContract -count=1` checks literal
template translation keys and both-language rendering of the shared synthetic views.
The opt-in `NODRIX_UI_AUDIT=1 go test ./cmd/nodrix -run '^TestPanelPresentationBrowserFixture$' -count=1 -v`
serves the actual embedded Web templates, stylesheet, scripts and fonts on a private
loopback listener. Run `validatePanelPresentationBrowser(page, base)` from
`presentation-browser.mjs` in an isolated Playwright browser, and run `validateReadNavigationBrowser(page, base)` from `navigation-browser.mjs` in a separate isolated browser. After both pass, create only the printed completion marker. Optional `{parts:N,part:i}` partitions the matrix for
parallel isolated runs. This checks EN/FA, both themes, 320/390/800/1440 px widths,
headings, visible control names, overflow, navigation hover and keyboard behavior,
and the recovery detail disclosure and confirmation contract. No login, production
data, native execution or POST action is installed. Existing feature-specific
browser/operation tests still own their interaction and authorization contracts;
this shared fixture is not exhaustive accessibility certification or user research.

The canonical fixture GET destinations exercise the embedded progressive
navigation enhancement: actual same-document GETs, stable shell, active-tab
no-op, native local field updates, URL/history, draft-discard cancellation,
request interruption/retry, stale-read cancellation and login-document
fallback. All fixture data is synthetic; this does not replace real protected
session and permission-scoped browser qualification. The production server
continues to render and authorize every routed read. Native POST/review,
download and authentication boundaries retain their existing document behavior.
