# Local Controller recovery and migration

This is the experimental local operational recovery workflow. It does not
require the previous Controller, a browser, a remote management API, Internet
access or an AI service. It uses the same native recovery and durable writer
contracts as the Controller and Agent. Read [the project specification](PROJECT-SPEC.md)
and [current recovery acceptance](https://github.com/AChWorks/nodrix/issues/28)
for remaining installation, failure, capacity and release qualification.

Run `nodrix recovery` for the guided menu, or `nodrix recovery help` for
non-interactive commands. The latter report a structured JSON result on stdout
when an observation is available and actionable diagnostics on stderr.
A nonzero exit is not evidence that a native or binding effect rolled back.

## Optional management panel

The first management dashboard shares the native recovery operations below.
It is optional, not a new recovery dependency. On the selected Linux host,
run the following commands as the intended unprivileged Controller/panel
service account, with a private, writable state parent (the packaged
Controller unit provides `/var/lib/nodrix-controller`). Select your existing
catalog or a new private catalog; do not overwrite an existing installation.

```sh
PANEL=/var/lib/nodrix-controller/panel.json
nodrix panel init -config "$PANEL" \
  -state /var/lib/nodrix-controller/panel-state \
  -catalog /var/lib/nodrix-controller/backups
nodrix panel check -config "$PANEL"
```

Keep the generated owner password private; it is printed only during local
provisioning. Alternatively use `-password-file` with a protected local file.
The default listener is `127.0.0.1:7788`; use a local browser or an
operator-controlled SSH port forward. For remote browser access, configure an
existing trusted HTTPS ingress that preserves the selected Host and sets
`X-Forwarded-Proto: https`, or supply a compatible existing certificate and
private key. For example, a same-host ingress can use:

```sh
nodrix panel configure -config "$PANEL" \
  -public-url https://panel.example.com
```

The hostname is illustrative. A remote ingress requires its actual trusted
source CIDRs (`-trusted-ingress`). For direct HTTPS choose a compatible
listener and `-cert`/`-key`. Optional direct automatic certificate
management uses `-acme-domain`, `-public-url https://YOUR_DOMAIN` and
`-accept-acme-terms`, with the domain reachable through public port 443
(TLS-ALPN-01), a persistent private cache and the actual deployment's bind
permissions. It does not install a proxy, change DNS, or require ACME for
local/offline use. `panel check` tests local configuration, selected TLS
material and binding, not external issuance or DNS. Choose a different
`-listen` if the port is occupied. A changed endpoint is saved locally and
takes effect after an explicit restart; preserve the previous config and
access path. `nodrix panel password -config "$PANEL"` provisions a replacement
password, applied on restart. Agent credentials, TLS and listener are
independent.

On current source builds, use `nodrix panel VERB -help` to see options
for that command. An option for a different command fails before a write.
Use `panel password -config "$PANEL" -password-file /absolute/private/file`
for a chosen replacement. Add `-owner NEW_NAME` to change the login at
the same time. Omitting the password file generates a new password, even
when changing the name. An explicitly empty file path stops the command
before provisioning. Keep the one-time output private.
`panel configure` leaves an unchanged configuration file in place.
`-state` and `-initial-ip` belong to `init`, and `-controller-config`
selects the destination for `recovery`.

Both the Controller panel and `nodrix panel recovery` can start with an
unavailable backup catalog. Private configuration, service identity, panel
state and listener checks still apply. Sign in and use **Restore** to import
a trusted ZIP independently. The panel does not recreate a missing catalog
at startup or switch to another one. Check the intended mount, ownership
and access as the service account. Restore the directory and reload, or
select another configured catalog. An explicit `panel check` still checks
access to the default catalog.

To change the panel default, select an existing trusted private directory
as the service account. For example, after verifying the intended mount,
run `nodrix panel configure -config "$PANEL" -catalog /mnt/recovery/backups`.
Restart the selected Controller or standalone panel to apply the change.
This does not move archives or change schedule or retention paths. Review
those separately before allowing scheduled work on a replacement mount.

For ordinary live management, append `-panel-config "$PANEL"` to the
Controller's existing command. With systemd, use a local reviewed service
override for the selected configuration and the optional panel argument;
do not replace an existing service blindly. Browser policy edits require the
Controller config and its parent to be explicitly owned and writable by the
service account, with private file permissions. For example, a deliberately
provisioned `/var/lib/nodrix-controller/controller.json` can be selected
instead of an administrator-managed `/etc/nodrix/controller.json`; preserve
all existing configuration and trusted file references. A root-managed
configuration remains usable read-only in the dashboard. The dashboard
updates the same native backup schedules, destinations and retention settings;
policy edits check the current revision and drain admitted work rather than
restarting the Controller. Pause stops new admissions, not already-admitted
native work. Confirm enabled scheduled delivery or cleanup deliberately. For manual cleanup, inspect the exact archive selection and remaining count, then confirm it. Changed file identities or selections require a fresh preview. Existing operation history remains available; removal is not a physical-space reclamation guarantee.

**Data & Storage** measures the Controller database separately from backup files across configured catalogs. The bars compare readings within a table. They do not measure free disk space. Select a single catalog for one-time cleanup or to review its operation history. Only eligible completed local archives are in scope. Telemetry retention has its own settings.

A maximum age accepts whole days (for example `30d`, each day is 24 hours) or an existing duration such as `168h`. The panel stores native durations. Leave an unused limit blank. An archive is selected if it is older than the cutoff **or** falls outside the newest count. Zero can select every eligible file. Review each reason and confirm another usable copy before deletion. Changing limits requires a new preview. Language changes preserve the original cutoff and recheck the selected files.

For automatic cleanup, review the catalog, limits and check interval separately. A first activation or a change to age, count or interval can delete archives immediately. The next check waits the selected interval after each attempt, including a check that found nothing to delete. Saving other settings preserves that deadline. Save paused to stop automatic cleanup. Resuming the same policy or restarting the Controller observes the remaining delay and checks once if overdue.

Keep each private `.nodrix-retention-*` timer with its catalog. A missing timer means first use. An interrupted check or a clock that moved backwards defers cleanup for a full interval when the Controller restarts. If the timer cannot be read or validated, inspect the Controller diagnostics and restore the protected catalog before the next check. Timer files do not prove deletion. Use the operation history to inspect outcomes.

Backups shows observed local file sizes independently of delivery.
**Removed by cleanup** links to the cleanup operation and shows the time
of the recorded removal. It requires an absent file and a durable removal
result for that backup ID, completion time and exact archive metadata.
A valid item can survive an interrupted run. A preview, unavailable
history or an absent ZIP alone leaves the cause unknown. Cleanup retains
catalog and delivery history. Verify any separately stored copy before use.

The verification timestamp links to a catalog import receipt. Opening a local
archive for import or download checks it again. Choose a catalog, local ZIP
or uploaded ZIP set on Restore, then review the target and writer evidence.
An import does not switch writers.

Schedules and destinations can have editable display names. Their stable
IDs still identify the policy and delivery history. Daily and weekly times
are UTC. A new timed schedule waits for its next slot. Missed slots do not
accumulate. A custom interval starts immediately for a new active schedule
and waits the specified duration after each attempt. Use Paused to save a
draft without scheduling work.

On a prepared recovery destination, the panel can instead start independently:

```sh
nodrix panel recovery -config "$PANEL" \
  -controller-config "$DESTINATION_CONFIG"
```

The destination configuration is optional at launch and can be selected later.
Review the snapshot time and scope, omitted observations, database roles,
occupancy and time of the plan before confirming. Keep later source changes,
independent archives and Agent state protected. Reconcile role mappings
and restore privileges on the destination. The displayed UID identifies the
panel process. Verify the actual Controller service account, socket and file
access separately. Refresh stale findings by creating a new plan.
Sign in as the locally provisioned owner. Choose a complete ZIP, all
independently downloaded ZIP parts, or explicit server-local paths. The
verified assembled ZIP is saved under private panel state. Review the native
plan, verify actual dependency/old-writer isolation and rollback preparation,
confirm Apply, then inspect the recorded result or explicitly resume and
admit individually reconciled Agents. A running same-source-epoch Controller
is not a replacement for isolating the old writer: use the independent
destination-local panel. Do not treat a lost browser response as a failed
operation or automatically repeat it. Inspect the durable catalog/plan record
first. Downloaded backups, import state, plan records and local configs can
contain protected recovery material; transfer and retain them privately.
Native CLI remains available for all existing local recovery commands.
This first slice is not an automated host installer, general delegated-user
management, a proof of public certificate issuance, or a release qualification.

## Practical recovery policy

Choose an ordinary maintenance window when required. Manual protected archive
transfer, destination preparation, configuration and service management are
supported operator steps. No inter-host automation or automatic failover is
required. Preserve writer isolation and native data integrity throughout the
transition. A planned interruption is acceptable; prove recovered management
and representative native service operation afterwards, rather than requiring
continuous payload traffic or simultaneous handover of every Agent. An Agent
that cannot be reached remains explicitly unresolved until independently
reconciled. This does not replace independent outage-resilience/failover
requirements.

## 1. Select and preserve the source

- Select the actual source configuration and use a compatible initialized
  Controller database. With the same configuration as the running writer
  (or a stopped writer), create a native ZIP:

  ```sh
  nodrix recovery backup -config "$SOURCE_CONFIG" -archive "$NEW_BACKUP"
  ```

  Full database export is the default. Capture the selected current database
  read-only; starting another Controller on the source is not a backup
  prerequisite. The destination uses the current native schema and writer
  preparation contracts. If a compact backup reports inconsistent head
  proof, use a full backup; it preserves the actual source state. Subsequent
  accepted observations renew proof for their own streams. An idle or
  unavailable stream may still need reconciliation.
  Do not rewrite proof metadata to silence the diagnostic. This is not
  permission to reactivate a retired writer or a stale restored database.
  The optional
  `-history-scope without_telemetry_history` deliberately omits raw telemetry
  history. The database still includes management records and delivery
  frontiers, including explicit public-check receipts and their normalized
  results. A recovered writer never re-submits them. Only the current
  writer's checks appear as current evidence. Native
  executable and service profile are selectable. Optional `-references FILE`
  accepts a protected JSON array of `{"scope":"...","locator":"..."}`
  declarations for external material; locators are opaque, not automatically
  accessed or printed. This local command reads
  the independently selected configuration and native snapshot, not the
  configuration loaded in another process. Use the Controller's existing
  scheduled backup mechanism when exact running-process material is needed.
  Existing files are not overwritten. The ZIP is sensitive plaintext; retain
  it in the selected protected storage and independently establish provenance.
- Before a host upgrade or stateful change, retain verified recovery material,
  previous binaries/configuration, native engine state and dependencies.
  Stop a selected Agent when capturing its local state (the ordinary
  Journal and spool ownership locks exclude an active Agent):

  ```sh
  nodrix recovery node backup -config "$ACTUAL_AGENT_CONFIG" -artifact "$NEW_AGENT_SNAPSHOT"
  ```

  This does not bind, start, restore or alter the Agent. It includes committed
  journal, optional spool, and private local sidecars when present:
  `<journal>.handoffs` (receiving key, retained original/receipt and source
  selection metadata) and `<journal>.engine-profiles` (managed provider
  profile selections bound to node/epoch). Local snapshot format 3 includes
  managed engine profiles, with or without handoffs; format 2 includes handoffs,
  and format 1 is the SQLite-only form. Existing formats remain readable.
  The private local sidecars are not Controller writer-migration artifacts.
  They do not include externally selected source files or installed engine
  binaries, units, packages and credentials; retain those separately.
  For local recovery preserve the entire verified snapshot together with the
  selected Agent configuration, certificates and actual native effects.
  The staged journal is `journal.db`, and sidecars use
  `journal.db.handoffs` and `journal.db.engine-profiles`. When the journal
  uses another basename, preserve the same basename and respective suffixes
  when placing the restored files. Keep the prior live state and reconcile
  identity, receipts, fences and native effects before activating a
  selected recovered copy. This is not a complete host/engine backup.
  Do not restore a stale copy as an active writer after subsequent effects.

### Backup files received from Telegram

Telegram is optional off-host storage, not a restore interface. The default
selected upload size is 45,000,000 bytes for each complete document. Smaller
native ZIPs are sent unchanged; larger backups are sent as numbered ordinary
ZIP envelopes containing portions of the same verified original archive.
The native backup itself is unchanged and remains local. The configured
`telegram.max_document_bytes` may select a different compatible document
size and `telegram.part_bytes` an optional smaller multipart envelope size.
The [public Bot API](https://core.telegram.org/bots/api#senddocument) currently
supports uploads up to 50 MB; choose a compatible custom route if its actual
capacity differs. These are transport choices, not an archive-size cap.
No Local Bot API is required.

If delivery is interrupted, the same logical operation retains independently
acknowledged parts, known rejections and uncertain sends. The existing
configured positive retry interval resumes known unfinished parts (including
definitive 429 failures after retry-after), without replaying acknowledged
parts. Other definitive failures may be explicitly resumed; reconcile an
uncertain remote effect before a deliberate new send. An acknowledgement
is not proof of future availability. Retention is independently configured.

Each ordinary or multipart Telegram document carries a concise plain-text
caption: NODRIX, original snapshot timestamp (UTC), full or no-raw-telemetry
scope, total original archive size (human-readable plus exact bytes), backup
ID and multipart position/count where applicable. Select `caption_language`
(`en` or `fa`) on each Telegram destination, in configuration or the
management panel; omitted/legacy settings use English. New destination drafts
in the panel default to its current language. The original delivery intent
retains the caption language, including retries and multipart continuation;
no new message, parse mode, secret, raw path or credentials are used. The
panel's bundled Vazirmatn font does not affect Telegram client rendering.

To recover, download the ordinary ZIP or all part ZIPs with your Telegram
client or another trusted transfer, and copy them to private storage on the
selected destination. A single ordinary ZIP goes directly to the existing
plan command below. For a multipart set, choose a new output file and pass
each downloaded ZIP independently (order and names do not matter):

```sh
nodrix recovery merge -archive "$NEW_BACKUP" \
  -part "$PART_A" -part "$PART_B" -part "$PART_C"
```

Repeat `-part` for each selected file. An optional
`-archive-sha256 DIGEST` checks independently retained original-archive
identity. All parts describe the set, numeric position and payload digest;
no external manifest, original catalog, Telegram access or bot token is
required. Identical duplicates are recognized; missing, conflicting or
corrupt parts cannot publish a partial native archive. A successful merge
reports the exact reconstructed bytes and SHA-256 and verifies the ordinary
native recovery archive before private no-replace publication. It does not
restore or activate anything. Independently establish provenance; an embedded
digest is not a signature. The parts and reconstructed ZIP contain sensitive
plaintext, so protect them as backup material. Continue with the same
`recovery plan` and `recovery apply` commands below.

## 2. Inspect and plan on the destination

An offline inspection needs only the backup. It remains available for a
Controller schema this runtime cannot prepare, with an explicit compatibility
finding. Backup, archive preservation and separate native data-only recovery
are not subject to the combined writer-preparation capability.

```sh
nodrix recovery plan -archive "$BACKUP"
```

Prepare an independently selected compatible PostgreSQL destination (normally a
separate database/host for migration), native clients, actual database role and
authentication, deployment configuration, protected certificate and key and
trust roots. Review missing/changed roles, tablespaces, extensions, native
credentials, provider and CA-signing dependencies where applicable. A
provider-specific locale reported as `not_applicable` for two observed libc
databases is normal: compare their LC_COLLATE and LC_CTYPE instead
([PostgreSQL catalog semantics](https://www.postgresql.org/docs/17/catalog-pg-database.html)).
An absent socket parent (`parent_absent`) may be normal before first service
start; prepare the actual daemon-owned directory through the service manager
(e.g. the packaged systemd RuntimeDirectory) or an appropriate operator
step. Verify ownership/permissions and the actual socket after preparation;
do not ignore foreign or insecure paths. Use the same
data epoch; select a fresh management writer key. Browser/dashboard certificates
are independent. Do not derive destination credentials, listeners or paths
from the archived configuration automatically.

```sh
nodrix recovery plan -archive "$BACKUP" -config "$DEST_CONFIG" -plan "$NEW_PLAN"
```

Optional `-agent-config` selects a representative replacement Agent config
for offline mutual trust evaluation. It must be a real management configuration
with its selected public trust roots, key pair and intended HTTPS name; this
does not contact the old Controller. `-daemon-uid` selects the actual target
service identity for Unix socket observations. Native `-psql`, `-pg-restore`,
`-service` and `-service-file` are configurable. The private plan binds the
verified source, observed database and selected management key. Its findings
are advisory; an observed match is not closure of every dependency or permission
to activate a writer. Resolve actual applicable dependencies and retain a
rollback plan. A new plan may be chosen for changed observations; the accepted
plan file is never silently overwritten. A schema unsupported by the
current Controller's writer-preparation capability is reported before target
access and no executable plan is published. Select a compatible runtime or
a separate data-only recovery; the source is not modified.

## 3. Restore and prepare the new writer

Stop/isolate the previous writer or establish its actual unavailability and
appropriate writer-exclusivity context. Preserve independently supervised
engines and their native state. Establish exclusive ownership of the selected
destination, verify its actual service and database identities, and confirm
the reviewed native restore and selected fresh writer:

```sh
nodrix recovery apply -archive "$BACKUP" -config "$DEST_CONFIG" -plan "$PLAN" -confirm
nodrix recovery status -plan "$PLAN" -config "$DEST_CONFIG"
```

Apply/resume recheck the actual writer-preparation capability of the
accepted source before entering the native executor, including plans made
by earlier executables. The existing native restore executor revalidates
source/destination and uses an independently selected empty destination,
not destructive in-place
replacement. It publishes an intent before starting pg_restore and records
its terminal result separately. The selected recovered writer is prepared
transactionally; no Agent is admitted by that action. `-record` selects
the durable record directory (default `PLAN.restore`); keep the same record
through status and resume. `-scratch` selects compatible local scratch storage
(default system temp). Neither a backup nor the CLI stops, starts, installs
or configures an operating-system service automatically.

After a lost response, inspect the record, current database identity and
writer transition. Never blindly rerun a previously admitted native restore:

```sh
nodrix recovery status -plan "$PLAN" -config "$DEST_CONFIG"
nodrix recovery resume -plan "$PLAN" -config "$DEST_CONFIG" -confirm
```

Without the destination config, status reads the saved record alone. If native
completion is uncertain and the writer is not prepared, independently verify
native child termination and actual restored data, ownership and dependencies.
Only after that independent reconciliation use `-accept-reconciled` with
resume. An identity match by itself is not the required evidence. Resume never
re-executes an admitted pg_restore. Exact already-prepared selection is
reobserved. An unadmitted/rolled-back restore can use a fresh independently
selected record/plan after inspection.

After the writer is prepared, start only the selected destination Controller
with the independently prepared configuration, using the actual service manager.
Check its listener, owner socket, service identity and mutual TLS. Do not
activate the retired writer concurrently.

### Current-format state and binary recovery

Before Stable, every NODRIX Preview is installed afresh. A prior Preview's
database, installation profile, launcher and data are not migration inputs.
No command automatically deletes, resets or upgrades an existing database.

A restored Controller clears the archived client renewal selection. Re-establish
a trusted local issuer explicitly before expecting automated [Agent client
renewal](AGENT-RENEWAL.md). Preserve each Agent’s protected credential state
with its journal and keep the original identity material available.

Controller schema 41/42 and Agent Journal 28/29 encode the ordinary/recovered
writer distinction, with complete current layouts. Telemetry uses schema 5.
Path incident scope and pending Telegram evidence belong to this
Controller generation. Keep earlier Preview binaries with their matching
databases for rollback. Ordinary operations do not modify the schema marker. Current-format backup
and independent staging preserve identity, exact pending operations, claims,
receipts, stream frontiers and delivery evidence. Explicit recovered-writer
binding is not a historical schema migration. Never reset a marker or reuse
a retired writer. Keep affected native services and data intact when an
unsupported database is rejected. The optional spool remains independent
of management availability. Recovery uses current readers and explicitly
selected verified state, never automatic data replacement or pending-effect
replay.

### Add a new identity after recovery

Use the normal Add node flow with the current Controller trust and a new
registration. A fresh Agent verifies the management key during its first
Join and pins it before enrollment. The same check applies to command, SSH,
existing Agent setup with a new journal, and manual or offline preparation.
Until contact is confirmed, installation alone shows only local readiness.

For an existing Journal, even one with no current connections, follow the
handover steps below. Keep the original Journal and credentials. If local
work began before initial enrollment, reconcile that state explicitly.
Never delete an existing Journal to force a fresh Join.

## 4. Migrate each Agent independently

Read each node separately on the plan page. Preparation on an isolated Agent
remains unknown at the destination until the bound artifact is accepted.
The handover time and the latest authenticated contact for this writer are
separate observations. For each admitted, contacted node, **Verified payload**
shows positive receiver measurements from its latest Network Test submitted
after admission to this writer. It names the run, direction, bytes and capture
time. An incomplete or unqualified direction stays unverified. Check the
selected application and every required route separately. The recovery panel
does not run a test or start a service. Use Network Tests on the selected
destination Controller to review measurements.

For each available node, select its actual configuration and stopped Journal.
Keep data-plane services running independently. Prepare a replacement Agent
configuration (same actual node, epoch and Journal path; select the new
Controller URL and trusted certificate material, retaining the other required
engine/local/telemetry settings). The public Controller certificate and its
independently accepted generation can be transferred offline; a public CA
bundle is not the private signing key.

Before binding, check the saved routes on the stopped Agent with
`nodrix recovery node management-paths show -config "$ACTUAL_AGENT_CONFIG"`.
A saved override beside the installed config can still point to the previous
Controller. Retain a private copy. Verify that the replacement config selects
a reachable management path, including any required relays. If replacing the
override with those reviewed routes, run
`nodrix recovery node management-paths inherit -config "$ACTUAL_AGENT_CONFIG"`
while stopped. Keep the Agent stopped until the replacement is installed
after admission. Recheck each relay target against the new Controller
authority separately. Agent contact alone cannot prove relay readiness.

```sh
nodrix recovery node prepare -config "$ACTUAL_AGENT_CONFIG" \
  -replacement "$REPLACEMENT_AGENT_CONFIG" -controller-cert "$DEST_PUBLIC_CERT" \
  -writer-generation "$ACCEPTED_WRITER_GENERATION" -artifact "$NEW_BOUND_ARTIFACT" -confirm
```

For an already bound Agent, supply its actual previous generation via
`-previous`; ordinary unbound journals use the empty value. Optional
`-controller-client-ca` checks the chosen client chain before binding.
The existing native lock, binding and capture preserve journal, fences,
receipts, spool and native effects. The transferable `node prepare`
artifact remains SQLite-only; the separate local backup preserves the
handoff key and originals on the selected Agent, outside Controller custody.
Keep the local handoff directory with that Agent during migration.
A binding can commit before a capture
failure: repeat the exact same selected transition with a new private artifact
path after inspecting the actual state, not with the retired key. No config
file is silently replaced. Retain the protected artifact and independently
accepted canonical manifest digest reported by prepare. If the command response
is lost, `nodrix recovery node status -artifact "$BOUND_ARTIFACT"` reopens the
published manifest and reports the same canonical digest without another
capture; this is metadata observation, not byte or sender verification.
Transfer it with the
public client certificate through the operator's selected trusted local or
offline method; no public service or external provider is required.

On the destination:

```sh
nodrix recovery node admit -plan "$PLAN" -config "$DEST_CONFIG" \
  -artifact "$RECEIVED_BOUND_ARTIFACT" -manifest-sha256 "$ACCEPTED_MANIFEST_DIGEST" \
  -client-cert "$AGENT_PUBLIC_CERT" -confirm
```

An independently selected `-registration` JSON record can enroll an absent or
unenrolled node with its explicit registration identity, join digest and
expiration through the existing registration contract. For an already
pending registration on this writer, supply the exact original registration
including its deadline. This admits the verified history without replacing
or extending the credential. Resume the Agent only after admission and
confirm its one-use Join and subsequent contact. Existing revoked nodes
are not revived implicitly. The selected artifact is staged and verified;
saved authority/history and the exact node's eligibility commit together.
Exact retries are safe and return already-admitted evidence. Other nodes
remain independent.

Network Tests use the saved run, direction, role and writer identity.
They do not need an Engine resource fence. A peer may arrive later, so a
retired test with missing evidence remains visible as partial. Admission
checks the available reports together and never replays the old test.
Concurrent admissions and new test submissions may wait for the current
handover transaction to finish.

Install the explicitly selected replacement Agent configuration with the
ordinary service manager and restart only that Agent. Use status to
distinguish unadmitted, pending enrollment, admitted without contact, revoked
and current-generation authenticated contact. The last contact timestamp is
historical evidence, not continuous liveness or service-health certification.
Verify actual managed effects and end-to-end traffic independently. An
unreachable Agent can continue permitted local administration and data-plane
operation; do not infer that it has been recovered, revoked or contacted.
Reconcile it when available using the same per-node process.

## Recovery boundary

Before binding, retain the previous deployment and native rollback options.
Once a new writer/Agent binding exists, do not reactivate retired keys or
stale Journal snapshots. Reconcile the actual current state and select a fresh
successor key if a subsequent migration is necessary; same-key certificate
renewal preserves the accepted writer identity. No arbitrary fleet size,
backup size, retention policy or extra security service is imposed by this
workflow. Native compatibility, resource availability, chosen policies,
actual identity and existing effect/fence semantics remain applicable.
