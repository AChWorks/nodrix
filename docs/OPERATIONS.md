# Native operational management

Use [Getting started](../README.md#getting-started) for the short user
journey. This document is the detailed operations reference; select the
section that matches the task.

**Which instructions apply?** The [Preview installer](../README.md#2-install-the-controller)
selects [Preview 6](https://github.com/AChWorks/nodrix/releases/tag/v1.0.0-preview.6).
Use matching launchers and executables on fresh hosts.

| Task | Section |
| --- | --- |
| Local setup / dashboard | [Controller](#fresh-controller-host-setup), [launcher](#release-bound-controller-launcher), [console](#local-interactive-console) |
| Updates | [Guided Controller and Agent updates](#guided-controller-and-agent-updates), [advanced single-node update](#explicit-single-node-remote-update) |
| Node setup / management | [Agent](#local-agent-host-installation), [Add node](#controller-panel-add-node), [manual enrollment](#manual-enrollment-of-a-new-or-existing-local-only-agent), [management paths](#alternate-authenticated-management-paths) |
| Native resources | [Engine discovery](#engine-discovery), [deployment](#local-deployment-preparation-and-activation-r1-development-contract), [Connections](#connections-in-web-and-interactive-console-r1-development), [lifecycle](#independent-engine-instance-lifecycle-r1) |
| Diagnose / operate | [Reachability](#directional-reachability-and-contextual-diagnosis), [logs and retention](#operational-logs-and-native-retention), [recovery](RECOVERY.md) |
| Programmatic access | [HTTPS API/MCP](#delegated-https-api-and-mcp-r1-development-contract) |
| Supported scope | [Actual coverage](#actual-coverage-boundary), [R1 acceptance](https://github.com/AChWorks/nodrix/issues/69) |


The Controller Owner starts at Overview. Open All sections or press
Ctrl+K (Command+K on macOS) to find an authorized workspace. Select a
catalog to search its data. The directory does not send keystrokes to
other catalogs. The sidebar, navigation drawer and account menu keep
the same destination permissions.

Use Nodes to add a node, inspect enrollment and last contact, and open
management paths. Country codes and recognized names supply localized
labels. An unknown location does not imply a country. Select Tunnels for
connections, managed engines, diagnosis and discovery. Services groups
logical records, bindings and endpoints. Each result retains its own
observation scope. A working management channel does not confirm delivery.

Node and tunnel lists match and sort the authorized result before paging.
The interactive view starts with 10 rows. Choose 30, 50 or 100 or reveal more
in the same list. Additional pages appear above 100 results. Without scripts,
the server page remains readable. Explicit native cursor and limit requests
retain their original paging contract. Use Back to return to the same list.

Monitoring separates fleet and resource history, collection state and
traffic from incidents. Network Tests separates internal path receipts,
public observers, targets and schedules. Use Quality for stability, route
comparisons and individual measurements. Check that a measured direction
has a receiver receipt before comparing paths. Operations includes a
follow-up view for queued, dispatched, uncertain and rejected work.
Open Backups for schedules, delivery destinations and recovery, Storage
for retention, and Settings for updates, alerts, management and access.

Historical desired and returned
records are independent; a different authority fence is identified explicitly.
Inspect a selected record or use a recorded specification as a new draft.
Creating a draft or checking its typed specification does not alter the host.
Queueing is not successful execution: inspect the resulting Job and Agent
receipt. An uncertain receipt needs reconciliation rather than blind replay.
A Web draft retains its operation identity through preview, and a failed
submission retains the exact prepared command and its operation ID. Look up
that ID and, if necessary, retry the same request. A rejected current request
does not establish that an earlier submission was never admitted. Start an
explicit new draft only when a genuinely new operation is intended. Inspection
retries retain the selected record and observed authority and writer.
Native local authority takeover/release stays on the Agent's authorized local
interface. Registration requires an independently provisioned certificate and
join digest; revocation does not uninstall the Agent or tear down native links.

Overview counts non-retired connections by group/workflow namespace, current logical service revisions, and distinct
STL/Backhaul/FRP authority keys by current-fence presence, absence or
unqualified state. Shared membership does not multiply an instance count.
Operation counts describe retained jobs. The Owner's Overview resource
board reads all matching nodes, connections and service summaries in a
single snapshot. The node and connection preview settings still bound
secondary previews and non-board consumers. Select a retained STL
resource on Overview to display its exact qualified ingress/egress history
chart for the newest receipts in the selected window (25 by default), with an
independent evaluation time and a link to full history. Connection detail
uses the same receipt count and qualifies the selected native revision.

Even with no chart selected,
Overview can read the full retained link history for eligible STL members
of the displayed connections to calculate directional rates. Overview
and Monitoring also read retained node observations across matching
pages for fleet coverage. As history grows, check response time and
database load before increasing refresh frequency.

With no STL choices, the summary shows unavailable memory as a fraction of total memory on nodes
with recent usable samples. The node list also shows retained disk usage.
Overview search and sorting operate on the complete board, independently
of the number of rows currently visible. Large inventories can increase the
snapshot size and render time. With JavaScript enabled, Overview requests a fresh snapshot
every minute by default while visible and idle. Use Pause or Refresh to control reads.
A failed read keeps the previous snapshot and displays a warning. Without
JavaScript all three lists remain available together.

#### Operational defaults

These are optional deployment settings. Preserve approved installation
configuration identities when changing the service configuration. Restart
the affected service with its validated settings. Omitted numeric keys or
zero keep the defaults. Retain separate request, role and history policies.

- For native `nodrix setup controller` and `nodrix setup agent`, set
  `NODRIX_SETUP_READINESS_TIMEOUT=90s` in the setup process to override
  each readiness wait. Omit for 30 seconds and the existing five-second
  local connection budget. An explicit duration also applies to the local
  dashboard probe. Keep the same value on a retry of the same plan.
- In Controller JSON, optional object `operating` accepts the keys below.
  Previews select rows. Counts and cursor traversal still cover the full
  authorized scope. Larger windows and previews can increase read cost.

| Controller key | Default | Applies to |
| --- | ---: | --- |
| `node_preview` | 64 | Secondary node and capacity preview |
| `connection_preview` | 64 | Secondary connection previews |
| `link_preview` | 8 | STL preview |
| `job_preview` | 8 | Recent jobs |
| `finding_preview` | 8 | Recorded active findings |
| `interface_window_seconds` | 86400 | Interface interval lookback within retained observations, independent of chart choices and freshness |
| `backhaul_certificate_seconds` | 31536000 | New automatically generated WSS/WSSMUX server certificates only. Replays keep the original pair |

In panel JSON use the following top-level fields, or pass the matching
hyphenated flag to `nodrix panel init` or `nodrix panel configure`, e.g.
`-overview-refresh-ms 90000`. These control browser reads independently
of the Controller's public check scheduler.

| Panel key | Default | Applies to |
| --- | ---: | --- |
| `overview_refresh_ms` | 60000 | Overview polling |
| `connection_refresh_ms` | 30000 | Connection polling |
| `connection_timeout_ms` | 15000 | Connection refresh deadline |
| `link_rate_samples` | 25 | Recent STL receipts in Overview and connection detail |
| `form_bytes` | 10485760 | URL-encoded requests including login. Oversize returns HTTP 413. Keep enough room for login and CSRF data. Multipart transfers keep their own handling |

Browser delays must fit signed 32-bit milliseconds. Counts must leave
room for any required SQL lookahead row. Durations must fit Go time.Duration.
A reverse proxy can impose its own smaller request limit.

#### Fleet monitoring

Monitoring opens a searchable, group-filtered and paginated fleet view
with independent authenticated contact and observation freshness.
**Node coverage** summarizes matching registered nodes across pages. Its
memory share weights each reading by the node’s total memory. The other
charts cover only the current page and exclude stale or unauthorized
inputs. CPU, unavailable RAM and root filesystem percentages are means
across reporting nodes, with one vote per node. Expand the row beside
a node name for management, collection, swap and per-filesystem details.
Select the name to open its observations or use the exact resource form.

Use the traffic selector for 15 minutes, one hour or 24 hours. Resource
charts show one hour. Hover, tap or focus a chart and use the arrow keys
to inspect UTC receipt minutes and reporting counts. A partial minute
can have fewer contributors than the current summary. A gap or change
in contributor count breaks the line. Local non-loopback interface rates
cannot establish tunnel delivery. A single read-only snapshot reuses the
scoped catalog, retained frontier and batched history. No new polling or
collector is required. The collection report is independent of retained
observations. Supporting Agents negotiate and return redacted loaded source
settings and process-local collector and delivery states on existing
authenticated management polls. The latest accepted report shows its receipt
time and independent contact freshness; no report, an invalid report or an
older Agent is unknown, not disabled. Acknowledged delivery can be a
stream-status acknowledgement, and a running collector is not proof that
a particular resource was acquired. A stopped sender or a reconciliation
requirement does not stop management. The selected Node report uses the
Node inventory grant, not history or capacity authority. Reported settings
do not imply that a later file change has been loaded.

Use the **Connections**, **Services** and **Monitor path results** Monitoring tabs
to browse the existing catalogs, filter by node or search, and select exact
evidence. In Connections, setup completion describes the workflow. Local
runtime is displayed separately. Owners also see the endpoint check and
observation time when available. Open **View observation** to inspect its
source, destination, freshness and outcome. A response covers that target
at that time. It does not identify the route or verify every member.
Connection detail separates membership and admission from
current-fence records, retained local runtime, authenticated management,
peer/payload status and source/receipt freshness. For an eligible STL
resource, open the exact rate history: ingress and egress use the same
scale and qualified native interval calculations. Receipt time positions
the points but is never their rate denominator; an omitted interval is
not an observed zero, and this is not an active bandwidth test.
Service detail describes current revision, logical endpoints, retained
binding comparisons and exact associated path runs. A matching binding is
not service health. A selected path uses the existing receiver-qualified
directional goodput, packet/loss and jitter evidence, where available;
finished child-job counts are progress, not successful measurement.
These tabs are read-only and use the same existing typed catalog and
exact-detail grants as Connectivity. Listing does not grant detail, nor
does exact-detail permission require list permission. The historical
evidence page does not trigger a new probe, edit a service or create a
connection.

Native runtime details reuse the Doctor component assessment: interface
administrative and kernel operational states, process, socket and unit
evidence remain individually visible, with independent source and receipt
freshness. Unknown kernel operstate is not a confirmed failure. Service
Monitoring resolves evidence only for an exact, still-current retained
binding; it never substitutes a replacement revision, and Human service
access alone does not grant native diagnosis. Open Doctor for separately
authorized diagnosis/probe evidence. The declared path-test link filters
retained runs by the exact node, epoch, resource, fence and specification
digest in either endpoint of any direction, before pagination. The detail
identifies matching directions (or an explicit mismatch). A declaration
does not establish packet traversal or continuous availability; actual
payload results remain separate receiver-qualified evidence. The path
catalog keeps its aggregate list and independent exact-run access checks.

**Tunnels & Engines** in Monitoring lists independently managed STL, Backhaul
and FRP authority keys, not just members of named Connections. The native
family, node, search and access-scope filters apply before pagination. A
bounded batch selects exact current-fence records and their qualified
runtime evidence; absent, unobserved, deliberately stopped or detached
records are not running-health claims. The existing resource-list grant
permits the inventory; the separate diagnosis grant permits runtime
evidence. History and path links keep their independent access checks.

Overview counts recent, stale, unqualified, not-enrolled and revoked
management-contact records over the full retained fleet at its evaluation
time. These counts drill down into the same Node/Monitoring contact filter.
A stale authenticated contact is not proof of an outage. The displayed
management path is the latest authenticated Agent report, not a live Relay
test, a report of all alternatives, or an inferred data-plane route.

**Incident history** browses existing reconciled historical policy domains
and their recorded checkpoints. Owner can inspect the exact ordered
transition timeline, including recorded confirmation proof. The existing
whole-Controller `incidents` grant permits Human domain browsing.
The independent whole-Controller `incident_transitions` grant permits
exact timeline reads. Grant both for navigation from the list. The Overview count
is the number of retained domains, not active alerts or current outages.
These read-only views neither reconcile policies nor run probes, send
notifications or perform repairs. An empty history establishes no current
health. The uncertain-operation link opens the existing job list rather
than synthesizing engine-failure counts.

For a supporting Agent, Owner Monitoring offers **Collection settings** on
its selected Node. Choose Inherit, Enabled or Disabled; Enabled selects
positive common timing/buffer values and explicit or inherited passive
sources. Inherit restores the original local configuration. Disabled stops
periodic collection and delivery, preserving the existing spool, retained
history and local probe definitions. Local filesystem paths and probe targets
are never part of the remote request. Scheduled probes use the existing
collector; direct measurement and local definitions remain separate.
Review the exact previous and desired typed selections and explicitly apply.
This uses the existing authenticated maintenance queue and one same-version
native Agent activation, not a second collector or a download. Management
may briefly disconnect. A reduced buffer budget can evict queued observations
under the existing loss policy. The protected optional companion
`agent.json.telemetry.json` binds the original telemetry section digest;
the original configuration, identity and journal are not rewritten. A
separately saved selection or changed local base is a conflict, not authority
to overwrite it. Refresh reads the actual retained operation and latest
authenticated runtime report. Verified activation requires the native
receipt and matching reported loaded selection/effective values; this is not
proof that measurements or delivery succeeded. Cancel only before dispatch.
An uncertain restart is not automatically replayed. For local recovery
independent of Controller contact, use `nodrix recovery node telemetry show`,
`set -selection FILE` (save the exact typed previous selection as protected
JSON), or `inherit`; then explicitly `activate` using the existing service
selection. The CLI reports local readiness separately from central reconnect.
Keep the protected companion with the original Agent configuration when
backing up/moving configuration material; the journal/spool snapshot alone
does not capture it. A corrupt or mismatched companion is reported as invalid
optional collection configuration; ordinary management and valid local probe
definitions remain independent. Recover explicitly rather than silently
falling back to collection.

Owner Monitoring also offers **Telemetry retention**, using the existing
protected Controller configuration generation. No deletion policy is
enabled by default. The operator selects receipt age, sweep cadence and
batch size, explicitly confirms recurring deletion, and saves the exact
configuration revision. Settings updates drain the current bounded batch
before publication. An unrelated edit preserves the running worker, its
sweep cutoff and the remaining delay. Enabling or changing the policy
starts one worker with a fresh cutoff. Controller startup also evaluates
the enabled policy.
Disabling stops future deletion without restoring already-pruned history.
Invalid optional retention does not stop management or newly block
unrelated settings. Stream frontiers and management receipts are preserved;
configured policy does not prove a completed sweep or reclaimed bytes.
The selected history supports an optional
Controller-receipt time window (UTC, start inclusive and end exclusive)
for capacity and raw observations; stream metadata remains unfiltered.
In node Monitoring, the two history tables open on the newest 25 receipts
within the selected window. Expand a table to inspect its rows. Older samples
and Older records page independently, preserving the other cursors. The count
is for the displayed page. An older page may move as retention removes data.
The underlying raw history and capacity queries retain ascending order by
default. Use optional `order=desc` for newest first. Order is part of the cursor
scope, with stream and sequence breaking ties at the same receipt time.
RAM, root disk and swap plots show only the verified gauge values on the current
capacity page at their receipt times, without interpolation or treating
missing values as zero. The underlying exact observation details remain
available. On an exact node-resource or managed STL history page choose
**Analyze counter intervals**. The last received sample on the displayed
page selects its historical native clock domain by default; each retained
sample offers its own domain selector. This is not a latest/current-state
claim. The existing counter analytics qualify the entire retained exact
resource in one snapshot before projecting the selected receipt page.
The two endpoints of a displayed rate must lie in the optional receipt
window; a predecessor on another page is allowed. CPU execution is the
qualified tick fraction, not CPU entitlement. Interface and managed STL
ingress/egress show local estimated bit/s and native acquisition-window
bounds, with observed zero distinct from missing, excluded, changed or
ambiguous counters. CPU points are positioned by receipt time, which is
never the denominator. No rates are summed across interfaces, peers or
shared members; no receiver goodput or live health is implied. The
historical domain can be changed without entering native IDs; a stale
selection does not silently select another. Exact history grants (not
capacity/streams/inventory grants) govern the rate read. This is an
explicit on-demand exact-resource read, not a fleet-wide history scan.
Memory unavailable
is Total minus MemAvailable, not process/cgroup consumption. Filesystem gauges
are scoped to each observation path, not aggregated devices. Unknown/partial
states and historical evidence are not live reachability, a traffic-rate
measurement, or a claim of complete native adapter capability. Dashboard counts
are retained inventory and job states, not a live network-health score.

## Local interactive console

Run `nodrix` from an interactive terminal, or select
`nodrix controller`, `nodrix agent`, `nodrix tui` or `nodrix install`.
The ordinary installed service/unit and socket paths select the local role
automatically; on a co-located installation the Controller is selected
first and **Local Agent** opens the separate Agent operation scope, then
returns to the Controller. This is discovery, not service readiness.
Explicit role/socket selections remain available for stopped services and
custom deployments. The native service forms with `-config` are unchanged.

Preview 6 publishes `/usr/local/bin/nodrix` for an
ordinary owned native installation, through an owned alias in the shared
version store. It follows the selected Controller version when both roles
are installed, otherwise the installed Agent version. No additional
executable copy is required. Upgrade and rollback follow native version
selection; removal or detachment of an owned unit reconciles the alias
without deleting retained executable versions, identities or data.
An unrelated file or symlink at the command path is left intact.
Publication is reported separately from service readiness. If it remains
unconfirmed, use the installed role executable and resolve the reported
conflict, then run its `setup command` action as the local administrator
to reconcile the ordinary entrypoint. Custom installations keep explicit
executable paths. Published Preview 2 predates this PATH integration;
use its installed executable directly if no command exists, for example
`/usr/local/libexec/nodrix/controller/nodrix` or
`/usr/local/libexec/nodrix/agent/nodrix`.

```sh
nodrix controller
nodrix agent
nodrix tui -role controller -socket /run/nodrix-controller/api.sock
nodrix tui -role agent -socket /run/nodrix-agent/api.sock -lang fa
nodrix install -lang en
```

Select the actual configured socket if it differs from the example.
`-plain` disables screen clearing, `-no-color` or `NO_COLOR` disables color;
a dumb terminal or piped explicit console uses line mode. The interface
offers EN/FA menus, numeric selection (including Persian digits),
`/back`, explicit confirmation and EOF exit. Native terminal font/shaping
and bidirectional display depend on the terminal emulator. Noninteractive
structured CLI commands and JSON output are unchanged.

Use `nodrix -help` for the command list,
`nodrix version` for the complete build revision and `nodrix ops -help`
for available operations. Put flags before the action. For example,
`nodrix ops -socket /run/nodrix-controller/api.sock -limit 10 nodes`.
Service reads and submissions still use the selected socket's permissions.

In full-screen menus the heading shows the selected role, short build
revision and last local request outcome. This is not a service health
check. Enter `/info` at a numbered menu for full build and socket details.
Correct invalid choices and supported field errors at the prompt, or
cancel with `/back`. An invalid entry does not resubmit a request.
Check the operation ID before retrying an uncertain submission.

Overview, node lists, connections, jobs and local adapter discovery
offer a summary in full-screen mode for recognized responses. At the
details prompt, `/json` displays the full response without a second request.
On a full-screen jobs page, enter a displayed row number to read that
exact job and receipt. This sends a separate read, retains the original
operation ID and does not retry or modify the job.
Line mode and `nodrix ops` retain the detailed output.

In guided STL setup, enter plain IPv4 addresses for the underlay and
IPv4 prefixes for both tunnel endpoints, for example `198.18.0.1/30`
and `198.18.0.2/30`. In both recovery menus, leave the Controller config
empty to inspect a source archive. Selecting a destination config requires
a new plan file. The CLI equivalent uses `recovery plan -archive ZIP`
with both `-config CONTROLLER -plan FILE` for a destination.

Long numbered menus adapt to the terminal height.
Use `/next` and `/prev` when the page indicator appears, or enter the
original option number from any page. Line mode prints the entire menu.
Use `/back` at either log prompt to return immediately.

**Installation & setup** composes the existing local lifecycle operations.
Prepare new Controller or Agent configuration using the guide. Controller
selects an epoch, existing database connection (a protected DSN text file,
or runtime environment), listen/socket settings, TLS files, and explicitly
selected local owner UIDs. Agent selects local-only, existing enrolled
identity, or a template for a new Node-local identity; local-only does not
need TLS/join material. Select the journal and socket, existing local
grant file where applicable, runtime budgets, and optional adapter
settings. The guide discovers a selected native ip candidate before asking
for its path; protected additional native JSON sections can describe other
adapters, monitoring and alternate endpoints without overriding the
guided fields. The structured equivalent is
`nodrix deployment-local -plan /absolute/private/config-plan.json -action configuration-prepare`
with `role`, `mode` (`controller`, `local-only`, `enrolled` or
`identity-template`), `source` (protected complete runtime JSON), and
`directory` (new absolute private destination). The resulting file is
published without replacement and exact identity is read back.
Prerequisites are observed as the actual preparation account, not as a
different daemon user or its systemd sandbox. A published identity
template is not a ready Agent; prepare Node-local CSR/key/join material
and finalize with the selected issued certificate using the existing
identity workflow. Creation and finalization are also available in the
installation menu. The built-in optional issuer is available through the local guide and
the typed local signing command described below.

For a new Controller, the optional Trust preparation guide creates
independent serving and client issuing authorities and the selected
serving identity in a new private directory. The structured equivalent is
`nodrix deployment-local -plan /absolute/private/trust-plan.json -action controller-trust-prepare`.
Select `directory`, explicit DNS/IP `names`, `authority_not_after` and
`serving_not_after` (RFC3339). Existing/external trust remains supported.
The output identifies the serving TLS files, public server CA, client CA
and issuer-key paths and digests, not private key contents. Review these
before selecting the corresponding TLS configuration. Transfer only the
appropriate public trust anchors to the opposite side. Keep issuer
private keys separately protected under the operator's chosen custody
and recovery arrangements; initial private staging is not OS-account
isolation. This does not replace configured trust, activate services,
automatically distribute certificates, or guarantee installed rotation.

For a genuinely missing selected executable, the native package guide
first reports existing and alternative executable observations. On APT
hosts it resolves exact selected package names/versions against the
configured native metadata, or accepts independently verified local
`.deb` archives. The structured actions are `native-package-preview`
and `native-package-apply` via `deployment-local -plan`. Select
`role`, `config` (absolute prepared runtime config), the observed
`component`, and `packages` (exact names, optionally architecture and
version) and/or `archives` (absolute `path` and `identity` with
`bytes` and `sha256`). Retain the reviewed `preview_sha256` as the
plan's `expected_preview` before apply. The selected local administrator
must run preparation and apply under the selected account. The native
manager retains repository verification, dependency calculation, package
database locks, and its own interaction; the simulation is advisory,
not a transactional reservation. The guide checks drift before invoking
the native manager and independently observes the selected executable
afterward. It never elevates privileges, forces yes, changes sources,
refreshes metadata, or retries a failed transaction automatically.
An unconfirmed result requires reconciliation. Unknown observation
does not establish missing prerequisites. Other package systems remain
administrator-managed; independently verified executables can use the
existing release-acquisition contract.

Create a first-install plan from the independently accepted executable
digest, or the exact accepted release/source selection, reviewed unit
source (or exact existing unit), existing execution account/group and
prepared protected application configuration. The release guide reads a
protected JSON selection with either `release` and `sources`, or
`release_install` using the existing structured schema below. No source
locator or DSN is echoed. Save the plan in a new private directory. Preview is observation only. Explicit preparation acquires or
reuses the selected bytes and prepares ownership and the immutable worker
plan; it does not schedule activation. Inspect the retained worker and
confirm submission separately. Reconcile the actual durable operation
status after uncertain submission, rather than creating a new operation.
The native service actions accept a protected exact lifecycle plan or
the prepared activation plan containing its owned unit and binding.
Update/compatible rollback preparation, ordinary registration digest
preparation and recovery remain the existing typed consumers.

**Operations and monitoring** uses the actual selected Unix socket and
its existing peer authorization, never an inferred owner UID. The
Controller guide prepares all seven plain STL modes, all seven native
Backhaul transports, FRP, logical address and typed route operations
through the shared native form compiler and protocol validation. Protected
STL pairing uses the Connections workflow instead of the plain-link form. Review the exact prepared command and
optionally save its protected JSON before separately confirming queue
submission; queue admission is not proof of native execution. Agent
guided operations bind the explicitly selected node and epoch to the
existing local selected-operation route. The path qualification guide selects directions, endpoint-local
dependencies, workload parameters and optional translated service entry;
the Controller resolves exact retained dependency identities. It shares
the Web draft compiler and Store prepare/submit contracts. The owner CLI
offers `path-dependency`, `path-preview`, and
`path-submit-prepared`; the existing direct typed path submission remains
available. Retain the exact prepared path JSON and confirm separately.
The probe guide uses the Web definition compiler, supports selected
measurement protocols, intervals, optional location/object/native
dependencies and explicitly selected previous revision and current fence.
The local Agent WireGuard guide consumes protected paths and public
creator/review/resource JSON through the existing native pairing and
authority commands. It never forwards a private handoff centrally.
Other advanced operations, including diagnosis/repair and transition
plans, remain available through exact selected typed documents. The
header reports the last observed local API request outcome, not a
continuously monitored connection. Read actual status, receipts and
native discovery rather than infer effects.
Logs use the selected native service's journal; ordinary recovery uses
the same local recovery commands and prerequisites.

This is an administrator-assisted workflow, not a standalone unattended
installer or installed-system qualification. A configuration publication
and observed prerequisites are not service readiness. Prepare existing account/grants, writable runtime paths and selected
trust under the local administrator. Use the APT preparation guide where
applicable, or the native package manager on other distributions; do not
replace a compatible installed dependency. Actual privileged package
application and installed readiness still require field acceptance. Review
the eventual selected service account's installation preview separately.
Delegated API/MCP activation remains the independently selected Controller
configuration.

## Fresh Controller host setup

For a fresh, explicitly selected Linux systemd installation, obtain an
independently accepted exact executable from the approved release or
private candidate distribution first. From the directory containing that
verified executable, run as the local administrator:

```sh
./nodrix setup controller -version RELEASE -sha256 ACCEPTED_SHA256 -ip SERVER_IP
```

Replace the placeholders with the selected actual release, independently
accepted digest and local server address. Do not calculate the expected
digest solely from unknown downloaded bytes. This is the local-file entry point also used by the release-bound
Controller launcher described below. No Go compiler is required on the target.

At the interactive Preview bootstrap domain prompt, press Enter to use
direct IP access. For a domain, enter a dotted DNS name such as
`panel.example.org` without a scheme, port or path. Use the ASCII form
for internationalized names in the shell. Correct invalid input at this
prompt before choosing a port or agreeing to CA terms. Local syntax checks
cannot establish DNS routing, certificate eligibility or public reachability.

The ordinary default creates a dedicated unprivileged
`nodrix-controller` service account, a protected setup intent, a marked
dedicated local PostgreSQL role/database using Unix-socket authentication,
and the same existing immutable executable store, Controller trust/config,
IP-SAN dashboard certificate, owner, default SSH onboarding catalog/profile,
and native systemd ownership/activation contracts. The default dashboard
is HTTPS on port 7788, the Agent management listener is on 7790.
In Preview 6, interactive native setup prompts for the
initial Owner name (Enter selects the default) and a password (Enter
generates one). Custom password entry is not echoed and requires
confirmation. The secret is retained in the existing protected setup
intent directory, never in its JSON, a command argument or a log.
When the verified installation completes, the private controlling
terminal can display the initial credential only if it still matches
the current Owner and password hash. Take care when recording a terminal
session. A changed or removed credential is not reset or reconstructed.
Retrying the same retained setup reuses omitted Owner/password-file
choices; an explicitly different selection still requires reconciliation.
In Preview 6, fresh/unpublished setup
checks the selected machine and dashboard TCP binds together before
creating installation state, and validates an explicit certificate/key
before provisioning the database. These are observations, not port
reservations; the actual native bind still determines activation.
An interactive bind/certificate selection failure offers a dashboard
method/port retry or cancellation. An incomplete retained setup can
correct browser endpoint/certificate selections before panel/native
publication without replacing its machine identity, database or initial
credential. If a panel configuration or native publication already
exists, preserve it and use the explicit configuration/recovery path.
Do not stop an unrelated listener to install NODRIX.
The existing-certificate path can consume certificates obtained using
an external DNS-01 client; that client owns issuance and automatic
renewal, including safe access to the renewed matching pair for the
Controller account. NODRIX's native automatic TLS remains TLS-ALPN-01
on public TCP 443, independent of the selected local forwarded bind.
Use `-non-interactive`, or `-json`, for automation without prompts or
credential display. The existing explicit `-owner` and `-password-file`
options remain available. Use the matching Preview 6 launcher and native executable for these prompts.
The short result identifies the selected dashboard endpoint, public
certificate and root-only initial password file. Retrieve the public
certificate over the independently authenticated administrative channel
and establish trust before opening the dashboard; self-signed trust is
not a public browser CA. The generated password file can be removed
after the operator has securely saved or changed the initial password.
Use `-json` for the full structured receipt. The result distinguishes
actual service readiness and direct local verified HTTPS from an
locally verified dashboard HTTP backend behind an unverified external
HTTPS ingress, or a TCP-only observation for a separately configured
non-loopback remote ingress. A same-host backend must answer the actual
login endpoint with the selected public Host; an open socket alone is
not sufficient evidence. No external reachability is inferred.

Use `-help` for the actual options. `-listen`, `-panel-listen`,
`-controller-url` and `-panel-url` select different local/public
endpoints. An existing service-readable certificate pair is selectable
with `-panel-cert` and `-panel-key`; a selected domain URL without a
pair uses existing same-host HTTPS ingress. The command does not create
or modify that ingress or prove its external reachability. The existing
panel configuration and native certificate/ACME workflow remain available
for explicit later changes. In Preview 2 and later compatible releases,
`setup controller -ip SERVER_IP -acme-domain DOMAIN -accept-acme-terms`
also selects native automatic TLS at first installation; its default local
listener is :443. Both native listeners respect the host's current
unprivileged-port boundary; the setup child and service receive the
low-port bind capability only when their selected listeners need it,
without changing the host sysctl. Public DNS and TLS-ALPN-01 access to port 443
must actually reach the selected listener. A selected local forwarded
port is possible; arbitrary public ports use the existing certificate or
HTTPS ingress path. The native first-install probe attempts HTTPS with the selected domain
and normal system CA trust; it reports a specific unconfirmed readiness
error if certificate issuance or the HTTPS endpoint is not ready. Local
verified HTTPS is not proof of external reachability. The repository bootstrap explicitly selects the HTTPS method before
invoking the verified Preview 6 launcher: automatic TLS is the
recommended default on public port 443 (CA consent remains explicit),
existing ingress uses an already configured same-host reverse proxy,
and existing certificate/key uses direct native HTTPS on the selected
port. The latter two are independently selectable; no proxy is created
or public reachability inferred. The main bootstrap is pinned to the verified
Preview 6 launcher.
Saved SSH credentials are opt-in
(`-save-ssh-credentials`); no SSH password/key is required to set up
the Controller. Agent artifacts in the generated default profile are
the selected same-platform executable; use a separately verified
profile for another architecture.

When updating a Controller, check which Agent version the installation
profile selects for new enrollments. The profile pins an artifact
independently of the running Controller and enrolled Agents. Verify its
source, byte count and SHA-256 against the intended build. For offline
installation, also compare the executable in the downloaded bundle
with that build. Preserve deliberately selected versions and any
material needed for outstanding invitations.

Compatible local PostgreSQL is reused. If its administrator account is
absent on an APT host, the command can request ordinary native PostgreSQL
installation, inspecting the transaction and preserving existing
packages. `-no-package-install` selects existing dependencies only;
`-pg-socket` and `-pg-port` select an existing local cluster, while
`-dsn-file` selects a protected existing dedicated database connection.
Native peer authentication is required for the automatic local
database path; custom authentication or other package managers use the
explicit native prerequisite and existing database workflow. Automatic
missing-package acquisition passed representative installed Debian 13
qualification at the earlier 726502a candidate; see the exact evidence
in [R1 #69](https://github.com/AChWorks/nodrix/issues/69). This does not
qualify every platform or repeat the full installed run for each release.

An identical retry reuses the selected epoch, config, certificate,
catalog, owner settings and native activation receipt, without a second
restart when the current process is still ready. A historical verified
receipt is not enough: current process, local readiness and native
enablement are observed again. A conflicting selection or occupied
foreign installation is reported instead of replacing it. If the
selected Controller is stopped after installation, use its existing
native lifecycle to start/recover it; setup does not implicitly reapply
an uncertain effect. The root-only setup intent and retained native
installation plan identify the failed stage for reconciliation.
Use the ordinary configuration/update/recovery workflows for an existing
installation rather than changing first-install arguments to overwrite it.

The private real-PostgreSQL/process qualification is
`python3 -B validation/stage-b/controller-setup.py`. Actual native
systemd installed evidence, publication and retrieval qualification,
independent Agent join and remaining field acceptance gates are in [R1 #69](https://github.com/AChWorks/nodrix/issues/69) and its
implementation PR.

### Release-bound Controller launcher

For the ordinary interactive Preview first installation, see
[README Getting started](../README.md#getting-started). The trusted
repository bootstrap selects the explicitly pinned published Preview
launcher by SHA-256, discovers the local IP from SSH/route/interface evidence,
asks for an optional domain and public port, and only asks for an IP when
no unambiguous local address is available. Local discovery is not proof of
external NAT reachability. The pinned Preview supports native automatic domain TLS on public port 443
with the selected CA consent, or existing same-host HTTPS ingress. It leaves
existing ingress unchanged and delegates setup to the verified launcher below. It does not select a
different release implicitly. An operator can pass native flags for
unattended setup or download and verify the launcher independently.
The repository script itself must come from a trusted source; it is not
a self-authenticating trust mechanism. Refresh its version/digest only
after verifying the corresponding published Preview. Promote the automatic
domain flag only after verifying that release's native setup options and
its supported first-install path. Include the pin, capability and README
reconciliation in the publication readback; the prior pin remains usable
until then. There is no Stable bootstrap until a Stable release is actually
available.


The Linux release candidate includes platform-specific
`install-controller-linux-ARCH.sh` and `install-agent-linux-ARCH.sh`
alongside its executable. Both use one tracked template with their fixed
local setup role and the exact candidate version, platform asset, byte
count and SHA-256. Both are covered by the same independently accepted
release checksums. Obtain and verify the selected launcher itself from
an accepted release before executing it; a digest
embedded in an unverified script does not establish publisher trust.

For example, with an accepted Linux amd64 launcher already present,
run as the local administrator (replace `SERVER_IP`):

```sh
sh ./install-controller-linux-amd64.sh -ip SERVER_IP
```

If the matching executable is next to the launcher, it is used directly;
otherwise the launcher selects the exact versioned official HTTPS asset
URL. Select the accepted mirror asset URL or a verified local executable
explicitly with `--artifact FILE_OR_HTTPS_URL` before native setup
options. The launcher checks both selected length and SHA-256 before
executing only the selected local setup entry point. It does not
fetch a mutable script, resolve a new version, disable TLS verification,
or switch to another source after a mismatch. No mirror, network access
or curl is required when the selected artifact is local. An HTTPS source
requires curl and the normal trusted CA configuration. The POSIX shell
launcher uses native core utilities and a private invocation directory;
choose an administrator-controlled executable scratch filesystem via
`TMPDIR` if the default scratch location is mounted noexec. Ordinary
completion/failure removes only the launcher's temporary copy; the
native installer retains its own recovery intent. Use `--help` for
launcher usage or `-- -help` to inspect the verified executable's
native options.

Both generated assets and actual local/HTTPS transfer, mismatched bytes,
TLS failure, native exit status and cleanup are tested by the packaging
suite. A candidate manifest records prepublication build intent; actual
availability is established by the selected [GitHub release](https://github.com/AChWorks/nodrix/releases).
Official/mirror retrieval and clean-host installation are separate
acceptance evidence. The first Preview is public, not access-restricted.

## Private evaluation: installation walkthrough

Use an exact, independently accepted Preview binary and matching source/unit
templates from [candidate preparation](#private-release-candidate-preparation).
This administrator-assisted workflow is also available in the local
interactive console. For a fresh installation, see the [Controller
launcher](#release-bound-controller-launcher) or [Agent installation
and enrollment](#local-agent-host-installation). It does not assume an empty host or authorize a new
account, package, trust root, network listener or service replacement.
Actual private systemd installation, compatible rollback/re-upgrade and
manual enrollment have been exercised on Debian 13 amd64; consult the
[qualification boundary](#r1-engine-and-platform-qualification-boundary)
before selecting another environment.

Before preparing a unit, verify the accepted candidate identity (for the
complete candidate directory, run `sha256sum -c SHA256SUMS` there).
An existing compatible service uses the selected update/adoption workflow,
not a new installation. When the official origin is unreachable, retain
the independently accepted exact release identity and use configured
trusted reachable mirrors or verified local files. The selected local
file fallback has been exercised with a deliberately unavailable origin;
this is not evidence of live mirror reachability. Use the local
`release-acquire` / `release-install` and prerequisite guidance in
[deployment preparation](#local-deployment-preparation-and-activation-r1-development-contract).
Acquisition of an already verified local executable does not require a
reachable artifact origin or a full air-gap package. Prepare actual missing
dependencies separately. Inspect the selected executable's native ABI when
choosing a host: platform/architecture or an ELF header alone does not
establish loader/library compatibility. For an accepted dynamically linked
Linux artifact, a read-only `readelf -l`, `readelf -d` and
`readelf --version-info` inspection (where available) can identify the
interpreter, required shared libraries and versioned symbols. Confirm the
target's actual compatible loader/libraries and executable readiness; use
a compatible artifact if needed rather than replacing the host's shared
runtime. A static artifact has different requirements. The qualified Debian
13 amd64 reference is not a mandatory distribution/ABI version. Installing
a released executable does not require a Go compiler or build toolchain.

1. Select a Controller host first, then each Agent host independently. Retain
   the accepted artifact byte count and SHA-256; verify the received bytes
   against that identity. Reuse compatible installed prerequisites. Controller
   needs its selected PostgreSQL database, epoch, TLS identity/trust, local
   owner/socket and listener configuration. Agent needs its selected node,
   epoch, durable journal and local socket/grants; choose local-only operation
   or the matching Controller TLS/enrollment configuration. Engine binaries
   and native prerequisites are needed only for selected capabilities. Preserve
   existing compatible configurations and journal identities. For a new
   enrolled node use the [identity preparation](#prepare-a-new-node-identity-localindependent-issuer)
   and enrollment procedures below. Keep the credentials and configuration
   under the actual selected local service account's protected storage.
2. If using Web management, prepare the optional
   [panel configuration](RECOVERY.md#optional-management-panel) before activation.
   The packaged units under `packaging/systemd/` are reference fragments.
   Review the exact unit source, execution account, configuration and stable
   version-store selector together. Include the selected panel flag in both
   the Controller fragment and the exact activation Arguments when applicable.
   Do not adopt, overwrite or restart an unrelated existing service.
3. Prepare the protected local installation plan using the schema in
   [local native unit lifecycle](#local-native-unit-lifecycle-private-machine-contract).
   For example, the shape below selects one new Agent, a local accepted
   executable, and the packaged store layout. Replace every placeholder,
   including the numeric byte counts and actual service UID/GID, with observed
   values. The example is not a ready-to-run configuration or a grant.
   An installed artifact's independently accepted identity and the identity
   of the reviewed unit source are separate inputs.

   ```json
   {
     "store": "/usr/local/libexec/nodrix",
     "unit": {
       "fragment": {
         "role": "agent",
         "path": "/etc/systemd/system/nodrix-agent.service",
         "identity": {"bytes": 0, "sha256": "REVIEWED_UNIT_SHA256"}
       }
     },
     "unit_source": "/absolute/private/reviewed/nodrix-agent.service",
     "artifact": {"bytes": 0, "sha256": "ACCEPTED_BINARY_SHA256"},
     "source": "/absolute/private/accepted/nodrix",
     "activation": {
       "operation": "chosen-first-install-id",
       "binding": {
         "Role": "agent",
         "Unit": "nodrix-agent.service",
         "Config": "/etc/nodrix/agent.json",
         "UID": 0,
         "GID": 0
       }
     },
     "retain_worker_plan": true
   }
   ```

   For the packaged Agent, the selected UID is root and GID is the observed
   nodrix-local group; the Controller normally has its own unprivileged UID
   and GID. Select the actual existing account. A Controller plan changes
   the role, unit, configuration and account together. For restricted-origin
   acquisition select the accepted release and ordered local/mirror/origin
   sources instead of the local artifact input. A version change requires the
   existing update preparation, not first-install semantics.
4. From the authorized local account, invoke the selected candidate executable:

   ```sh
   nodrix deployment-local -plan "$INSTALL_PLAN" -action install-preview
   ```

   Review the artifact and configuration identities, native occupancy,
   prerequisites and selected-account observations. Missing, inaccessible
   and unknown are different findings. Resolve actual required prerequisites
   through the local administrator and existing native installation path;
   preview creates no grant, install or activation. If accepting the exact
   plan, the following step may acquire/store the selected artifact, publish
   the selected unit and reload the native manager, but does not start it:

   ```sh
   nodrix deployment-local -plan "$INSTALL_PLAN" -action install-prepare
   nodrix deployment-worker -store "$STORE" -prepared "$OPERATION"
   ```

   Preserve the output, including the retained plan path and worker bytes/
   digest. If preparation fails, inspect its partial result and native
   occupancy; do not assume it left no changes. Use the same operation and
   accepted identities when reconciling retained preparation.
5. For an enrolled Agent, register its actual certificate/join digests with
   the selected Controller before activation, using the [manual enrollment](#manual-enrollment-of-a-new-or-existing-local-only-agent)
   workflow or the approved profile-based [Add node](#controller-panel-add-node).
   A local-only Agent does not require registration. When deliberately
   activating the selected prepared service under existing local authority,
   use the retained plan path, exact worker digest and byte count:

   ```sh
   nodrix deployment-worker -plan "$WORKER_PLAN" -schedule \
     -worker-sha256 "$WORKER_SHA256" -worker-bytes "$WORKER_BYTES"
   nodrix deployment-worker -store "$STORE" -status "$OPERATION"
   ```

   A manager submission or retained plan is not a verified activation.
   Inspect the durable operation phase, actual process identity and readiness;
   use the existing status/reconciliation path after uncertain submission.
   Verify Controller access, Agent authenticated contact (if selected) and
   representative native operations separately. Unit enablement is a
   separate explicit native lifecycle decision. Preserve recovery material
   and the prior executable/configuration for compatible rollback or
   roll-forward. Use the existing stop/disable/detach/remove operations only
   on the exact selected owned unit; they are not a host-wide cleanup.

Use the [operational log guidance](#operational-logs-and-native-retention)
for failures and the [recovery procedures](RECOVERY.md) before migration or
restoration. The representative installed acceptance is tracked in
[R1](https://github.com/AChWorks/nodrix/issues/69); additional physical-host
and external qualification follows the later-release allocation in ROADMAP.

### Prepare initial dashboard IP access

On a newly prepared Controller, the existing local `panel init` command
can generate the dashboard's independent IP-SAN TLS certificate with
`-initial-ip SERVER_IP`. Omit `-listen` to bind on port 7788; select an
explicit listener/port as needed. An explicitly selected HTTPS public
origin for the same IP (for example with an externally mapped port) is
preserved. Use the existing `-state`, `-catalog`, `-config`, owner and
password options. The installer must run under the selected service
identity with a suitable protected parent. This prepares configuration,
not an installed Controller service or proof of external reachability.

The command returns the HTTPS origin, public certificate path and its
canonical PEM SHA-256 generation identity. Retrieve only the public
certificate through authenticated local/SSH access and establish trust
in that exact certificate on the operator's client before signing in.
The self-signed certificate is not publicly trusted by default; client
trust configuration depends on the OS/browser. Do not bypass certificate
warnings. A selected publicly trusted certificate, direct ACME or
existing trusted HTTPS ingress remains available through the ordinary
panel configuration path. The initial TLS store reuses its exact
published generation after an interrupted setup or listener conflict;
existing owner settings and trust material are not replaced on rerun.
An explicit certificate change is a separate selected configuration
operation. No public CA, domain, or change to the machine mTLS identity
is needed for the initial IP method.

## Local Agent host installation

Use the matching independently verified release launcher, on the Agent host,
as the local administrator. For example, for Linux amd64:

```sh
sh ./install-agent-linux-amd64.sh
sh ./install-agent-linux-amd64.sh -- -lang fa
```

When no explicit operation is selected and the default configuration is
missing, an interactive terminal presents the guided setup. Choose Install
& Join with the Controller invitation (hidden terminal input), prepare or
finish using the Controller's downloaded documents, install a local-only
Agent, prepare or finish an identity with an external issuer, or select an
existing configuration. An incomplete generated identity presents recovery
choices rather than implicitly activating it. Cancel before confirmation
to leave the selected identity and native services unchanged. The same
launcher and native setup consumer are used by every installation path.
All ordinary noninteractive commands remain available; use explicit
arguments (or `-non-interactive` when appropriate).

### Independent local-only Agent

```sh
sh ./install-agent-linux-amd64.sh -- -mode local-only -node NODE
```

No Controller connection, certificate, invitation, or hand-authored
configuration is required. The ordinary runtime defaults include managed
engine provisioning. Local installation does not itself install engines.
An independent epoch is generated once and retained across retries.
If the operator intends subsequent enrollment into a known Controller,
select that Controller's actual epoch with `-epoch EPOCH` from the outset.
Independent epochs cannot be silently exchanged. To connect an already
installed local-only Agent without reinstalling, use the guided
same-epoch transition below. Independent epochs and recovered writer
bindings still require their existing recovery contracts.

### Independent enrollment with an external issuer

If an invitation or selected Controller profile is available, prefer that
ordinary path. Otherwise obtain the actual Controller machine HTTPS
authority, its exact epoch and independently trusted public server and
client CA files. A URL alone does not establish trust or grant admission.

```sh
sh ./install-agent-linux-amd64.sh -- -mode external-issuer \
  -node NODE -epoch EPOCH -controller-url https://controller.example:7790 \
  -server-ca /absolute/server-ca.pem -client-ca /absolute/client-ca.pem \
  > request.pem
```

The Agent prepares and retains its own private key, join secret, selected
configuration and public request. Only the public CSR is emitted in PEM
format; `-json` selects the existing typed request document instead.
No service is activated and no Controller registration is performed in
this step. The optional `-server-name` and `-management-dial-address`
select the canonical TLS name and authorized management TCP destination
respectively; a dial route never substitutes for TLS identity.
Send the public CSR (never the key or join secret) to the selected issuer.
The same selection can be retried without regenerating the identity;
the verified executable's `enrollment request -directory DIRECTORY -pem`
also recovers the retained public CSR directly.

After obtaining the issued public client certificate, complete setup:

```sh
sh ./install-agent-linux-amd64.sh -- -finish-certificate /absolute/client.pem
```

This validates the issued certificate against the retained identity and
client trust, then uses the ordinary native installation path and emits
the exact digest-only registration document. The default deadline is
absent; `-expires-at RFC3339` selects a finite registration deadline.
Reuse that exact selection on retry. The native service can operate
locally while Controller admission/contact is pending. Paste the document
into **Add node / Connect existing Agent** on the authorized Controller
and check the actual Node state and authenticated session. Local receipt
states distinguish native readiness, unverified admission, and unverified
Controller contact. Existing managed Agents can export registration
without reinstallation, as described below.

### Existing prepared configurations and recovery

Use the independently accepted native executable or the release launcher:

```sh
nodrix setup agent -version "$VERSION" -sha256 "$SHA256"
sh ./install-agent-linux-amd64.sh -- -config /absolute/prepared/agent.json
```

The default configuration is
`/var/lib/nodrix-agent-identity/agent.json`, the same identity used by
SSH-assisted first installation. An explicit `-config` selects an
existing configuration; standalone identity generation uses an intended
protected directory's `agent.json`. For an already selected complete
default configuration, the omitted-choice invocation reconciles the
existing native installation. It does not independently enroll a Node.

The launcher uses the same exact-release acquisition and verification
described in [Release-bound Controller launcher](#release-bound-controller-launcher).
For Install with command and Manual / Offline, use the selected enrollment
options described in [Add node](#controller-panel-add-node). Private
candidates require the matching adjacent verified binary or an explicit
verified local artifact source.

The command reuses the shipped native unit, protected immutable version
store, exact installation and activation record, current process readback
and boot enablement; it does not create another service manager or adopt
an unrelated service. Use the existing native update or recovery workflow
for a changed selected version or identity. A matching retry reconciles
the existing installation; preserve the selected configuration and journal.
`-json` emits the structured local receipt. Local installation readiness
is distinct from actual authenticated Controller contact and native
application effects.

## Manual enrollment of a new or existing local-only Agent

Select the intended node identity and Controller epoch, an independently
provisioned client certificate trusted by that Controller, and the trusted
Controller TLS material. Keep the client private key on the Agent. For an
existing local-only Agent, preserve its actual node, epoch, journal, native
configuration and telemetry spool; do not create a new journal to enroll it.
A new managed Agent with a fresh Journal can also [join a recovered
Controller](RECOVERY.md#add-a-new-identity-after-recovery). The local-only
transition below has an existing Journal and is for an ordinary same-epoch
writer. To move that Journal to a recovered writer use the [independent
binding and admission procedure](RECOVERY.md#4-migrate-each-agent-independently).

### Guided transition of an existing local-only Agent

Open the Agent console and choose **Recover existing Agent / Connect an
existing local-only Agent**. This workflow applies to an existing
local-only Agent of the current product generation, not an upgrade
from a superseded Preview release. It preserves the Node and Controller
epoch, existing Journal, local configuration, telemetry spool and native
service ownership.

1. Prepare the management identity while the Agent continues operating
   locally. Select the actual Controller epoch and HTTPS machine
   authority, independent public server/client CA files and, if needed,
   the authorized primary and alternate management TCP routes.
2. Obtain the issued public client certificate from the trusted issuer.
   Finish the retained request and copy the registration document into
   **Add node / Connect existing Agent** on the intended Controller.
3. Stop only the selected Agent through its ordinary native service
   lifecycle; do not stop independent engine services. Apply the
   prepared management settings to the existing configuration, then
   start the same Agent and verify its authenticated Controller contact.

The equivalent CLI uses the same preparation and registration
consumers (replace placeholders with the selected actual values):

```sh
nodrix enrollment manage-prepare -config "$AGENT_CONFIG" -epoch "$CONTROLLER_EPOCH" -controller-url "$CONTROLLER_URL" -server-ca "$SERVER_CA" -client-ca "$CLIENT_CA"
nodrix enrollment request -directory "$AGENT_CONFIG.managed-identity" -pem
nodrix enrollment finish -directory "$AGENT_CONFIG.managed-identity" -certificate "$CLIENT_CERT"
# After registration and stopping the selected Agent:
nodrix enrollment manage-apply -config "$AGENT_CONFIG"
```

The management identity directory defaults to the selected configuration
path followed by `.managed-identity`; a custom directory can be selected
consistently. Use `-primary` and repeat `-alternate` for authorized TCP
routes, and `-server-name` for a selected TLS name override. The original
configuration bytes are retained privately in the identity directory at
`previous-local/agent.json`. Preparation and repeated request retrieval
do not alter the active configuration. Apply uses the actual stopped
journal's existing executor lock and identity; a foreign, active or
recovered writer is not silently adopted. Configuration publication is
not enrollment or authenticated contact. Exact successful apply replay
does not recreate credentials or require the used join secret.
Use ordinary local route recovery for subsequent dial-target edits.

### Manual configuration and existing registration

Prepare the one-use join credential in a private file on the intended Agent
(or transfer it through an independently trusted private channel). For
example, for a newly selected, unused absolute path:

```sh
(umask 077; set -C; openssl rand -hex 32 > "$JOIN_FILE")
openssl x509 -in "$CLIENT_CERT" -outform DER | sha256sum
tr -d '\n' < "$JOIN_FILE" | sha256sum
```

The hashes are the certificate and trimmed secret digests, respectively.
The example creates a single hex line; for another credential format use
the exact whitespace-trimmed value read by the Agent. The private
`deployment-local -action enrollment-prepare -plan PATH` action can
instead produce the exact ordinary registration document from an already
selected Agent configuration. Its protected local plan selects
`binding` with Role=agent, Config, UID and GID (the local service account),
and optional `registration_expires_at` in RFC3339 format
(omit for no deadline in R1). A version store, running
Agent, active Controller connection and existing journal are not needed.
It loads the same configured TLS pair and CA and the same trimmed join
credential as the Agent runtime, checks the existing join condition,
and emits only the Node ID, certificate and join digests, and optional expiry. It neither creates
credentials nor sends a registration, changes a file, opens the journal
or establishes Controller trust; the actual Controller owns expiry and
admission. Use a previously selected proposed configuration for offline
enrollment; retain the existing journal/identity on adoption. Only the
digests, node ID and optional enrollment deadline are needed for
registration. A new R1 selection defaults to no enrollment deadline;
select a future RFC3339 timestamp for a finite deadline. Previously
selected finite records are never extended. Certificate validity is
independent; an expired certificate cannot authenticate merely because
enrollment has no deadline. Prepare the exact JSON document (the following is a shape
with placeholders, not live values):

```json
{
  "node": "selected-node",
  "certificate_sha256": "CERTIFICATE_SHA256",
  "join_sha256": "JOIN_SHA256"
}
```

For the ordinary existing-Agent workflow in R1, use the same preparation
without a plan on the Agent host:

```sh
nodrix enrollment export
```

The optional `-config`, `-uid`, `-gid`, `-epoch` and
`-expires-at` arguments select the existing protected configuration,
service identity and actual finite deadline if required. The command
emits only the typed non-secret registration document, without modifying
identity, journal, service or Controller. Paste that document in
**Add node / Connect existing Agent**; the manual digest form remains
available. If the selected join material is unavailable, inspect the
actual existing identity/admission state rather than generating another
identity or silently extending a previously selected finite deadline.

### Recover an existing prepared identity

If the invitation or the issuance result is lost, open the original
command/SSH installation receipt and expand **Recover prepared identity**.
Use its copy-ready public request command and upload the resulting
request.json; the exact retained response can be downloaded again.
The local commands reuse the existing prepared identity and issuer result:

```sh
nodrix enrollment request -directory "$IDENTITY_DIRECTORY" > request.json
nodrix enrollment finish -directory "$IDENTITY_DIRECTORY" -response "$RESPONSE_JSON"
```

The receipt also provides the retained public profile and, when the
selected Controller-local release is available, its verified ZIP bundle
for preparation or local executable recovery without release-network
access. The copy-ready local commands verify the archive members and use
the same selection, never an unverified fallback. If nodrix is not
installed yet, the local finish command runs only identity finalization;
it does not call the installation phase. Finalization is not installation or
re-enrollment, and a revoked/expired/conflicting registration is not
reactivated or extended. Cancellation retires the invitation independently
of an existing admission. If the Node is already enrolled, normal
certificate-authenticated reconnection does not need the original
invitation or the consumed join material. Do not run installation again
just to change a route.

On the Controller, using its existing authorized owner socket:

```sh
nodrix ops -socket "$CONTROLLER_SOCKET" register < "$REGISTRATION"
nodrix ops -socket "$CONTROLLER_SOCKET" -node "$NODE" node
```

Registration is not authenticated contact. If the response is lost,
resubmit the identical registration while its chosen expiry (if any) is valid.
The Controller preserves the existing row even if the node has since
enrolled; a different identity, digest, expiry or revoked record is a
conflict, not implicit renewal, replacement or reactivation.

Select the Agent's actual configuration with its existing local settings
and the intended `controller_url`, `tls` certificate/key/CA, `join_file`,
request timeout, poll interval and parallelism. Start a new Agent or
restart only the selected existing Agent using its ordinary service
manager. Read the same Controller inventory to distinguish registration
from enrollment and authenticated contact. Verify independent native
effects and traffic separately. An enrolled Agent reconnects through its
certificate; the join credential is one-use, not a permanent session
credential. Verify enrollment before disposing of the used secret according
to the local credential-management procedure. Preserve the original journal
and queued publications across disconnected operation and reconnection.

## Guided Controller and Agent updates

This section applies to builds with guided updates. The public Preview 6
remains a fresh install. Never start a newer Preview on an older database
or Journal. Use compatible same-generation builds for an in-place test.
Packaging records the exact release version, channel, platform, byte count,
digest and update generation. Change the generation before shipping an
incompatible stored format, reader, activation or rollback contract.

### Check and choose a release

Open **Settings → Updates** as the Controller Owner. Check the source,
channel, last check time, running version, compatibility and release notes.
GitHub is the initial source. Ordinary installations check automatically
once a day while running. Use the settings on this page to change the source
or channel, switch automatic checks off or refresh now. Local directories
are checked manually. A failed refresh can retain the last observed target
for context. Refresh successfully before approving an update. Checking a
release never starts installation.

On a Controller host as the local administrator, these commands use the
same settings and operation history as the panel.

```sh
nodrix update -check
nodrix update
```

Pass `-lang fa` for Persian. To select and check a trusted source without
installing, run `nodrix update -source github -channel stable -check` or
choose the selected profile and channel in the panel. If the release has
no matching platform asset, compatibility declaration or accepted digest,
resolve that condition first. Published Previews require fresh installs.
Do not infer compatibility from a higher version number.

### Controller operation

Review the exact target, backup location and brief interruption. Confirm
once. Keep the operation ID. The local systemd socket starts a worker
outside the running Controller. It checks the source again, verifies the
bytes, captures a database backup under
`/var/lib/nodrix-controller/backups` and switches the selected executable.
It checks the actual process, database readiness and local panel sign-in
endpoint. Verify external ingress separately when using a reverse proxy.
Agent and tunnel-engine versions stay unchanged.

The browser follows the same operation after reconnect or sign-in. Reopen
it in history if interrupted. The local administrator can also inspect the
operation when the panel is unavailable.

```sh
nodrix update -status "$OPERATION"
nodrix update -resume "$OPERATION"
```

Use `-resume` only for an interrupted attempt. It reconciles the recorded
request. A failed health check can automatically switch back to the
verified predecessor if it still accepts the current state. A verified
rollback is a failed update. The worker never replaces live data with an
older backup. For an unresolved recovery, preserve both executables, the
operation IDs and backup. Inspect `systemctl status nodrix-controller`
and `journalctl -u 'nodrix-update@*'` on the host. Resolve the reported
configuration, service or compatibility condition before reconciling the
same operation. Use the [explicit local procedure](#local-deployment-preparation-and-activation-r1-development-contract)
if the worker cannot start. New ordinary installations enable
`nodrix-update.socket`. To enable it on an existing compatible ordinary
Controller run `nodrix update -enable` locally with the installed build.

### Agent selection and recovery

New and existing compatible ordinary Agents advertise locally accepted
source names on authenticated contact. GitHub needs no additional setup.
For a trusted offline directory or HTTPS mirror, register the same name
on the Controller and participating Agents once, each with its own path
or URL. For example, choose one of these local administrator commands.

```sh
nodrix update -add-source site -directory /srv/nodrix/release
nodrix update -add-source site -mirror https://mirror.example.org/nodrix/release
```

Serve or place the release's own `candidate.json` and matching
`nodrix-linux-amd64` together. Keep local files and parent directories
under trusted ownership. Repository metadata and digest matching protect
against changed bytes. Select the publisher or mirror independently.
A protected custom `.remote-update.json` remains authoritative on its
Agent. Neither the browser nor the Controller supplies that host's local
path, credentials or command. Use the [advanced per-node workflow](#explicit-single-node-remote-update)
for existing custom bindings and older peers without guided support.

Choose one Agent, checked rows, a group, or all eligible Agents.
Review the actual IDs, versions, exclusions and any selected IDs outside
the current filter. Confirm the batch size. The reviewed membership is
fixed. The Controller rechecks authority and eligibility before dispatch,
starts one Agent, waits for its activation and matching authenticated
contact, then admits bounded batches. Each Agent makes its own local
backup and keeps its identity, configuration and engine versions.

Pause or stop affects queued members. An in-flight operation may still
complete. Review the per-node reason on failure. Reconcile uncertain
results by their original operation IDs. Use the per-node details for
local recovery when the Agent cannot reconnect. An activation receipt
alone cannot verify an update or a rollback. After correcting the cause,
choose **Retry and continue** to retry the affected IDs first and then
continue automatically on success. Choose **Continue without failed
Agents** to skip them. With no remaining queue, retry only the affected
Agents. Verified nodes are never submitted again. A changed target needs a new
review.

## Explicit single-node Remote Update

This section describes the shipped Preview. [Guided Controller and group
Agent updates](https://github.com/AChWorks/nodrix/issues/139) are R1 work.
Use [fresh installations](../README.md#getting-started) for existing
Previews. These commands do not provide cross-Preview migration.

Use the Controller owner commands `agent-update` and
`agent-update-status` below or the granted machine operations
`agent_update` and `agent_update_status`. For a manually selected Controller update or rollback,
use the [local deployment procedure](#local-deployment-preparation-and-activation-r1-development-contract).

The owner can also use **Settings → Updates** to compare the running
Controller executable with each Agent's last authenticated observation.
Open the advanced node details, enter the exact target and local source name, review the
impact and confirm. The same request ID follows the operation through
activation and reconnect. A runtime observation cannot establish that a
source is installed on that Agent. If the result is unclear, look up the
same ID first.

The Controller owner selects one operation ID, enrolled node, release, platform,
exact accepted artifact identity (byte count and SHA-256), and a locally named
source. The Agent admits only its own explicitly selected native service; the
Controller cannot supply commands, executable paths, unit names, URLs, credentials,
configuration, backup paths or worker plans. The existing local S2 and independent
deployment-worker paths perform acquisition, preparation, backup and activation.

The Agent's trusted local owner configures a protected regular companion file
at the absolute active Agent configuration path plus `.remote-update.json`.
This does not change the strict Agent configuration schema, and legacy Agents
can continue to use their original configuration. The companion uses these
existing local deployment input types:

- `store`: absolute existing VersionStore with the verified selected Agent.
- `binding`: exact SystemdBinding (Role=agent, Unit, Config, EffectiveUnit,
  UID, GID, optional Systemctl/Busctl and Arguments). The actual running
  invocation, main process, account, configuration and selected executable
  must agree. Use the locally admitted unit and observed effective-unit identity,
  not a remotely discovered service.
- `preparation`: ApplicationPreparation, including protected
  `backup_directory` for changes of executable and optional readiness budget.
- `owned_unit`: optional existing NativeUnitPlan binding adopted/owned unit
  identity and ownership generation.
- `sources`: map of local names to either an exact `release` (ReleaseExecutable)
  and ordered `sources` (ArtifactSource Kind/Locator), or a `release_install`
  (ReleaseInstallPlan) using accepted metadata and acquisition sources. Optional
  `source_timeout` uses the ordinary duration syntax. The exact release identity
  must match the request. In a reusable metadata profile, a final literal
  `/{version}` selects a single escaped tag segment; fixed metadata locators
  are also supported. Metadata must agree with the independently selected
  executable identity before any acquisition. Preserve the locally chosen
  source order and existing verified-byte reuse.

Submit a JSON selection on stdin to the existing Controller owner socket:

```sh
nodrix ops -socket /absolute/controller.sock agent-update < selection.json
nodrix ops -socket /absolute/controller.sock -id selected-operation agent-update-status
```

The JSON fields are `id`, `node`, `release`, `os`, `arch`, `artifact`
(with `bytes` and `sha256`), and `source` (a local name). Keep the same
operation ID and exact selection when retrying admission; do not use a new
ID to retry an unresolved effect. The Controller binds actor, epoch and
writer generation. A pending head is not overtaken on the same node;
other nodes and ordinary management remain independent. Older Agents
without negotiated support do not receive update requests. No companion or
an unavailable local source results in explicit pre-effect rejection, not
automatic installation or privilege expansion.

A protected local worker plan and durable Agent journal admission precede
native worker submission. Lost acknowledgement, Agent restart, or a
changed companion does not repeat admission or redirect the original plan.
The status distinguishes queued, dispatched, rejected, submission_unconfirmed,
preparing, prepared, restart_requested, activated_waiting_reconnect and
verified; a pending operation from a retired writer is historical. Only a
verified durable local activation receipt plus authenticated matching running
artifact evidence completes the operation; process incarnation is recorded
separately. Merely reconnecting or running the target bytes is not success.
Same-version verification does not require a backup or forced restart.

An uncertain native invocation requires local reconciliation: inspect the
original protected store, exact plan, deployment-worker status (use the
returned `native_operation`), actual unit, selected executable and state.
Use the existing explicit local deployment-worker recovery or manual/SSH/
offline recovery as appropriate. Do not blindly resubmit.

If a native transition has been independently reconciled but cannot obtain
its verified activation/reconnect receipt, an explicit **local** owner can
retire the exact pending update without representing it as success:

1. Read `agent-update-status` on the Controller and retain the exact
   `request` object as a protected JSON file on the selected Agent. Keep
   the `native_operation` and original local plan/store for inspection.
2. Independently reconcile the actual worker and service: verify that the
   selected worker has exited, has no pending native manager job or future
   invocation, and that the native effects/backup and retained executable/
   state have been resolved. Do not run any outstanding worker plan again
   after choosing to retire the operation. Stop the selected Agent normally;
   this is an explicit maintenance action by the local owner.
3. As the owner of the configured Agent journal, run:

```sh
nodrix recovery node resolve-update -config /absolute/agent.json -request /absolute/request.json -confirm
```

An optional `-note` records a non-sensitive local reconciliation note. The
command requires the existing exclusive Agent journal lock, validates the
selected identity/writer and exact admission, and does not start/stop any
service, modify the native plan/receipt, or verify that the owner's manual
reconciliation was correct. The same local decision is observable on retry;
a changed decision does not replace the original. If a dispatched request
never reached the Agent, its exact tombstone prevents future automatic
admission. Keep the actual journal and native recovery material; do not
restore an older admission snapshot over an unresolved or retired operation.

Restart the locally selected compatible Agent. It publishes its durable
local resolution through the authenticated node channel when the Controller
negotiates support, even if running-artifact observation is unavailable.
A resolution-only poll cannot invoke the native update handler. The
Controller retains the original native report and
marks the operation `resolved_locally_unverified`, allowing subsequent
explicit selections without inventing a successful activation. Neither
remote closure without this local decision nor automatic skip/retry is
provided. Previously verified results remain immutable. Retain the exact local
resolution until the selected Controller accepts it; the admission tombstone
prevents repeated scheduling after restart. An unsupported capability
never authorizes another effect or fabricated activation. An actually
retired writer remains historical and is not a new authority.

This is structured local recovery, not a new Web operator workflow. Native
installed-service qualification is separate from the private process fixture.

## Alternate authenticated management paths

An Agent uses the existing canonical `controller_url` and TLS
configuration. Optionally set `controller_alternate_addresses` to an
ordered list of reachable TCP `host:port` destinations (IPv6 uses
brackets). For example, a node with its usual direct path and two
operator-provisioned transparent TLS forwarding paths can select:

```json
{
  "controller_url": "https://controller.example.invalid:7443",
  "controller_alternate_addresses": ["relay-a.example.invalid:17443", "[2001:db8::20]:17443"]
}
```

These are transport locators for the same logical Controller, **not**
additional Controllers or trusted TLS terminators. Keep the original
HTTPS authority, server name (including an explicitly configured
`tls.server_name`), CA/client certificate and selected writer key
unchanged. A transparent relay forwards encrypted traffic end to end. Use an external listener or a [managed relay](#managed-management-relay). Omit the list for existing direct-only behavior.

For an already prepared or installed Agent, inspect or change only its
management route selection without rewriting the original installation
configuration, certificate, identity, journal or service unit:

```sh
nodrix recovery node management-paths show
nodrix recovery node management-paths set -primary relay.example.invalid:7443 -alternate '[2001:db8::20]:17443'
nodrix recovery node management-paths inherit
nodrix recovery node management-paths activate
```

Use `-config /absolute/agent.json` for a non-default existing Agent
configuration. For direct primary, explicitly pass `-primary ''`; repeat
`-alternate` to select ordered alternatives, or omit it to select none.
`inherit` returns to the original configuration. The local installation
menu also exposes **Recover existing Agent identity / management routes**.
A save reports `saved_for_next_start`, not live connectivity. Use the
explicit `activate` action to start or restart the selected owned Agent
with the retained settings, or restart it through its normal service
manager. The command observes the currently selected executable, native
unit, effective invocation and account, and uses the existing durable
activation operation; no artifact acquisition or reinstall is involved.
For a custom installation select its actual `-config`, `-store` and
`-unit-path`. Retain the operation ID printed before effects; repeat with
`-operation ID` and the same selection to reconcile an interrupted
activation. A retained uncertain restart is observed, not automatically
repeated. An explicitly requested restart of the same executable
requires a new process incarnation; `local_ready` establishes only
local authorized readiness, not Controller contact. No network probe,
reinstall or automatic service restart is required to save. The optional protected
`<agent.json>.management-paths.json` belongs with the local deployment
configuration: retain it alongside that configuration for disaster
recovery. It is not a journal, a new trust store, or a change to the
original preparation evidence. If its content is invalid or belongs to
another canonical authority, remote synchronization stays unavailable
with a diagnostic while local authority remains active; correct it with
`set` or `inherit`.

### Review address and DNS dependencies before a change

In **Nodes / selected node / Management routes**, enter the address to
review and, optionally, its proposed replacement. The review matches
exact literal host or IP references across the retained fleet, not only
the selected node. It distinguishes managed allocations, local/peer
addresses, bind/dial destinations, backend locators, TLS identity,
measurement endpoints, logical service endpoints and saved SSH locators.
Current verified native intent follows the effective authority fence.
While a resource is locally controlled, the last verified intent before
takeover and positive managed-configuration receipts uploaded at its
current local fence remain visible as historical evidence: receipt arrival
order cannot prove the current local specification, and the local owner
must inspect actual state. A takeover alone is not a configuration receipt.
After authority is returned, the effective returned/central record replaces
these local-era candidates. Queued, dispatched and uncertain central
operations and uploaded uncertain local operations are shown independently.
Pending configuration changes
retain both source and target references. Reported management paths are
qualified historical contact evidence; unresolved management changes show
both reviewed selections.

The corresponding owner-local CLI is:

```sh
nodrix ops -socket /path/to/controller.sock -node NODE -address OLD -replacement NEW address-review
```

Omit `-replacement` for a single-address review. Use `-limit` and the
returned `-cursor` for continuation. A page is a read-only database
snapshot; review again after intervening changes. The review does not
resolve DNS, infer ownership from IP equality, inspect external or
unreported configuration, or reserve any resource. Matches can be
unrelated to the selected node. No match is not evidence that a change
is safe. It does not rewrite addresses, certificates, identities or
native resources, and does not gate ordinary operations. Use the existing
exact configuration, route, service or local recovery workflows for each
selected change; reconcile uncertain effects before choosing new actions.

### Change a connected Agent from the Controller

Open **Nodes / selected node / Management routes** as the Controller owner.
The page reports the latest authenticated loaded route, not a live health
check. Select a primary TCP destination (blank means canonical direct) and
ordered alternate destinations, review the exact old and new selections,
then choose **Apply & reconnect**. A supported ordinary installation uses
its locally owned native service and currently selected executable; a
custom deployment may use its existing local maintenance companion.
The Controller does not select a unit, command, executable or config path.

This uses the durable Agent maintenance queue and independent local
deployment worker. The request retains both route selections. Before
admission and publication it checks the reviewed selection against the
loaded and separately saved settings. It changes no TLS trust, identity,
journal, workload or OS network configuration. No artifact acquisition
or mandatory direct-path probe is required. The selected service is
explicitly restarted; verified native activation plus authenticated
contact reporting the exact desired routes is needed for completion.
A disconnected Agent or missing reply is not a confirmed failure.
Cancel an exact queued request before dispatch. After dispatch, inspect
the retained operation rather than repeating an uncertain effect.

The page includes the previous reviewed settings and exact request JSON.
If the new routes cannot reconnect, use independent access to the selected
Agent and the local show/set/activate commands above. For an unresolved
dispatched operation, inspect the original worker and service first;
after reconciling effects, the local owner may use the existing
`nodrix recovery node resolve-update` procedure with the exact request
and stopped Agent. Reconciliation without matching evidence is not
reported as verified success. Release-update grants do not authorize
Controller-originated management route changes.


When a transport attempt fails, the next read-only session query may use
an alternate. Each route uses the existing request budget and independent
connection pool. Successful sessions must still match the node, epoch,
protocol and writer generation. An authenticated HTTP denial or mismatched
session is not bypassed by trying another route. A working path stays
selected while it works; restart with the desired configuration for
explicit reselection. Path index zero is primary; higher indices are the
configured list in order. If a join, poll or receipt response is lost, no
cross-route inline replay is performed; the next authenticated management
cycle reconciles the existing enrollment, durable jobs and outbox. A total
partition leaves local authority and the data plane independent. This is
transport failover, not Controller replacement or automatic path ranking.

Compatible Agents and Controllers additionally negotiate an optional
`agent_runtime` poll report. The Agent observes its actual kernel-selected
executable, byte length/SHA256, OS/architecture and boot/PID/start-tick
identity once per process and reports the selected management path index.
The Controller stores that report with the authenticated contact and
exposes `last_runtime` in existing node inventory/list reads only when
the reported writer and contact match. A legacy Agent, missing evidence,
revoked node or later legacy contact cannot be treated as a fresh report.
With separately negotiated `management_paths` support the same report
includes the actual loaded ordered dial selection and its unchanged
canonical authority; this permits comparison with the saved settings
without assuming that a save changed a running process. The path index
must refer to that selection. Only compare an authenticated report for
the selected Node, epoch, and process incarnation with the expected
effective routes (not merely a later timestamp). Private relay locators
in this management selection are operational inventory; no file paths,
argv, environment or credentials are reported. This is advisory evidence of an observed incarnation, not
attestation, an update receipt, a health assertion, or authorization to
restart anything. Readiness for a requested upgrade still needs its exact
durable operation, native activation and post-activation reconnect.
Hashing is skipped for older peers and an unavailable observation never
blocks ordinary management.

## Engine discovery

Open **Nodes → selected node → Engine capabilities** for recorded native
adapter checks, observed artifact identities, implemented configuration
profiles, and their exact observation reference. Management contact,
source freshness, receipt freshness, and retained-history ordering are
separate advisory assessments. A recently delivered report may describe
an old acquisition. Incomparable history does not establish a latest
report; a complete traversal is not a readiness verdict. Profiles describe
adapter implementation, not qualified behavior on the selected host/peer.
Neither discovery nor freshness changes operation admission or native
ownership.

When the selected, digest-verified STL artifact supports its public
capability contract, the same report also includes a separate optional
`stl_provider` observation: native modes, role semantics, address families,
create/ensure/pairing schemas, conditional operations and local tuning
advertisements. The Web view distinguishes it from implemented adapter
profiles. Missing observations remain unknown; an explicit false is not
converted to a missing field. Older reports and compatible engines without
this optional contract remain usable. This is a typed read-only projection
of `stl link capabilities --json`, not an additional native prerequisite
check, an effect admission rule, or proof of traffic and lifecycle support.
No credential contents or peer runtime state are requested by this discovery.
The optional network observation describes local interface addresses,
non-default IPv4 routes and listening/bound endpoint claims, with separate
observed, partial or unknown states. It is collected in the same capability
report and does not imply peer reachability. Newly generated ordinary
installation profiles enable capability discovery at a configurable 10-minute
interval and node resource sampling (CPU, memory, interface counters and
filesystem capacity for `/`). The collector uses a 30-second sample delay,
30-second acquisition timeout and 4 MiB spool budget. Size retained history
for the additional samples. Node selection uses the serial acquisition
sequence within one collector series and requires causal evidence across
restarts. Existing installations and custom/retained profiles
are not rewritten or automatically enabled.


On the final verified ensure of a new connection, the Controller attempts
one read-only lifecycle inspection per created native member under the
current creator authority. Reused dependencies are excluded. These jobs
appear in operation history. A missing grant, interruption after commit or
changed selection can leave lifecycle unknown. Inspect the current members
manually in that case. Verified running does not establish payload delivery.

Enable the optional Agent telemetry source by adding
`"engine_capabilities": {"interval": "15m"}` inside the existing
`telemetry` settings. Select an appropriate positive duration for the
deployment; artifact hashing and native inspection cost depend on the
installed engines. Discovery shares the existing SQLite spool, authenticated
publication, exact ACK, PostgreSQL history, and retention. At most one
discovery acquisition is outstanding per collector; its timeout is the
existing sample timeout. Other collection and operation paths continue
while a native read is pending. No new engine is installed or updated.
Without this setting, existing collection behavior is unchanged. Confirm
Controller advertisement of `capabilities` before enabling this source
on remotely managed Agents; an older Controller may reject this new typed
record at the FIFO head, as with other new telemetry kinds. No automatic
discard or forced upgrade is performed. Local-only discovery is also
available on the Agent socket, under the existing `inspect` grant for
`node:capabilities`; root's existing local authority is unchanged.

```sh
nodrix ops -socket /run/nodrix-controller/api.sock -node NODE capabilities
nodrix ops -socket /run/nodrix-controller/api.sock -node NODE -source-age 1h -receipt-age 30m -contact-age 5m capabilities
nodrix ops -socket /run/nodrix-agent/api.sock local-capabilities
```

The Controller endpoint is `GET /v1/nodes/{node}/capabilities`; optional
query fields `source_age`, `receipt_age`, `contact_age` accept positive Go
durations. Default read windows are 15m, 15m and 2m respectively.
A query override affects that report only. To change contact freshness for
the Controller, set `operating.contact_age_seconds` in its configuration and
restart the Controller. Omission or zero selects 120 seconds. Allow for the
Agent's `poll_interval`, work and retries. For a 160-second poll interval,
180 seconds gives 20 seconds of margin but also delays outage detection.
Exactly the configured age still counts as recent. Stale means that
contact is overdue. It does not establish a failed traffic path.
Node lists report the effective window in `contact_age_seconds`. Managed
relay selection uses the Controller window and still requires a verified,
current listener on a trusted node. Structured
duration values in the response use Go's nanosecond representation. The
Agent endpoint is `GET /v1/capabilities` on its existing local socket.
Neither endpoint creates a job. Raw native check error details are not
published; scoped check names, states and reason codes remain visible.

## Local deployment preparation and activation (R1 development contract)

The internal deployment preparation layer separates the selected component
and version, exact artifact bytes, installation path, actual running process
and application health. Preparation consumes independently selected expected
lengths/digests; it streams files into a private directory and publishes only
the complete verified selection without replacing existing paths. The same
durable directory publication and byte-verification primitives are reused by
Recovery and native engine verification. Reinspection verifies the exact
private inventory and bytes. Preparation is not activation, trusted provenance
or a new authorization mechanism. An interrupted publication with uncertain
parent durability needs reinspection rather than blind replacement.

Passive executable observation distinguishes missing and unresolved paths,
actual file identity/permissions/ELF header metadata, and the separately
selected running process's kernel start identity and executable bytes (including
an unlinked executable). These are sequential observations, not service
ownership, full host compatibility or current application health. The
implementation does not execute an unverified artifact or inspect arbitrary
process arguments, environment or credentials. A new version on disk is not
evidence that the running service has changed. A version string or different
inode alone is not proof that an existing dependency is incompatible.

An explicitly created, protected local version store holds nonsecret
verified NODRIX executables and protected local activation receipts. The version directory is keyed by the exact
SHA256, never overwritten in place, and can be reused by more than one role.
The packaged systemd units select independent stable paths:

- Controller: `/usr/local/libexec/nodrix/controller/nodrix`
- Agent and its optional boot network restoration: `/usr/local/libexec/nodrix/agent/nodrix`

The default store location is a packaging choice, not a requirement for an
operator-selected compatible installation. Local CLI selection can be
independent as well. The store is separate from configuration, credentials,
journals and engine artifacts. Changing a role selection uses an atomic
compare-and-switch against an explicitly observed predecessor, under the
cooperative lock for that role; an unexpected
entry or modified candidate is not replaced. A previous compatible artifact
remains available for explicit rollback. Selecting a version is not proof of
activation, successful process restart, reconnect, or compatible state.
A trusted administrator must coordinate concurrent out-of-band store edits
with this local operation. No garbage collection or forced upgrade is implied.
Existing installed units are not automatically adopted or migrated.

The internal release acquisition path uses a caller-selected exact release,
component, platform, expected length and SHA256 from accepted metadata or
independently selected local evidence. It reuses verified existing store
bytes before opening any source. Otherwise it tries the accepted official,
mirror and local sources in the selected order. It streams directly through
the same private verification and no-replace publication transaction; a
source failure or wrong/truncated/overlong payload may fall back to another
accepted source, while cancellation, destination failure and uncertain
publication require reconciliation rather than another blind attempt.
The result records source position, kind, observed HTTP origin/status and
safe failure stage/class, without URLs containing credentials, paths or query
parameters. The HTTP transport inherits the caller's proxy, TLS trust,
redirect and timeout policy. The selected release identity is not a claim of
publisher authentication, freshness or platform compatibility. Acquisition
does not select, activate or execute the binary.

For accepted release-by-tag metadata in the
[GitHub REST release format](https://docs.github.com/en/rest/releases/releases#get-a-release-by-tag-name),
the internal resolver selects an exact tag and caller-selected asset name,
maps its published SHA256 and byte length to the selected component/platform,
and reports release/asset IDs when present and stable, preview, draft or
unknown channel evidence. It works with an explicitly accepted HTTP(S)
metadata source or retained local copy, including a compatible mirror.
A selected asset without usable digest/length does not become a verified
selection; explicit independently selected S2 digest evidence remains
available. No release channel is inferred from the tag string alone.
The advertised download URL is not automatically contacted or logged;
the caller selects accepted artifact sources separately. Metadata selection
is not freshness, trust enrollment or installed compatibility.

Local activation now binds one operation identity to an independently
admitted Controller or Agent service, its exact selected predecessor and
verified target artifact. The caller selects compatible application state and rollback evidence.
When native recovery is selected, the operation durably records preparation
intent before taking a snapshot or requesting an explicitly selected offline
stop. It observes that the selected process stopped before offline capture,
never repeats an uncertain stop blindly, and retains the previous selector
until the selected state preparation succeeds. The role lock covers selection, activation
and reconciliation; a different role can continue independently. The
protected operation record is published before selection and restart intent
is durable before a native restart may be requested. A restart-intent
record does not establish that the manager received the request. A verified
receipt requires the selected immutable executable to be the actual
running executable, positive application-specific readiness and a
consistent process incarnation after readiness. It is historical evidence,
not a substitute for current health. Replaying an uncertain operation
observes and reconciles it without blindly repeating a restart. A durable
`prepared` record without restart intent can continue from either the
admitted predecessor selector or its already-published target, provided
the expected process (or explicitly stopped state), configuration and
retained native backup still verify. Process start ticks are scoped to
the kernel boot; historical records remain readable, but a live
predecessor without boot identity cannot establish the same incarnation. An explicit
new operation may select the observed running predecessor separately from
the on-disk selector, or restore a compatible known-good selector; no
restart is needed if the selected target is already the verified ready
process. The native application consumer binds the selected configuration identity and
backup destination to the operation. It executes the independently verified
target's existing Recovery commands, not a second snapshot format: Controller
native PostgreSQL snapshot and archive inspection, or stopped-Agent SQLite
snapshot and member verification. A compatible target reader must actually
accept the captured state. A successful snapshot does not guarantee compatibility
of future writes or automatically restore it after failure. An offline capture
failure can leave the selected service stopped with its prior selector intact;
inspect the durable operation and explicitly recover or retry as appropriate.
The preparation and activation paths do not delete previous recovery material.

The complete current Controller and Agent schemas include lifecycle
state from fresh installation. If a selected target rejects retained state,
inspect the recorded operation using
`nodrix deployment-worker -store STORE -status OPERATION_ID`. For an
offline Agent capture, verify the actual stopped state and unchanged
selector; use a fresh explicitly selected same-version activation to
resume the known-good executable (or choose another compatible build).
For an online Controller capture, the incompatible target is not selected
or restarted; verify the original process and retained database instead
of restarting it unnecessarily. Preserve both current state and any
published recovery archive. Reconcile the operation, configuration and
running identity before trying a different compatible version. Do not
edit compatibility markers or restore an older snapshot as an automatic
binary rollback. See [Recovery](RECOVERY.md#current-format-state-and-binary-recovery).

Readiness uses the existing role-local management interface with the selected
node/epoch and actual Unix socket peer PID/UID/GID. A denied request remains
denied; optional partial engine availability is not a failed Agent startup.
Local readiness is distinct from authenticated Controller reconnect and
delivery, which can be delayed by a partition. No default success callback,
new local grant, or automatic rollback is supplied. The private one-shot
deployment worker consumes a protected locally selected plan, emits the
durable result (including unresolved outcomes), and supports independent
historical operation lookup. For an explicitly selected local update plan,
the private scheduling consumer publishes the exact protected plan and
worker identity before submitting a separately named transient one-shot
service to the existing native systemd manager. The worker executable is
the verified immutable version-store member, not a mutable role selector.
The native request retains the local invoking account, literal argv and
exact plan digest; the worker rechecks the selected application/config
binding before effects. Manager admission and its job ID are not an
activation receipt. The existing activation record owns progress and
reconciliation; a lost submission response requires observation of the
exact unit and operation. A repeat selection reuses the exact plan rather
than replacing it. No remote command admission, new grant, shell,
automatic restart loop, or environment secret transfer is introduced.
Manager admission is not installed self-update or Controller reconnect
acceptance. The controlled private installed lifecycle and reconnect
evidence is linked in the [qualification boundary](#r1-engine-and-platform-qualification-boundary);
unqualified combinations and field targets remain separate.

The concrete systemd adapter binds an explicitly admitted canonical
existing unit to the exact effective unit bytes (including drop-ins),
stable role executable, selected configuration path and actual service
account. It uses available native systemctl and structured busctl evidence
to compare the complete effective ExecStart argv, not ambiguous rendered
arguments; process argv and real/effective UID/GID are compared privately
using the shared native process verifier. Unknown state, changed unit,
pending manager operation or changed process incarnation must be
reconciled before requesting the selected stop or restart. Optional supported Controller
configuration arguments are preserved and verified exactly. The activation
adapter itself does not install, enable, reload or implicitly adopt a unit.
A systemd restart
is not an atomic compare-and-restart: trusted administrators and other
service managers must coordinate out-of-band changes. Native client paths
can be selected or discovered; no fixed package version or automatic
dependency installation is introduced.

### Local native unit lifecycle (private machine contract)

#### Prepare a new Node identity (local/independent issuer)

An authorized local administrator can prepare a first-install Agent
identity without manually constructing the private key, CSR, join file,
or rewriting the selected Agent configuration. This is the local
machine workflow; existing manual/offline configuration remains valid.
Run under the intended existing Agent account, with an existing
protected parent directory. No service, OS account, grant or registration
is created by these actions.

1. On the selected Node, run
   `nodrix deployment-local -action node-identity-prepare -plan PATH`.
   The protected JSON plan selects absolute `directory` (new private
   destination), `config_template` (ordinary Agent config selecting
   node, epoch, trusted HTTPS endpoint, server trust in `tls.ca` and
   runtime settings), and `client_ca` (the independently selected
   Controller client trust bundle). Existing optional engine/settings
   fields are preserved; only TLS paths and `join_file` are rebound.
   The resulting directory contains `agent.json`, `node.key`,
   `join`, `request.json`, and the two public CA bundles. Only
   certificate blocks accepted by the native trust loader are copied;
   private or ignored PEM blocks never become Node trust material.
   The output contains the public request and its exact digest. Retain
   the original directory and request; a matching replay returns the
   same identity, not a new key or join secret. Different inputs or
   altered protected members require reconciliation.
2. Transfer only `request.json` and its independently verified digest
   to the selected trusted issuer/administrator over an authorized
   protected channel. The CSR proves key possession, not authorization
   to enroll: the administrator independently selects the Node request.
   For the optional built-in signer, run
   `nodrix deployment-local -action node-client-issue -plan PATH` with
   `directory` (new protected issuance directory),
   `controller_config`, `issuer_certificate` (public issuer chain),
   `issuer_key` (independently selected protected TLS-compatible PEM
   signing key), `request`, `request_sha256`, and `not_after`
   (explicit RFC3339 certificate expiry, second resolution).
   Execute issuance as the authorized account owning the selected
   Controller configuration and issuer files. For the standard installed
   Controller, use its actual service account (normally
   `runuser -u nodrix-controller -- nodrix deployment-local -action node-client-issue -plan PATH`
   from an authorized administrator). Prepare the request, plan and
   issuance parent directory for access by that account; do not loosen
   permissions or change ownership of the original configuration or keys.
   The Controller's public serving certificate and actual configured
   client trust are inspected, not its serving private key. The issuer
   must already be trusted for the entire selected client lifetime and
   have a different public key from the serving certificate. Only
   client-auth usage is issued; CSR-controlled extension requests are
   not copied. Neither trust roots nor issuer keys are created or
   replaced automatically. The result is the public `cert.pem` chain
   and exact receipt; same-selection replay reuses the published chain
   without needing the signer key. A manual/external issuer may instead
   sign the exported public CSR and return its trusted public chain.
   Preserve the dedicated signer separately in the approved key custody
   and recovery workflow; it is not added to the ordinary backup ZIP.
3. On the same Node, transfer the public certificate chain, then run
   `nodrix deployment-local -action node-identity-finalize -plan PATH`
   with the retained `directory`, exact `request_sha256`,
   `certificate` (absolute selected public chain file), and
   `registration_expires_at` (optional RFC3339 join expiry (omit for no deadline)).
   This verifies the retained config, key and join digest, certificate
   key/chain/client usage and validity, publishes `client/cert.pem`
   without replacing a different existing certificate, and emits the
   exact config identity and ordinary registration document. Admission,
   native install/activation and authenticated Agent contact remain
   separate. Certificate validity is standard TLS clock behavior;
   ordinary join expiry is evaluated by the Controller. Do not rotate
   or regenerate credentials to reconcile a lost result.

The generated `agent.json` is consumed by the unchanged installer.
For the existing prepared-bundle panel path, supply its exact selected
configuration bytes and optionally the finalization result JSON as
`prepared.identity_receipt`. The remote binding selects the original
Node-local config path. Transfer no Node private key, join file or
issuer key into the catalog/stage. The receipt is an explicitly selected
local input, not proof of remote execution; the normal pinned-SSH
registration observation must match it before preparation/admission.
The profile-based Add node workflow below composes these same local
operations. A locally finalized receipt remains usable offline.

#### Controller panel: Add node

Preview 6 retains four **Add node** paths: **Install with command**,
**SSH-assisted installation**, **Connect existing Agent**, and **Manual / Offline
installation**. The independent flows require the matching release launcher and executable;
Preview 1 does not provide them.

Select the option matching your host access. For
command, SSH and offline installs, enrollment status shows four independent
observations. A successful SSH installer receipt or a matching Agent report
confirms installation. Registration can arrive first. Authentication means
the selected registration has joined. Management readiness also needs a
recent report of that exact Agent build under the current writer. If the
sequence stalls, verify the Agent service and Controller reachability.
Live updates leave the one-time command in place. With JavaScript disabled,
copy the command first and use **Refresh** to check the saved selection.

For **Install with command**, select the Node, exact ordinary installation profile,
optional registration expiry (R1 default Never expires) and (optionally)
finite client certificate expiry. The generated
one-line command verifies the exact release launcher before executing it; the
launcher verifies the selected executable. Launcher naming follows the exact
selected Agent artifact (observed ELF target or independently selected
`binary_arch` metadata in the protected installation profile), not the
Controller architecture. Public acquisition needs the actual matching published
release; if the target is unknown, select the exact target metadata or use the
offline path rather than guessing a public launcher. For private qualification or offline acquisition use
the independently verified matching local launcher and executable, or its existing
`--artifact` option. The invitation authenticates a single selected enrollment
over HTTPS (configured public trust or the explicit private TLS public-key pin);
it is not a management credential. Keep the command private. The development panel offers an explicit Copy
command action with localized success or manual selection fallback; the
exact displayed command is used, without browser storage of the invitation.
The Node creates
and retains its own private key and join secret. The Controller signs the selected
public request using its configured dedicated issuer and admits the exact ordinary
registration. Retry the original command for an interrupted exchange. If the invitation
or response is lost, recover the same prepared identity and selection as
described above; only a genuinely unused selection may be cancelled and
replaced. Cancelling stops further invitation exchange; it does not revoke
an admitted Node or remove services.

**Operator HTTPS Mirror:** copy the unchanged published
`install-agent-linux-ARCH.sh` and `nodrix-linux-ARCH` files from the same
exact release into `MIRROR_BASE/releases/VERSION/`. A versioned directory
on any trusted HTTPS web server is sufficient; no mirror executable,
separate signing authority, GitHub API access from the destination, or
generated replacement launcher is required. The optional local panel
setting `agent_mirror_url` (native `nodrix panel configure -config PATH
-agent-mirror-url HTTPS_BASE`) preselects the base in the command and SSH forms.
The Owner may override or clear it for an individual selection. The
generated command fetches the exact selected launcher and verifies its
digest, then supplies the matching mirror binary URL to the existing
launcher `--artifact` option. The native launcher verifies size and
digest before executing setup. Both downloads are from the selected
mirror, not a hidden official-origin fallback. When the Node cannot
download releases but can reach the authenticated enrollment endpoint,
expand **Use local release files instead** on the original command page.
Download the matching verified ZIP when available, transfer it without
renaming to /root/nodrix/, and run its copy-ready extraction, checksum
and local Install & Join command. The matching separately acquired
launcher/executable remain an alternative; their command pins the launcher
digest and explicitly selects the local artifact. The original invitation
is used, and enrollment happens normally over the selected HTTPS route;
no offline public request/response exchange is required just because
GitHub or the mirror is unavailable. If the invitation is lost, use the
same-selection identity recovery instead. Selection is not proof of
publication, host reachability or successful installation. Existing
installations do not depend on the mirror.

#### Managed management relay

For a matching fresh installation with an enrolled Agent, go to **Settings →
Management → Managed relay** on the selected node. Keep a working management
route and independent recovery on that host. Choose **Set up TCP relay**.
Enter a specific local IP and unused port for management. Add a separate
listener for online enrollment. Override the advertised addresses only
when consumers use different DNS or NAT endpoints. Review both destinations
and the reachable network before applying. The enrollment listener forwards
the configured panel HTTPS endpoint, including other routes on that endpoint.
No firewall or public exposure rules are created. Limit network access
appropriately. A failed bind preserves unrelated processes. Resolve a
collision before retrying and reconcile an uncertain operation first.

After the Agent reports the selected listeners, use **Managed relay node**
when adding a node by command or SSH. Offline file exchange only needs
the management listener for eventual contact. Existing Agents use the
same selector under **Management routes** or can configure dial addresses
locally. Leave the selector unchanged for direct, profile or manual routes.
The profile must match the Controller. Enrollment trust, mTLS and the
[Agent credential lifecycle](AGENT-RENEWAL.md) are independent of forwarding.
Keep artifact acquisition and SSH reachability available separately.

Verify fresh authenticated contact and the active route on the consumer.
Ready describes recent local listeners. Test reachability from the intended
network. If access fails, check both listeners, name resolution and host
policy. Use the existing ordered alternates or local route recovery. Before
removal, move dependent routes and review pending invitations. The panel
compares reported and pending endpoints, including bind and advertised
addresses. Check unreported clients and unrelated DNS aliases separately.
Removal closes the selected relay's connections. Preserve a replacement
until clients have reconnected.

**Existing authorized transparent Relay:** the enrollment HTTPS panel
origin and Agent management origin are distinct. The command and SSH forms can
select an existing enrollment relay TCP address (`host:port`) and
independently a management relay TCP address. The invitation retains the
canonical HTTPS origin, token and original TLS trust; only the TCP
destination is changed. The selected management address is bound into
the exact native Agent configuration as optional
`controller_dial_address`; the existing
`controller_alternate_addresses` remain ordered alternatives.
When a primary dial address is explicitly selected, the direct canonical
address is not an implicit route. With no explicit address the original
direct-primary behavior is unchanged. The canonical hostname, certificate
trust, mTLS and admission/registration contracts are unchanged. An
authenticated denial is not an alternate-route discovery signal.
An offline selection can select the runtime address without any
enrollment endpoint. External overrides do not provision listeners. Use only a release implementing the selected configuration field.

For ordinary **SSH-assisted installation → Install & Connect**, select the
same verified release/profile, optional mirror, enrollment and management
routes, and the authorized target SSH administrator with independently
verified host-key pin. Ordinary SSH uses separate host/IP and port inputs
(default 22, editable), including IPv6 and custom ports; the retained
native peer still uses its exact address with port. The development form can explicitly observe the
negotiated fingerprint and algorithm before sending credentials to the
target. Compare the observed key against trusted host information and
select it explicitly, or enter the known pin manually; observation does
not establish trust automatically. When observing the target through a
jump, the already pinned jump alone authenticates with the selected
operation-only or saved credentials. No target credentials or install
command are sent during observation. Saved credential lookup returns
only metadata matching the exact address, account and pin, and retry
offers matching choices from the retained peer. No automatic saving or
selection occurs; manual authentication remains available.
An optional separately pinned SSH jump is a transport
for installation, not an Agent relay. The ordinary path downloads the
matching launcher and executable directly on the target, using the same
release-bound script as Install with command. Only if the exact launcher
returns an explicit pre-native acquisition-unavailable result does it
select the independently verified matching Controller-local release
from the original profile, when available. On that same pinned SSH
connection the Controller verifies its opened local file and streams its
bytes into invocation-owned target scratch, together with the exact
generated release launcher. The launcher independently checks the
received artifact and invokes the same Install & Join native entry with
explicit local --artifact. No SFTP dependency, second installer, external
mirror fallback, or duplicate native execution is introduced. Ordinary
target downloads do not transfer the binary through SSH. A tampered
launcher/artifact, local write/size-integrity failure, native failure or
unknown result is not a source fallback trigger. The invitation is sent
through authenticated SSH stdin, not in the SSH exec request. Native setup
requires root privileges on the selected host. Operation-only SSH
credentials are not retained; explicitly selected encrypted credential
storage uses the existing credential contract. The per-selection invocation
receipt retains attempt, actual start/end time, observed acquisition
source, prior unavailable source/stage and exit code when applicable,
latest installation observation and safe outcome class separately from registration and live
authenticated Agent state. The matching release launcher reports typed
stages and observed local download file lengths, including partial Agent
artifact acquisition. Expected lengths come from the selected release.
The Controller independently measures bytes read/written on the target
SSH stream (including SSH protocol overhead, excluding TCP/IP headers,
target HTTPS downloads and outer jump encapsulation). These are not total
network traffic or proof of native activation. The Owner view polls the
same selection receipt while the original request is executing; ordinary
form submission remains available without JavaScript. Elapsed time is
derived from observed timestamps, not a completion estimate. Remote
arbitrary output is not retained as progress. A matching native installer
can report a typed client-certificate validity failure. The receipt
distinguishes not-yet-valid from expired only when the SSH target reports
the fixed reason and a native failure is confirmed. Check both system
clocks and the selected trust material, then retry/reconcile the same
identity. Verification remains strict; no clock adjustment, certificate
backdating or automatic retry is performed by NODRIX. A disconnected or lost
terminal result remains unconfirmed; execution after request interruption
is not guaranteed. Inspect native state and the retained selection before
an explicit retry with the original invitation and same pinned peers.
A missing invitation after an interruption does not imply permission to
replace an admitted identity; use the existing prepared configuration/
identity recovery path. The initial failed invocation can also return
the corresponding manual command to the authorized Owner. No automatic
retry of native setup or parallel installation executor is added.
Progress-enabled installation requires the matching Preview 6 launcher;
previously published assets remain unchanged.

For **Manual / Offline installation**, use the selected offline record to
download the verified bundle when its exact local Agent artifact and target
are available. The Controller verifies the selected bytes while assembling
a private temporary ZIP containing the profile, matching launcher,
executable and SHA256SUMS; it does not download an alternative executable
or include the issuer private key. Transfer the ZIP without renaming it
to the default operator transfer directory `/root/nodrix/` on the intended
Node. The copy-ready first command extracts it with `unzip -n` into the
selection-specific directory, checks SHA256SUMS, invokes the matching
launcher with an explicit local artifact, and publishes `request.json`
only after successful preparation. It requires an available ZIP extractor
(`unzip`); the separate verified-file workflow is available if extraction
or local bundle acquisition is unavailable. The panel shows the exact
request and response paths. Upload the request, download the issued
`response.json` into the same selection directory and run the second
copy-ready command. For a root installation, transfer the verified
response as root with mode 0600. A VM copy can preserve the sender's UID.
Check ownership with `stat -c '%u %a' response.json` before finishing.
If trust is not yet valid, compare UTC clocks and certificate dates on
both hosts. Once valid, retry with the same identity and response.
Both commands select the local executable explicitly
and do not attempt Internet acquisition if it is missing. The transfer
directory is a suggested operator path, not the native install/identity
path or a restriction on other local workflows. The manual alternative
uses the displayed matching filenames; for an unknown target name the
independently verified launcher `install-agent.sh` and executable
`nodrix`. Both input paths use the same
identity, dedicated issuer, registration and native setup contracts as
Install with command. Existing Agent registration and manual
external-issuer/custom native preparation remain available. Check authenticated
Agent contact separately from registration and local service activation.

**Prepared-bundle / recovery installation** under the SSH page
consumes a trusted reusable installation profile or an
independently prepared exact bundle, not browser-supplied commands or
filesystem paths. Node-local private keys and join material must not be
included in either bootstrap stage.

Configure optional absolute panel settings `ssh_onboarding_catalog`
(private local catalog), `ssh_onboarding_profiles` (optional private
local reusable installation profiles) and `ssh_credential_key` (protected local encryption
key file). Select these paths with the local `nodrix panel init` or
`nodrix panel configure` flags `-ssh-onboarding-catalog`,
`-ssh-onboarding-profiles` and `-ssh-credential-key`. Omitted configure
flags retain existing selections; explicitly empty values deselect the
corresponding optional path without removing its material. This selects
paths only: it does not provision a profile, issuer, key, OS account or
SSH grant. The first-install workflow must prepare its actual required
profiles and catalog using these native contracts. Without the latter
key, operation-only authentication remains available. The catalog and local stage are private to the panel service
identity; publish using that already authorized local identity. For saved
credentials, provision the key explicitly on first setup using
`nodrix deployment-local -action ssh-credential-key-provision -plan PATH`
with a protected plan containing `{"directory":"/absolute/new-directory"}`.
Use the returned key-file location and keep the separately protected
recovery copy; after migration use the existing key recovery procedure,
not a newly generated replacement.

**Installation profile selection**

In Preview 6, the panel
automatically selects and shows the exact available profile when
only one is compatible; multiple available profiles are offered in
a selector. The profile describes verified Agent release bytes,
native setup and Controller trust, not a separate connection or
Relay. Ordinary independent enrollment requires a configured dedicated
issuer; manual/prepared profiles remain available through their
existing workflows. Direct enrollment and the selected profile route
are the default; existing external relay overrides are optional
advanced selections and do not create a listener or change a firewall.

**Prepare the ordinary default installation profile.** The local
installer can now call `nodrix deployment-local -action
controller-onboarding-prepare -plan PATH` as the panel service identity
with a protected plan selecting `directory` (a new private child under
an owned parent), `controller_config`, `controller_url` (the machine
HTTPS endpoint, not the browser URL), `server_ca`, optional `server_name`,
`version`, `binary_source` and `binary_identity` (independently accepted
byte count and SHA-256). The exact executable, Controller certificate
name/trust, and optional selected `issuer_certificate` / `issuer_key`
are verified before publication. Omit issuer material to use manual or
external issuance. An optional `agent_template` selects existing runtime
configuration settings; the generated template binds the selected
Controller epoch, canonical endpoint and public trust without copying
an Agent's private key or join secret.

The result contains `catalog`, `profiles`, `profile_id` (default) and its
revision. For ordinary panel setup, pass the same protected plan directly
with `panel init -onboarding-plan PATH` or `panel configure -onboarding-plan PATH`;
the preparation and configuration selection happen together. When the
plan omits `directory`, this selects the `onboarding` child of the panel
state directory. A standalone preparation may also be selected through
the existing catalog/profile flags above. No manual profile JSON is
needed. The default native service uses the existing root-operated
Agent contract, systemd-managed runtime/journal directories, a separate
protected identity directory and the ordinary version store. It does
not depend on a precreated local-operator group. Existing custom profiles
retain their selected native account, path, grant and unit behavior.
Ordinary first installation with the shipped unit includes verified persistent
boot enablement, without reinstalling the service on a retry.
A custom template with nondefault local directories must select suitable
existing prerequisites. No engine installation or remote effect occurs
in this preparation. Saved SSH authentication remains optional; use the
existing key provisioning/recovery contract only when selecting it.
Exact retries preserve existing catalog entries and do not replace a
changed profile or generate a replacement key. Setup does not assert
that the selected remote host is reachable or installed.

**Reusable custom installation profile (automatic identity path).** The
authorized local installation administrator may instead place a protected
`PROFILE_ID.json` in the configured profiles directory (owned by the
panel identity, private directory). Use the same existing S2 artifact
selection and native account/unit conventions as below:

- `version`, absolute `binary_source`, independently accepted
  `binary_identity` (bytes and sha256).
- Absolute `config_template`: an ordinary Agent configuration template
  with the selected Controller HTTPS URL/server name/public server CA path,
  journal/socket, runtime budgets and other explicitly chosen settings.
  Node ID, Controller epoch and generated TLS/join paths are derived for
  each installation; no Node key or join secret is read from the template.
- Absolute `unit_source`, `unit_path`, `store`, `remote_parent`,
  `identity_directory`; the native unit must reference
  `identity_directory/agent.json`. The remote parent and identity parent
  must already be suitable protected directories for the selected
  authorized installation account; no arbitrary host paths are accepted
  from the browser. The installer uses ordinary native prerequisites.
- Optional `enable_on_boot` selects persistent native boot enablement. If
  omitted, the exact shipped ordinary Agent unit enables by default; other
  custom units retain their existing lifecycle.
- Existing native `binding` (UID/GID, selected unit/native clients and
  optional arguments). Its config may be omitted or must match the
  generated Agent config path. Node-local identity preparation runs as
  the selected Agent UID; no account, group, sudoers or OS permission
  grants are created implicitly.
- Optional absolute `issuer_certificate` and protected `issuer_key`
  for an explicitly provisioned dedicated issuer, not the Controller
  serving key. The issuing chain must validate under the running
  Controller's existing client trust. The issuer's key and recovery
  custody remain outside the ordinary backup ZIP. Without a configured
  issuer choose manual/external CA; no compulsory CA service.

In **Add node → SSH-assisted installation → Prepared-bundle / recovery installation**, select the profile, Node ID,
target SSH account and independently verified host-key pin, optional
independently pinned jump, optional ordinary registration expiry (UTC), and
manual/external or configured dedicated issuance (explicit certificate
expiry for the latter). **Create installation selection** compiles
and publishes exact stage/configuration/plan identities locally. No SSH
contact occurs during creation. Changed profile/source revisions require
reselection; an existing operation cannot silently change its bytes.

Connect using the existing operation-only or saved SSH authentication.
**Stage and prepare Node identity** uses the verified bootstrap executable
and generates the key and join material on the selected Node. Then review
the retained public request. For a dedicated issuer explicitly **Issue and
finalize identity**; for external issuance copy the public CSR/request to
the independently chosen CA and paste the public certificate chain.
The response is verified against the exact request and existing Controller
client trust and staged separately from the immutable bootstrap stage.
The public receipt binds the exact generated config, client certificate,
join digest and selected expiry before native preparation or registration.
The same existing preview, preparation, admission, submission and
observation steps below now apply. No change to Controller serving identity
or trust, no Node private key or join secret copied to Controller.

If interrupted, revisit the same selection and receipt; reconnect if needed,
then retry the selected identity step. Do not replace the selected issuance
or generate another identity to interpret uncertainty. The public request,
selected public response, exact receipt and native stage are retained in
the panel's private local state/catalog. Preserve these deployment records
and local profile sources when continuing an unfinished install on another
Controller; this does not expand the ordinary backup archive policy.
A separate explicit manual/offline operation remains available.

**Existing prepared-bundle paths.**

Publish a bundle using
`nodrix deployment-local -action ssh-onboarding-stage -plan PATH`.
The protected JSON publish plan contains `catalog` and `id`, plus one of
these two input forms:

**Exact selection (existing advanced path).**

- `catalog`: configured absolute private catalog; `id`: selected entry ID.
- `selection`: `local_stage` (absolute private staging directory),
  `remote_stage` (absolute `directory` and `selection` of component,
  version and exact members with name, sha256, bytes and executable flag),
  `executable`, `install_plan` and `enrollment_plan` (member names),
  `node`, `controller_epoch`, `target_peer` and optional `jump_peer`.
  Each peer specifies `address` (host:port), `user` and independently
  verified `host_key_sha256` (OpenSSH SHA256 fingerprint).
- `sources`: map each member name to its independently selected absolute
  local source when creating a stage. An existing complete exact stage
  can be reused. Installation and enrollment select the same Agent
  configuration identity and service UID/GID; select first installation
  and retain its worker plan. Enrollment selects the same Controller
  epoch and optional registration expiry (RFC3339 or omitted). See the native fields below.

**Prepared local files (convenience input).** Instead of `selection` and
`sources`, supply a `prepared` object with:

- `local_stage`, `remote_directory`, `version` and an independently
  accepted `binary_identity` (bytes and sha256) with absolute
  `binary_source`. Reuse the exact acquired S2/local artifact, not
  an unverified remote filename or a digest calculated as trust.
- `configuration_source` and `unit_source` (selected absolute local
  files), `unit_path`, `store`, `operation`, the existing native
  `binding` (selected UID/GID and optional native clients/arguments),
  optional `registration_expires_at` (omit for no deadline), `target_peer` and optional `jump_peer`.
  Optional `enable_on_boot: true` includes verified persistent enablement
  in the selected native activation.
  Node/epoch, exact configuration/unit/plan identities, first-install
  worker retention and matching enrollment plan are derived from those
  inputs. Use the ordinary native binding field names. Optional
  `identity_receipt` selects the exact local finalization result JSON
  described above. It must match the selected config and Node;
  registration expiry may be derived from that receipt (or selected
  explicitly with the same value). The immutable catalog then binds
  `expected_registration`, so a different node-local certificate or
  join digest cannot silently replace the finalized identity. Without
  a receipt, the existing independently prepared path is unchanged.
- By default, `binding.Config` identifies an already prepared remote
  configuration whose bytes must match `configuration_source`.
  With explicit `stage_configuration: true`, the configuration is
  staged as `agent.json` inside the selected remote directory and
  `binding.Config` is derived (or must match). The supplied unit
  must refer to that final path and the selected account must be able
  to read it. Retain that remote configuration while the service uses
  it; do not clean the entire stage merely because activation completed.
  This option does not change file permissions, generate TLS material,
  or move a private key or join credential.

Both forms use the same immutable catalog, verified SFTP, and native
lifecycle. Stage verification retains exact inventory, ownership, mode,
size and stability checks and uses the target-side SHA-256 command on the
same pinned SSH connection when available. A matching digest avoids
downloading the artifact again; a mismatching digest fails verification.
Targets without a compatible checksum command or SSH exec support retain
full SFTP byte verification. A different existing catalog entry is rejected before creating
another local stage. A matching replay reuses the exact stage.

Publication verifies exact bytes without replacing different existing
entries. Select the entry, review host pins, authenticate to the target
and optional independent jump, and explicitly **Stage and preview**,
**Prepare installation**, then **Register and submit activation**.
Before native preparation effects, the panel retains the exact observed node-local
registration identity in its receipt. An interrupted preparation re-observes
that same identity; changed TLS/join material requires reconciliation rather
than silently attaching a new registration to earlier effects.
Preparation does not start the Agent. Submission is worker acknowledgement,
not readiness. When boot enablement is selected, native activation is not
verified until the owned unit is enabled and the same process remains ready.
If enablement fails or its reply is lost, retain and reconcile the operation;
retry does not restart a process that already became ready. Verified receipts
remain historical and observing one does not re-enable a deliberately disabled
service. **Observe native activation** reads its exact receipt;
refresh the page to correlate authenticated Agent contact. On interruption,
revisit the same retained receipt, select authentication again if needed,
observe/reconcile, and explicitly retry only the retained exact intent.
Do not create a second installation to interpret uncertainty. Operation-only
authentication is not persisted in the receipt. After native verification,
runtime/contact observation uses the ordinary authenticated Agent channel.

The profile-based workflow composes Node-local identity generation,
exact target configuration and optional dedicated issuance as described
above. The prepared-bundle workflow can consume an independently
finalized identity. Neither acquires new OS authority or establishes
installed qualification of every elevation method. Manual/offline
paths remain available.
Retain the local bundle and receipt until reconciliation is complete.
Installed qualification and independent review remain separate from
fixture and presentation testing.

The trusted local administrator can use the internal
`nodrix deployment-local -plan PATH -action ACTION` consumer with a
protected JSON plan. It reuses the existing version store and S2
acquisition rather than requiring another package or update service.
The plan selects an absolute `store` and, for native unit operations,
`unit.fragment` with the exact absolute `path`, `identity` (SHA256 and
bytes), and application `role` (`controller` or `agent`; omitted for
independent engine templates). Optional `unit.systemctl` selects an
existing compatible native client. The administrator prepares the actual
required configuration, account, database and prerequisites independently.

- `install-preview` and `install-prepare` compose the existing local
  store, S2 acquisition, native fragment admission and activation worker.
  Select the application `unit`, its exact `unit_source` (or explicit
  `adopt_unit: true` for the selected existing native fragment), and
  `activation` using the existing worker plan fields. Choose one artifact
  input: `artifact` and absolute local `source`, an exact `release` with
  accepted `sources`, or `release_install` with accepted metadata/source
  choices. First installation or a same-version start is distinct from a
  version change; use the existing update preparation for upgrades.
  Preview observes the actual OS/architecture, selected native clients,
  selected configuration identity, store, role selector, retained exact
  bytes and native occupancy/ownership without creating files, a store,
  ownership or locks, and without contacting download sources. A selected
  existing local executable is observed, not implicitly trusted. An
  unresolved metadata identity, unqualified configuration or missing
  prerequisite is not verified compatibility. The private
  `prerequisites` result separately reports the actual selected OS account
  and native clients, then the exact configuration under the selected
  application account (using the existing local account binding if it
  differs from the installer). It checks only configured Agent adapters
  through the existing native capability observers, selected executable
  and template paths (including configured native migration choices), and
  selected TLS material where applicable. An enabled delegated HTTPS
  listener's certificate/key pair is observed independently of management
  mTLS; neither loading a pair nor discovering a migration target proves
  listener readiness, client trust, artifact compatibility or running state. When
  the native dpkg database can be queried, selected resolved executable
  paths can carry advisory package name/version/architecture/status.
  Ownership is a database listing, not executable integrity, compatible
  dependencies or a reason to force upgrades. Independent executables
  and other package systems remain usable; absent or ambiguous ownership
  is not evidence a package needs installation. The selected-account
  probe also retains safe failure stage/class/cause when the child
  rejects an observation (for example, inaccessible configuration or
  TLS material); it never forwards raw native stderr or substitutes the
  installer account. It observes an existing journal without opening or
  initializing it. A
  local-only Agent requires no Controller or engine. For a Controller it
  reuses the configured request budget, actual selected database connection,
  read-only recovery catalog snapshot and native client version queries;
  it does not open the migrating Store. Matching database identity or no
  observed non-system relations is advisory, not writer readiness or an
  emptiness/ownership guarantee. Candidate reusable, missing at the
  selected location, uninitialized, and unknown are distinct; unavailable
  permissions, a mismatched identity, or failed discovery do not imply
  that a package must be installed. No prerequisite, credential or
  account is created, replaced or upgraded by discovery; no DSN,
  certificate/key bytes or raw native output is emitted. The account
  probe does not reproduce the effective systemd sandbox or environment;
  installed readiness remains separately verified. Preparation acquires/reuses
  only the selected exact artifact, reobserves configuration and native
  occupancy, and installs or explicitly adopts only the selected fragment.
  Reuse verified retained bytes and existing ownership generation; a
  failed reload can be reconciled with the same retained admission.
  It does not start/stop/enable the application, select a running version,
  initialize its journal/database, register a node, or schedule a worker.
  It emits `activation.plan` only after the actual native binding and
  existing activation preflight succeed. Save that object as the protected
  local worker plan and use the existing explicitly selected
  `deployment-worker` operation; activation independently revalidates the
  admitted configuration, ownership and state. Alternatively, set
  `retain_worker_plan: true` in the protected installation plan to retain
  the exact target executable and prepared plan through the existing
  immutable worker-plan store. This is optional and does not submit or
  execute anything. Recover the retained plan path and worker identity
  after losing the preparation output with
  `nodrix deployment-worker -store STORE -prepared OPERATION`. A
  `plan_retained` response verifies retained intent, not whether a
  native request was sent or whether activation succeeded. Use the
  independently selected `-plan PATH -schedule -worker-sha256 SHA256
  -worker-bytes BYTES` invocation to submit that plan when ready; use
  `-store STORE -status OPERATION` for the actual durable activation
  record. A replay with changed configuration/worker bytes or a different
  plan for the same operation cannot replace the retained plan. A failed preparation may
  retain the verified artifact or fragment admission, with the partial
  native result available for reconciliation; never infer activation from
  that output. Existing noncanonical service migration, missing
  prerequisite acquisition, actual enrollment/reconnect and SSH bootstrap
  are separate operator steps/acceptance; the private preparation is not
  the final public installer.
- `release-discover` reads the selected GitHub-format release metadata
  without requiring or opening a version store. For example a private
  plan can contain only:
  ```json
  {"metadata":{"Kind":"official","Locator":"https://api.github.com/repos/ach1992/simple-tun-link/releases/latest"}}
  ```
  Run `nodrix deployment-local -plan PATH -action release-discover`.
  The exact returned tag, channel, release ID and all returned asset names,
  IDs, upload states and lengths are observations of the selected
  document. An uploaded asset with valid SHA256 and length additionally
  has an exact identity; a missing digest remains visible, not a hidden
  compatibility failure. No asset URL is logged or contacted. Local
  retained metadata and selected mirror metadata use the same parser;
  discovery alone does not prove global freshness, publisher trust,
  archive-member identity, installed compatibility or availability.
  Use the selected tag/asset/identity in the existing exact acquisition
  plan; do not silently re-resolve a mutable latest pointer during an
  effect. Discovery is a shared distribution primitive, not yet the
  full native engine installer/update/activation workflow.
- `store-init` creates or verifies the selected store.
  `artifact-observe` inspects `source`; `artifact-adopt` copies the
  independently verified `artifact` identity into immutable storage
  without altering its original installation. `release-resolve` selects
  `release_request` and accepted `metadata`; `release-acquire` uses
  `release` and ordered accepted `sources`. The combined
  `release-install` action takes `release_install.request`, an explicit
  `channel` (stable or preview), ordered `metadata_sources` and
  `sources`. It resolves the selected digest without manually copying
  a checksum and independently verifies the binary. For an uploaded asset
  without a metadata digest, an independently selected
  `release_install.expected_identity` (exact SHA256 and bytes) can supply
  the identity when the metadata length agrees. A present invalid digest
  is not replaced; conflicting accepted length/digest/channel stops the
  resolution. The receipt identifies metadata versus independent selection.
  Each source has its existing Kind/Locator fields; a selected remote asset source can use
  `advertised: true` instead of a locator to consume the resolved
  metadata's asset URL. The metadata URL is never implicitly contacted.
  Optional top-level `source_timeout` is the operator-selected duration
  for each HTTP request (zero/omitted uses the existing client defaults).
  Retain the accepted exact resolution for offline `release-acquire`
  reuse without requiring metadata freshness or any reachable origin.
  Source attempts and observed channel are reported separately.
- `release-archive-acquire` acquires one exact tar.gz release asset using
  either `release` with ordered `sources` (the archive identity, not a
  member identity) or `release_install` with the same metadata/source
  rules. Set `archive_members` to the selected native regular file paths,
  e.g. `[{"name":"release/frps"},{"name":"release/frpc"}]`. A member may
  specify `expected_identity` when independently known; otherwise its
  exact bytes and SHA256 are derived from the verified archive. Paths are
  member names, not filesystem destinations; auxiliary files, links and
  archive permissions are not installed. A missing, ambiguous or corrupt
  member/archive fails before any member publication. Ordinary zero tar
  padding is accepted; nonzero data after the tar end is not interpreted
  as another member set. All selected members are verified first, then
  individually published through the existing immutable VersionStore.
  Read each `installed.published` and `installed.durable` result; a
  partial publication is not success for the whole plan. Correct the
  reported failure and retry the exact archive selection to reuse any
  already durable member. The original archive is not cached by this
  action; retain selected archives independently for offline retry.
  No role selection, native package/companion installation, execution,
  service restart, or migration is performed by this action.
- For an independently selected raw native executable, first prefer an existing
  compatible path. When another exact copy is needed, the same
  `release-acquire` contract can acquire or reuse verified bytes in a
  separately selected protected store; use its returned executable path
  in the supported component configuration. This is not an OS package
  manager, dependency resolver, implicit engine upgrade, or authorization
  to replace an existing executable. Verify actual native compatibility
  after acquisition; do not infer that all missing prerequisites can be
  satisfied by a raw executable. When an actual OS package or its
  dependency is needed, use the selected native package manager and
  configured trusted package sources. For example, on an APT-managed
  host the native simulation (`apt-get --simulate install PACKAGE`)
  shows the proposed package and dependency effects before any
  application; a compatible existing installation may require no
  change. Native download-only acquisition can retain package archives
  in an explicitly selected private cache for verification/transfer.
  A simulation, download or private extraction is not installation or
  service readiness. Apply only the explicitly authorized package
  effects through the native package manager, then repeat the actual
  prerequisite and application checks. NODRIX does not implicitly
  update package metadata, run a distro upgrade, replace working
  dependencies or own the shared package database.
- `update-prepare` combines the same selected `release` and `sources`
  (retained exact selection), or `release_install` (metadata resolution),
  with an `activation` object using the existing protected deployment
  worker plan fields. Its `store` inherits the outer store if omitted;
  its optional explicit target binds metadata resolution before any asset
  acquisition; contradictory independently selected identities are rejected
  before fetching different bytes. It binds
  the selected local native unit/configuration before and after acquisition,
  verifies immutable bytes, and runs the same initial role-locked
  preflight as activation. The output `plan` contains the exact target
  and `expected_request`, so a later explicitly selected worker need not
  copy the target digest or rediscover the application binding. A recorded
  operation is returned as historical evidence, not a new preflight.
  Preparation does not create an activation record, snapshot state,
  change any selector, stop/restart a service or schedule a worker.
  It may retain the acquired artifact even if preflight fails. The
  actual activation must still revalidate the plan, native state and
  target-reader compatibility, prepare the selected backup and verify
  local readiness. A prepared plan is not authority, a promise of
  successful activation or a remotely admitted update. Retain it through
  the existing protected local file/worker contract; do not substitute
  a changed metadata selection for its exact retained target.
- `unit-install` publishes the selected `unit_source` without replacing
  an existing file. The protected ownership record retains exact bytes
  before publication. A failed manager reload is not success; repeating
  the selection reconciles the exact owned fragment without requiring its
  original source. `unit-adopt` explicitly admits a matching existing
  effective fragment without rewriting, restarting or enabling it.
  Adoption of a file does not qualify its executable or running process.
  `unit-status` observes ownership and native manager state;
  `unit-effective-identity` observes the effective unit digest for an
  independently selected binding.
- `unit-enable`, `unit-disable` and `unit-stop` use the selected
  application's existing `binding` (exact role, unit, configuration,
  effective unit identity, UID/GID and optional native invocation/client
  paths). They coordinate with activation under the existing role lock.
  First start, update, compatible rollback and readiness remain the
  existing `deployment-worker` operations. Set its `owned_unit` to the
  selected unit plan to bind that operation to the current ownership
  generation; a detached and newly adopted unit does not revive an old
  scheduled request. An explicit migration to the stable selector remains
  separate from admitting an existing fragment.
- `unit-detach` relinquishes ownership without stopping or changing the
  unit. `unit-remove` removes only the exact owned stopped/non-enabled
  fragment after native readback. A shared template's actual active or
  enabled instances must be reconciled independently; foreign instances
  are not removed. Removal intent is durable before file deletion. A lost
  reload/readback retains the pending removal rather than reinstalling
  the fragment. Removal preserves configuration, databases, recovery
  material, version artifacts, accounts, packages, drop-ins and sibling
  services. A newly visible unmanaged fallback is reported, not removed.
  Engine instance operations continue through the existing native adapters.
  Native Backhaul and FRP instance names follow the explicitly selected
  template basename, retaining the canonical historical names unchanged.
  Their ownership readback shares structured systemd ExecStart verification
  with application deployment; an optional configured `busctl` path
  selects the existing compatible native client (otherwise PATH).
  Pending manager jobs, stale loaded definitions and ambiguous invocation
  evidence remain unresolved, not verified ownership. No package
  installation or forced engine replacement is implied.


**Independent native engine artifact selection.** The protected local Agent
configuration retains its current Backhaul default and independent FRP
server/client defaults. Each of these profiles may also contain an optional
`instances` object keyed by the exact Resource instance ID. Each selected
entry supplies the same existing local artifact and template fields:
`binary`, `digest`, `template`, `template_digest`. For example (illustrative
paths, IDs and digest placeholders, not install defaults):

```json
{
  "instances": {
    "selected-instance": {
      "binary": "/operator/verified/versions/frps",
      "digest": "<verified executable SHA256>",
      "template": "/etc/systemd/system/selected-frps@.service",
      "template_digest": "<verified template SHA256>"
    }
  }
}
```

The selected binary/template are used by ensure, inspect, repair, remove
and runtime observation; sibling/default instances retain their existing
selection. All share the role's original state root, credential root,
native clients and service account. Changing only a selector is not
adoption, migration or permission to replace an existing snapshot:
existing ownership still binds the exact resource, spec, binary digest and
native unit. An invalid selected tuple is diagnosed for that instance,
not silently replaced by the default. Existing configurations without
`instances` retain their behavior and historical ownership/receipt bytes.
The capability report's existing artifact fields describe the defaults;
additional scoped checks identify selected instance and migration-target
artifact/template observations, with identical selections reused during
one traversal.
They do not attest to running versions or peer health. Older Agent
configuration readers may not understand the optional field; retain
the previous compatible configuration for a selected rollback.

For snapshot-preserving migration, independently stage and verify the
source and target executable/template pairs for the same native role.

The structured preparation workflow joins release acquisition, native unit
installation and configuration selection without editing an active Agent
configuration in place.

For independent Backhaul and FRP services, use the composed
`native-engine-install-prepare` action to acquire verified release bytes,
derive version-specific native templates from the shipped service definitions,
admit those exact fragments through the existing unit store, and prepare a new
Agent configuration in one selected local operation. For example, a retained
FRP release archive (illustrative paths, tag and digest placeholders):

```json
{
  "store": "/opt/nodrix/engine-artifacts",
  "source": "/etc/nodrix/agent.json",
  "expected_configuration": {"bytes": 1234, "sha256": "<exact source SHA256>"},
  "directory": "/etc/nodrix/prepared-frp",
  "release": {
    "Component": "frp", "Version": "<selected tag>",
    "OS": "linux", "Arch": "amd64",
    "Identity": {"bytes": 123456, "sha256": "<verified archive SHA256>"}
  },
  "sources": [{"Kind": "local", "Locator": "/protected/frp-release.tar.gz"}],
  "targets": [
    {
      "component": "frps",
      "member": "<exact archive member path for frps>",
      "template": "/etc/systemd/system/selected-frps@.service",
      "initial_profile": {
        "root": "/var/lib/nodrix/frp/server",
        "credentials": "/var/lib/nodrix/frp/credentials",
        "systemctl": "/usr/bin/systemctl",
        "ss": "/usr/bin/ss",
        "engine_uid": 998, "engine_gid": 998, "observe_interval": "100ms"
      }
    }
  ]
}
```

Supply actual observed identities, existing service UID/GID, protected roots
and native clients. Use another target for `frpc` from the same archive (one
archive download/verification for both selected members), or `backhaul` for
its selected artifact. For a raw executable omit `member`. Instead of the
retained `release` and `sources`, use the existing `release_install` metadata
selection, or exact `artifact` and absolute `artifact_source` for a locally
selected executable. The ordinary release-discover action selects current
publisher metadata; no upstream version label is embedded in this workflow.
An optional per-member `expected_identity` is compared against the verified
archive. Existing role profiles must omit `initial_profile`: their account,
roots, defaults, instances and prior migration choices remain unchanged.

Run `nodrix deployment-local -plan /absolute/private/engine-install.json -action native-engine-install-prepare`.
Use a trusted store path accessible to the selected engine service account,
a distinct template path per selection, and a new protected configuration
directory. The action retains exact acquisition and per-unit receipts; it
checks every selected fragment's native occupancy and ownership before
publishing any new template, then rechecks each ordinary unit installation.
It neither creates accounts nor installs unrelated packages, takes ownership
of another native installation, starts/enables any instance, changes the
running Agent or migrates existing ownership. Unit publication can require
a native manager reload, not a service restart. The ordinary configuration
preparation reports selected prerequisites; actual process/invocation and
runtime readiness are still established by the ordinary native adapter.
Existing custom units or independently installed artifacts remain supported
through the explicit unit-install/adopt and native-engine-prepare steps
below.

### STL native release installation and maintenance

STL has a shared binary and native State, not independently installed
Backhaul/FRP service versions. Use the provider's native installer from
the authenticated local-install release archive. NODRIX does not recreate
STL's install records, companion pins, package logic or maintenance lock.

1. Discover and select an exact published local-install archive (including
   its authenticated SHA256 and length), or an independently retained
   release. Run `deployment-local -action stl-release-prepare -plan PATH`.
   The protected plan selects `directory` (new private input stage),
   `bundle_directory` (distinct new private native bundle),
   `archive_name` (exact native release asset name for this platform),
   and either `release` with ordered `sources` or `release_install`
   (exact selected metadata/asset and sources). Optional
   `source_timeout` is the existing per-source HTTP budget.
   It uses the shared acquisition/verification path, retains the exact
   archive and its regular installer member as private data, invokes
   the authenticated installer's own `unpack`, and publishes the
   verified native bundle without replacement. The result contains
   `archive`, `input` and `bundle` receipts. A failed native unpack
   does not publish a partial bundle. Reuse the verified local archive
   for a new preparation if the input stage was already published.
2. Run `deployment-local -action stl-native-operation -plan PATH` with
   the exact `directory` and `selection` from the bundle receipt.
   Select the operation explicitly:
   - `requirements` with optional native `backends` reports the
     installer's actual package preview. It does not apply it.
   - `install` or `update` with the existing resolved `prefix`
     and optional native `backends` uses the exact offline bundle.
     Review the native prerequisites and effects first. The provider
     decides supported platforms, packaging, native ownership and
     upgrade/downgrade compatibility. A nondefault prefix can be used
     for an isolated offline installation under the native contract.
   - `prepare` selects the native `backends`, existing `prefix`,
     `expected_missing` (including an explicitly empty string),
     and `expected_apt_plan_sha256` from the accepted native preview.
     The native installer rechecks the actual package transaction.
   - `companion-wss` / `companion-quic` select an existing
     `prefix` and `companion` (absolute path and exact byte
     `identity`). The selected file is privately staged with its
     native basename, and the installer checks its own pin and
     ownership. No independent NODRIX companion version table.
   The local operator owns these explicit native effects. The
   installer's diagnostics are emitted on stderr; stdout is the
   structured result. A failed or interrupted effect can be partial;
   reconcile native state before another invocation. Successful
   install/update is followed by independent observation of the
   exact installed core bytes; preparation/companion operations
   observe unchanged core identity. These are native maintenance
   receipts, not a running Agent or Link readiness verdict.
3. Before updating a shared live installation, coordinate all existing
   State readers/writers, current native operations, Agent/boot
   configuration and verified recovery. The above local installer
   operations do not quiesce or restart Agents, mutate their
   configuration, permit a State migration or update a running
   Controller. Use the existing native-engine-prepare and authorized
   Agent deployment workflow below with the observed installed
   executable. The native installer retains ownership of its
   transaction/recovery; do not replace only a binary across an
   incompatible native State schema.

#### Managed first-use engine preparation

The ordinary generated fresh Agent profile opts into
`managed_engine_provisioning`. An explicitly selected custom or existing
profile retains its configured behavior; an administrator can select the
same managed policy in a protected local configuration. Starting or enrolling
an Agent does not install engines. An admitted first `ensure` of a new owned
resource can prepare only its selected provider/role (STL, Backhaul, FRP server
or client, or the shared native IP tools). Inspection, replay, stale or denied
operations, existing stopped/detached resources and removal do not acquire
engines. Explicit STL adoption can bind an already installed, verified
provider and IP utility when its adapter is missing; it never installs a
missing component or prepares a mode. The normal exact native readback and
ownership admission still decide whether the selected Link is adoptable.
Existing explicitly configured engine selections are not replaced.

The Agent uses the existing verified artifact acquisition, native systemd
unit installer and configuration compiler. Local installed executable reuse
requires the existing protected executable identity check; actual provider
operation admission and native readback remain necessary. Missing Backhaul
and FRP executables are acquired from an exact selected release archive or
raw artifact, with dedicated unprivileged accounts and NODRIX-owned template
and instance paths. The shared managed engine directory is root-owned and
traversable without listing; each managed role directory grants traversal
to its selected service group only. Instance and credential file ownership
remain independent. On Agent or boot recovery startup, retained locally
managed canonical profiles reconcile legacy directory permissions without
reinstalling engines, recreating removed instances or rewriting credentials.
A reconciliation warning identifies a role/path requiring local ownership
inspection; explicitly selected layouts are not changed.
The native STL installer owns its core installation and
mode prerequisites. Where advertised, its typed `link prerequisites` and
`link prepare-prerequisites` contract supplies the exact selected mode and
confirmed plan. The exact selected provider's
`runtime_preparation_plan_command` advertisement selects its unified
`--runtime` workflow for IPsec ESP/NAT-T and WSS/QUIC. For the unified
contract a fresh Core uses the ordinary native baseline; the Agent retains
Core before preparing its selected packages and shared private service or
companion. For fresh WSS/QUIC, discover the applicable preparation
contract from the verified staged Core before selecting the installer
backend. A compatible pre-planner Core retains the native installer's
carrier prerequisite group (WireGuard tools and nftables, named `quic`
in the older installer for that shared group). The name selects packages,
not another helper or Link. For a package-only provider, the installed
machine planner still owns selected package preparation.
Read-only observations distinguish already-ready reuse, preparation needed,
conditional missing packages, blocked and unverified states. A confirmed
apply must return verified prerequisites and the same selected ready
runtime. Native preparation owns the actual package, service, helper,
ownership and boot-edge checks. An existing admitted private IPsec service
is not restarted to enforce a separate boot-edge observation. A blocked or
unverified shared runtime does not fall back to another installer. Native
preparation never creates a Link: fresh authenticated dispatch, ordinary
native admission and exact effect readback are still required. Cancellation
of a unified preparation signals the provider's graceful cancellation
contract; earlier package/service/helper effects may persist. Re-observe
actual state and use a fresh plan rather than restarting or reinstalling
blindly. Known native reasons retain actionable, secret-safe diagnostics.

Default initial acquisition identities are STL v0.1.47, Backhaul v0.7.2 and
FRP v0.73.0 for Linux amd64/arm64. They are reproducible acquisition
defaults, not requirements to upgrade a compatible installed engine.
The [STL v0.1.47 machine contract](https://github.com/ach1992/simple-tun-link/blob/v0.1.47/docs/CLI.md#versioned-external-provider-contract)
owns native shared runtime preparation and the actual pinned WSS/QUIC
helper selections. Without an explicit helper source override, the unified
provider uses its official online source. An explicitly configured
`stl-wss` or `stl-quic` source retains the selected ordered
official/mirror/local acquisition routes and exact asset identity. When the
helper is missing, the Agent obtains the exact selected pinned bytes through
its existing acquisition mechanism and publishes them without replacement
as STL's canonical local input in `/root/stl/`. STL verifies this native
root-owned input and performs the installation, using a plan and apply with
`--companion-source local`. Existing inputs are preserved and verified by
STL; conflicting or unsafe inputs require operator reconciliation, not
overwriting or automatic online fallback. A successfully published public
input is retained for native reuse; temporary acquisition stages are removed.
No helper is acquired when the selected native runtime is already ready.

Older compatible installed providers without the unified advertisement
retain the ordinary package-only contract, optional typed IPsec Doctor
observation, and exact matching native installer bundle for a selected
missing companion. The retained v0.1.43 and v0.1.45 bundles are selected only for their
exact installed executable identities. Existing installations do not
upgrade automatically. Other older
Core selections may use their explicitly matching installer source. A fresh
legacy or package-only carrier installs its selected helper using the
already verified Core bundle before disposing of that temporary bundle.
A later missing-helper operation reuses the same exact-release retained
preview archive when available, including the previous default by matching
installed executable identity; explicit source selection takes precedence.
Existing or partial helper evidence is preserved, and no new service
controller is introduced. Older native IPsec without the unified capability
may require the provider's guided preparation. Do not emulate that consent
or interrupt an existing VPN. All modes still require actual native Link
admission; readiness is not proof of traffic.

For another release/platform or an ordered mirror/local source, select the
exact release identity, sources and archive member in the protected local
file `<agent-config>.engine-sources.json`. Each key is the component
(`stl`, `backhaul`, `frps`, `frpc`, `stl-wss`, or `stl-quic`); each
value has `release` (component, version, os, arch, identity with byte count
and SHA-256), `sources` (Kind and Locator), and optional `member`.
STL Core selects its native local-install bundle, not an arbitrary
executable/script source. No remote resource request can supply these paths,
sources or commands.

The Agent retains successful local provider profile selections beside its
journal in `<journal>.engine-profiles`, bound to the enrolled node and epoch.
The enrollment configuration is unchanged; normal Agent restart and boot
network restoration load the same retained profiles. Generated Node
identity preparation validates configured alternate management addresses
using the existing Agent runtime host:port grammar before publishing
identity files; valid selections, endpoint authority and TLS are unchanged. Preserve that directory
with the Agent journal. Installation prerequisite observations use the
same retained profile compiler without opening the journal or preparing
a provider. A successfully retained configuration remains observable
even when one selected mode fails preparation; this does not mark its
mode ready, and a new authorized attempt rechecks preparation. Explicit
profile selection remains authoritative.
Ordinary newly generated Agent profiles also select the existing shared
certificate generation store at `/var/lib/nodrix-agent/certificates`.
Explicit/custom profiles and earlier enrolled configurations remain
unchanged. Backhaul/FRP continue to resolve their explicitly selected local
credential references through the existing protected file and certificate
contracts. A missing Backhaul material before publication is a definitive
no-effect rejection, not an uncertain instance mutation. No automatic
cross-node generation or transfer of token/key material is implied.
Native compatibility remains separately checked by the resource lifecycle. Never overwrite
foreign account, unit, executable or tunnel state to make a selection fit.

Remote first-use preparation runs independently of the management poll and
ordinary native-effect deadline. The existing native setup serializer is
shared; the Controller's durable queue retains pending jobs. Conflicting
resource operations wait while unrelated operations and receipt exchange
continue. Successful preparation is not a resource receipt. The original
operation must be admitted again through the next authenticated dispatch,
with a fresh native-effect budget. After shutdown or cancellation, ordinary
dispatch and the retained native/profile state determine what can be reused.

A managed fresh receiver can validate a protected STL handoff before its
native provider is installed. It uses an existing verified executable or
stages the exact locally selected release's read-only parser, with no
installer, native resource activation, or import. The existing authenticated
handoff and receipt binding remain mandatory. Only subsequent admission of
the ordinary resource operation can prepare and import the native resource.
A later admitted installation can reuse the same verified archive; first-use
installation without a preceding preview uses the ordinary acquisition path.

Protected local STL commands (`wireguard-local`, `ipsec-local` and
`carrier-local`) use the same retained exact provider selection as the
running Agent when managed provisioning is enabled and no explicit STL
configuration is selected. They do not install a provider, prepare a mode,
rewrite enrollment configuration, or open the live Journal to resolve that
selection. If no provider has been selected, use the ordinary authorized
preparation workflow; inspect an invalid or foreign profile instead of
substituting another executable.

The private managed-profile directory is included in local Agent snapshot
format 3; retain native binaries, units, dependencies and external materials
separately. See [Recovery](RECOVERY.md). Actual system-wide first-use,
native resource interoperability and traffic still require qualification.
The ordinary companion installation reuses the native installer; a
private-prefix installation fixture is not system-wide activation or
traffic. Automatic Backhaul/FRP shared credential creation/delivery would
require an explicit material authority/lifecycle decision rather than
implicit secret generation from a public reference. Do not treat
preparation or a synthetic provider fixture as native field acceptance.

#### Explicit native engine preparation steps

If acquisition or unit publication fails, retain the receipt, selected
immutable artifacts and already admitted units. Reconcile the exact native
state with unit-status; a repeat of the same plan can reuse an owned fragment
and verified bytes, but never replaces foreign files or an existing output
configuration. If the output already exists, inspect its identity and retain
it, or choose a fresh destination for a new preparation. No partial stage
is an activation or a reason to roll back unrelated native instances.

The lower-level explicit preparation steps remain available:

1. Discover and acquire the selected release/member through the shared
   release actions above, or retain an independently verified existing
   native installation. For Backhaul/FRP, publish the selected protected
   executable and matching role-specific template using the existing
   artifact and `unit-install` / `unit-adopt` actions. Supply a template
   whose native invocation uses that exact executable, the same selected
   state root, account and per-instance config path. Retain the source
   tuple for recovery. A template's bytes and manager registration alone
   do not establish an instance's running identity.
2. Use `nodrix deployment-local -plan /absolute/private/engine-plan.json -action native-engine-prepare`.
   Select the current protected Agent `source`, its exact
   `expected_configuration` (bytes and sha256), a new private
   `directory` and `selections`. Each entry has `component` (`stl`,
   `backhaul`, `frps`, or `frpc`) and `selection` (binary, digest,
   template, template_digest; STL uses only binary and digest).
   Use the acquired member's actual immutable path and digest, or an
   independently selected installed path. For an unconfigured component,
   supply `initial_profile` with the existing Agent native role settings
   (STL IP client, or the native role root, credentials, account, clients
   and observation interval). Selected identity fields are filled from
   the selection; a conflicting supplied identity is rejected.
   Existing profiles retain defaults, instance selections and recovery
   choices: the new tuple is appended only to migration_targets.
   STL has one shared provider; prepare its selected binary/digest while
   retaining its IP client. Install/upgrade STL itself through its native
   installer, not by treating a copied executable as an installed provider.
3. The preparation uses the existing protected configuration publication,
   verifies exact selected artifact/template bytes and observes
   prerequisites. It returns source/configuration identities, selected
   tuple IDs and dispositions. No native instance starts, ownership
   changes, journal initialization, Agent restart or shared-state write
   is authorized by this action. Existing target directories are not
   overwritten; retain the source and use a fresh directory for another
   preparation. For an enrolled Agent, keep the current identity,
   controller selection and TLS paths. Observe existing pending
   operations and native state compatibility, then use an independently
   authorized activation/update with recovery. For STL, coordinate all
   readers/writers before permitting the selected native version to
   upgrade the shared State. Do not roll back only a binary across an
   incompatible State schema. For Backhaul/FRP, use the ordinary typed
   migration below after the new local choices are loaded.


Configure additional eligible local tuples in the optional
`migration_targets` array using the same four fields as an instance
selection; retain any source tuple needed for a future explicit reverse
migration. This is local artifact admission, not remote downloading or
a permission grant. A managed resource's existing Status reports
`engine_selection.selected`, `origin`, `configured_choices` (opaque
selection ID, executable and template digests), and pending migration
identities when applicable. Configuration candidates are not proof of
installed readiness or running versions.

Submit an ordinary authorized typed operation for the exact existing
resource, current fence and writer generation with
`action: "engine_migrate"` and
`engine_migration: {"from":"<selected ID>","to":"<configured target ID>","revision":"<repair_revision from Status>"}`.
The Controller Preview preserves the explicitly selected fence; a changed
fence requires fresh operator selection rather than silent rebinding. For an
incompatible Agent the Controller keeps the migration and its same-resource
successors queued while independent resources can progress. A newer Agent defers an
unsupported migration from an older Controller and retains migration
receipts/local evidence until a compatible Controller is observed. It verifies
the exact retained snapshot, source and target service bindings and
claims before recording the private preparation with the pending
operation. The native effect changes only the selected service and
snapshot ownership identity. It preserves retained configuration and
credential material; the original provisioner inputs are not required.
On verified completion the Journal persists the effective selection and
receipt atomically; subsequent ensure/inspect/repair/remove and runtime
observations use that selection rather than the static default, including
after reopening. Verified retirement clears the effective selection.

An interrupted operation is not automatically replayed or rolled back.
Use ordinary explicit `reconcile` on the same resource to verify the
retained source/target binding and the other stopped unit. Unknown
evidence leaves the operation pending; exactly identified partial state
can be explicitly repaired. A reverse migration is a new authorized
operation with the current revision and the inverse locally admitted
tuple. Verify the actual process and independent payload separately.
Native engine migration uses the complete current Journal without changing its schema or writer binding. Preserve migration receipts and use current-format verified recovery; never reset schema markers. When no protected snapshot is available, the
separate explicit retirement/re-admission path still requires original
material and independently selected replacement configuration.

These machine actions are not a new remote effect endpoint or final
public installer/UI. No mandatory private signing key, forced upgrade,
additional package or automatic account setup is introduced. Follow the
[S2 distribution and prerequisite reuse contract](ARCHITECTURE.md#7-installation-version-negotiation-and-supply-chain).
The actual installed and release acceptance boundaries, including remaining
onboarding, restricted-origin acquisition and independent engine/environment
qualification, are tracked in the [active R1 work item](https://github.com/AChWorks/nodrix/issues/69).
Process-level artifact acquisition/activation is separately reproducible with the
[artifact lifecycle process fixture](../validation/stage-b/README.md). Neither
fixture results nor the private prepared artifact establish public publication
or general installed support.


### Private release-candidate preparation

From an exact clean source checkout, developers can prepare the selected
platform artifact with the existing Go toolchain and Python standard library:

```sh
python3 packaging/build-release.py --version <intended-tag> --channel preview --output /absolute/new/candidate-dir
(cd /absolute/new/candidate-dir && sha256sum -c SHA256SUMS)
```

For repeat builds, set `export SOURCE_DATE_EPOCH=$(git show -s --format=%ct HEAD)`
before preparation to select the same UTC SBOM timestamp. Without it the
SBOM records preparation time. The notice and module archives omit host
ownership and gzip creation time. Compare all assets in separate output
directories with the same revision, version, toolchain and module inputs.
The offline build from the exported tree checks source closure. It has no
Git checkout metadata and can have a different executable digest.

This prepares a raw executable for S2, both release-bound Controller
and Agent launchers on Linux, an exact Git source archive,
binary build information, a CycloneDX module-level SBOM, the selected
Go module source archives, and the license and notice files found at the
linked package/module source roots (including Go, the embedded
Vazirmatn font and Lucide icons). The linked module identities are checked against Go
build information, not inferred from all entries in `go.sum`.
`module-source.tar.gz` contains the exact public module proxy responses
(`.info`, `.mod`, `.zip`) selected by Go, with an inventory of versions,
committed module checksums and member hashes, plus the checksum-bound
`go.mod` metadata needed for dependency-graph verification. It excludes unrelated
module caches, credentials and the Go toolchain. The selected module
sources are separate from the executable used for native installation.

To verify the private candidate and demonstrate a source-only rebuild
without fetching modules, first compare the candidate revision/tree and
SHA256SUMS against the independently accepted source and artifact
identities. Use an already installed matching Go version and Python with
`hashlib.file_digest` and the tarfile data extraction filter (Python 3.13
is the tested developer reference):

```sh
python3 packaging/verify-release-source.py /absolute/new/candidate-dir --go "$(go env GOROOT)/bin/go"
```

The verifier reconstructs the Git tree from the archived tracked file
bytes, paths and executable modes and compares it to the candidate tree
before rebuilding; an internally consistent archive checksum alone does
not prove complete or matching project source. The tree check does not
require Git in the receiving environment or establish publisher trust.
For Linux candidates, the verifier also checks the required Controller
and Agent launcher inventory, regenerates both from the archived shared
template and selected release identity, and compares the exact bytes.
The manifest counts packaged source modules and additional graph metadata
separately; the verifier reports their combined graph metadata count.
The verifier uses a temporary empty module and build cache and only the
packaged local file proxy, with committed `go.sum` checksums. It checks
the rebuilt program/module identity, not binary equality (the Git archive
has no VCS metadata). The compatible toolchain and native compiler/system
dependencies used by that build remain separate. This is build-input
evidence, not an assertion that a complete air-gap runtime installer or
legally sufficient corresponding-source distribution has been qualified.

The intended channel is not a claim of release publication,
supported platform qualification, signature, or final legal compliance.
An incomplete output is marked `INCOMPLETE`; use a new directory for a
fresh attempt. The manifest's `release` object can be used with the
existing `release-acquire` action after the exact digest is independently
accepted. No remote metadata or upload status is fabricated. Publish only
after independent review, applicable corresponding-source and dependency
license review, and Owner release authorization.

For release preparation, retain the exact executable, platform launcher,
manifest and checksums, source archive, module-source archive, build/verification
instructions, build information, SBOM and notices together. The
[AGPL v3 license](../LICENSE) distinguishes Corresponding Source (§1),
non-source distribution (§6) and remote interaction with modified
versions (§13). Make the applicable exact source available with the
distributed executable through the accepted distribution arrangement;
the private rebuild is evidence for this review, not legal certification.
Ensure the documented source and license notices are available through
the actual selected release/mirror arrangements before publication.
Check the actual linked modules and their retained license/NOTICE texts
rather than assigning a license from a module name. For example, the
selected MCP Go SDK v1.8.0 license explicitly retains mixed MIT and
Apache-2.0 contribution terms and CC-BY-4.0 documentation terms; preserve
that exact text in both the selected module source and notices. Review
transpiled/native third-party material as well as module roots (the
selected modernc libc and SQLite notice inventories are included).
The SBOM describes linked Go modules and embedded components, not every
system package in a target host; check actual native shared-library
requirements for the chosen artifact separately.

For an authorized later publication, bind the selected Stable/Preview
tag and platform asset to the accepted revision, tree, byte count and
digest. Make the exact matching source/build inputs and notices
available alongside the executable, including through any chosen
redistribution/mirror arrangement. After publication, independently
read back the actual release channel, asset state, expected size/digest
and availability of the associated source/notices from the selected
official and configured mirror routes; verify retrieved bytes and
qualify installation/update from the accepted source. A local private
preparation or loopback fallback test does not prove public artifact
availability, a live mirror, or final legal compliance.

Native engine binaries are not included in this NODRIX package. The
representative independently acquired versions have separate upstream
license texts: [STL v0.1.41 (AGPL v3)](https://github.com/ach1992/simple-tun-link/blob/v0.1.41/LICENSE),
[Backhaul v0.7.2 (AGPL v3)](https://github.com/Musixal/Backhaul/blob/v0.7.2/LICENSE)
and [FRP v0.73.0 (Apache 2.0)](https://github.com/fatedier/frp/blob/v0.73.0/LICENSE).
Use the existing verified operator-selected acquisition path; a license
file alone does not establish that a particular third-party binary,
dependency set or redistributed mirror archive satisfies all applicable
obligations. If redistributing those artifacts, review the applicable
source and notice obligations and exact upstream build identity separately. No bundled engine or new runtime dependency is implied.

## STL public provider integration (R1 development contract)

The [released STL provider contract](https://github.com/ach1992/simple-tun-link/blob/v0.1.41/docs/CLI.md#versioned-external-provider-contract)
is available from Stable v0.1.41; this is feature availability, not a
mandatory fleet upgrade. Discover the selected verified executable's static
capabilities and exact supported mode/schema. A failed/unknown optional
discovery does not invalidate the existing compatible GRE/IPIP/FOU path.
The capability report distinguishes an advertised native routed WireGuard
creator v3 / Quick Link v5 from implemented NODRIX modes and operational
readiness. Saved intent is decoded from the selected public JSON response,
including committed/pending/retained/absent evidence and nonsecret provider
incarnation/revision; it is not a live interface observation or authority.

The existing native ensure/remove adapter has an optional explicitly
selected provider precondition; an omitted guard keeps the ordinary legacy
operation. A selected guard is never silently dropped if not advertised.
Only exact scoped typed preflight conflict evidence with no host mutation,
State commit, credential provision or partial result is classified as no
effect. It still requires caller reconciliation before a new operation.
Native WireGuard is represented by a distinct public resource shape and
negotiated codec feature. Protected local creator, preview, import and
resume helpers select the advertised default v3 or routed v5 contract,
retain the original private handoff and verify the resulting public
identity. They do not grant central ownership: the existing Journal
adoption operation must explicitly adopt the exact live resource. Normal
managed Ensure uses the provider's guarded repair of the existing saved
identity, not new key creation. Scoped Remove preserves the existing
route/dependency preflight. Route creation verifies that the selected
WireGuard peer's actual AllowedIPs include the destination; route ownership
and cleanup are separate from destination admission.

### Protected native handoff delivery (R1 development)

A Controller owner can authorize a durable transfer of an existing native
protected handoff between two enrolled Agent identities. The sender local
operator selects the exact original file, and the recipient receives the
same bytes in its private Agent state directory. This supports WireGuard,
IPsec (importable Quick Link), WSS, QUIC and MASQUE through their existing
native preview contracts. Spoof Setup Code is a distinct provider contract.
Use the selected compatible STL executable; this does not install or
upgrade a provider, create/import a Link, adopt ownership, or initiate IKE.

For example, create the following selection document on the Controller
(actual distinct enrolled Node IDs and native Link ID must match):

```json
{
  "id": "example-transfer",
  "sender": "node-a",
  "recipient": "node-b",
  "mode": "wireguard",
  "link_id": "lnk_11111111111111111111111111111111"
}
```

```sh
# Controller owner socket: authorize this exact transfer.
nodrix ops -socket "$CONTROLLER_SOCKET" handoff-prepare < selection.json
# Sender Agent socket: same selection plus an absolute private original
# file path in the JSON field "path" (never send the file to Controller).
nodrix ops -socket "$SENDER_SOCKET" handoff-source < source-selection.json
# Controller owner: inspect durable delivery state.
nodrix ops -socket "$CONTROLLER_SOCKET" -id example-transfer handoff-status
# Recipient Agent socket: find its verified private original.
nodrix ops -socket "$RECIPIENT_SOCKET" -id example-transfer handoff-local-status
```

The source selection may be made offline before Controller authorization;
normal authenticated Agent polls automatically coordinate delivery when
both participants are available. Source selection uses the existing local
peer-UID grant boundary (`handoff-send` on the selected STL resource);
local status uses `inspect`. The Controller authorizes the exact transfer
through its existing owner socket. The recipient key is created only when
needed, retained across restart and advertised on the authenticated
management channel. No separate service, operator key exchange, idle
handoff polling connection or new request-size limit is introduced.

The sender revalidates the selected original digest and native preview,
seals the original with standard HPKE and sends only ciphertext and
nonsecret identity metadata. The Controller is trusted to associate the
advertised key with the authenticated recipient; this does not defend
against a malicious Controller substituting that identity/key. The
recipient decrypts, validates the original through the native preview,
and atomically publishes the private original plus an exact receipt.
A lost response can be reconciled without recreating the native handoff
or overwriting a previously received file. The current Controller record
clears ciphertext after acknowledgment; historical database WAL, backups
and storage remnants are not a secure-erasure claim.

Use `handoff-status` to distinguish `waiting_source`,
`waiting_recipient_key`, `waiting_recipient`, `recipient_key_changed`,
`participant_unavailable`, `retired_writer`, `received` and cancellation
states. A delivery receipt establishes the earlier durable receipt of
validated bytes, not current file existence or a native tunnel effect.
Use local status to check current integrity. `handoff-cancel` stops future
coordination; cancellation after publication can be
`canceled_delivery_unconfirmed` because a prior recipient request may have
obtained the envelope. An exact late receipt remains valid evidence.
Cancellation does not remove local originals or roll back native effects.

Keep the sender's original, the recipient's private original and the
Agent's private `<journal>.handoffs` directory (including its receiving
key) with the corresponding local recovery material. The existing offline
`recovery node backup` captures this directory with its journal and
optional spool under the same ownership locks. Format 2 preserves the
exact private files, layout and incomplete-publication evidence when
present; format 1 remains readable and is not evidence of these bytes.
The sender's external native file remains a separately selected
dependency. Keep this local snapshot private; `node prepare` continues
to produce the SQLite-only Controller writer migration artifact.
A lost recipient key cannot decrypt a retained envelope: recover the
original private key, or explicitly cancel/reconcile the previous
transfer and authorize a new transfer ID using the original source file.
An old writer's transfer is not automatically authorized by a new writer.
Do not regenerate tunnel credentials merely to retry delivery.

Use the corresponding existing local WireGuard, IPsec or carrier native
preview/import/resume and managed adoption procedures for the received
file. Manual/offline and independent native paths remain available.
The internal received-material boundary selects the exact retained
receipt (including recipient, epoch, writer and envelope fingerprint)
and verifies the private original before returning a byte snapshot.
The native import adapter reuses the manual provider paths and binds
the reviewed preview to that snapshot, not a later path lookup.
It distinguishes a verified Quick Link public resource from a carrier
invocation receipt; neither alone grants Journal ownership. Historical
local status remains inspectable after writer change.

For WireGuard and IPsec ESP/NAT-T, the existing reviewed Connections
workflow now accepts the public creator inputs. Select the creator side,
endpoint addresses and native options; the Agent generates and retains
the original locally. The existing durable creation stages coordinate
delivery and import automatically after one review, using the exact
verified creator result and receipt, and rechecking current authority
at admission. No new mutation endpoint, independent approval or
mandatory traffic probe is required. The actual verified native
resource is recorded in Journal ownership; no placeholder identity is
adopted. The original remains in private local recovery custody.
The provider-returned creator result is retained with the original
and exact admitted operation before the additional Journal readback;
delivery of that generated source waits for the matching verified
receipt. A transient readback failure can therefore recover the same
result and original, including after offline restore. An uncertain
native outcome is reconciled with retained evidence, not by regenerating
credentials. If IPsec creation loses its result before that evidence is
retained, the outcome remains uncertain rather than inferring the private
material from public endpoints. The guided CLI/TUI shares the reviewed
Connections contract, and correction preserves verified stages while
retrying rejected stages. Qualification covers real PostgreSQL, SQLite,
mTLS, Unix owner API, scoped human Web and delegated HTTPS, HPKE delivery
and offline Agent restore with synthetic native effects. The product
Full/Compact Controller ZIP backup and native restore retain exact
reviewed revisions, resolved operation/receipt history, delivery receipts,
management evidence and the unbound schema marker without changing the
source. This is historical recovery evidence, not successor-writer
activation or installed native/payload acceptance.

The typed reviewed creation backend also supports WSS, QUIC and MASQUE
with the provider's advertised creator/import contract. It reserves the
reviewed public endpoints, requires the negotiated carrier-pairing
capability, and records the actual active native resource rather than
the pre-creation reservation. Recipient admission binds the retained
original and verified sender result; both endpoint roles and the
applicable public identity must match the reviewed pair. The existing
Connections Web and guided CLI/TUI forms share the carrier inputs:
creator and listener endpoints, native ports and applicable public
options. MASQUE HTTP/2 and HTTP/3 share the native port selection; for
system trust, select an existing certificate generation on the listener's
configured Agent certificate store. The Agent resolves only that local
generation; the provider verifies the actual certificate and trust.
Neither the private material nor local paths are sent to Controller.
Native origin selection and manual local certificate paths remain
available in the operator-local provider procedure. The generation
selection does not itself issue or renew certificates.

A lost carrier creator result before durable evidence is recorded
remains uncertain: the native original-resume commands currently use
ordinary Ensure without a guarded original-sender witness. Do not
replay an uncertain effect or infer the original from public addresses.
Recovery from a retained verified result continues through existing
Journal readback. Successor-writer qualification, remaining native operator
coverage and installed bilateral native/traffic acceptance remain open.

### Protected operator-local WireGuard pairing and adoption

Use the existing selected Agent configuration (including its verified STL
artifact) on each node. Run native pairing as the local operator with the
OS permissions already needed by the provider. The Agent does not need
to be connected to the Controller for this workflow. Do not send protected
handoff bytes, preview confirmation, private configuration or credentials
to central jobs, logs, telemetry, or an untrusted transfer service.

For example, the following **illustrative** public creator request uses
documentation addresses and a caller-selected unused stable Link ID.
Choose actual endpoints, UDP ports and optional routed prefixes for the
selected peers; omit the routed prefixes for ordinary native v3 pairing.

```json
{
  "link_id": "lnk_11111111111111111111111111111111",
  "underlay_local": "192.0.2.1",
  "underlay_peer": "192.0.2.2",
  "local": "10.31.0.1/30",
  "peer": "10.31.0.2/30",
  "listen_port": 51911,
  "peer_port": 51912,
  "peer_keepalive": 17
}
```

Keep the local request, public readback and private handoff in
operator-selected protected directories. Example commands use absolute
paths; create the parent directories with suitable local permissions first.
Avoid overwriting a prior review or result (for shell redirection, select
new files with `umask 077` and `set -C`).

```sh
nodrix wireguard-local -config /etc/nodrix/agent.json -action create -request /private/creator.json -handoff /private/link.offer > /private/sender-public.json
nodrix wireguard-local -config /etc/nodrix/agent.json -action preview -handoff /private/link.offer > /private/review.json
```

A create success is verified native public identity, not Journal adoption
or peer traffic. If creation is interrupted or its reply is lost, retain
the original offer and selected Link ID; review the original file and use
`-action resume -handoff /private/link.offer -review /private/review.json`
with the sender's config. Do not retry new creation with a new offer.
If a native crash left the original protected temporary instead of the
final handoff, the same local CLI supports `-action recover-handoff`
for native WireGuard and IPsec Quick Links. Select the original Link ID,
absolute STL crash-temporary path (`-source`) and new absolute private
destination (`-handoff`). Both entrypoints use the same native recovery
command; the backend in the returned receipt is determined by STL, not by
the entrypoint. STL validates the exact pending sender, original file and
credential, reserved namespace and no-clobber publication under its native
locks. NODRIX neither reads nor recreates the secret. Recovering the file
is not activating a Link; review it and explicitly resume WireGuard or
activate the staged IPsec sender as appropriate. After an uncertain
result, inspect both original paths and `-action intent -link LINK_ID`
before retrying. Do not regenerate the original sender.

Transfer the original protected offer using the protected native handoff
delivery procedure above or the operator's independently authorized
private transfer path. Retain the original for reconciliation and restrict
the recipient copy to its local operator. On the recipient:

```sh
nodrix wireguard-local -config /etc/nodrix/agent.json -action preview -handoff /private/link.offer > /private/recipient-review.json
# Review the actual recipient-oriented public addresses, public keys,
# ports and routing before importing the exact reviewed offer.
nodrix wireguard-local -config /etc/nodrix/agent.json -action import -handoff /private/link.offer -review /private/recipient-review.json > /private/recipient-public.json
```

The selected review must match the original bytes and native preview.
Exact import/resume does not regenerate credentials. Neither the offer
nor its confirmation is accepted as a managed Resource. To adopt a
previously created/imported or compatible existing native link, obtain
its exact public readback with `-action observe -link LINK_ID`; this
does not change native state or establish bilateral reachability.

For local adoption, run the Agent with the selected configuration; the
existing owner socket, peer UID grants and Journal apply. Use the existing
`nodrix ops -socket ... -resource stl:LINK_ID local-resource` to inspect
authority, fence, owned intent and pending operation. A fresh resource
uses fence zero. With central authority, explicitly take over first if
local adoption is intended; if already local, use the current fence.
For a fresh resource, for example:

```sh
nodrix wireguard-local -config /etc/nodrix/agent.json -action takeover -resource /private/sender-public.json -operation wg-takeover-1 -fence 0
nodrix wireguard-local -config /etc/nodrix/agent.json -action adopt -resource /private/sender-public.json -operation wg-adopt-1 -fence 1
# Only when the operator intends to return central authority:
nodrix wireguard-local -config /etc/nodrix/agent.json -action release -resource /private/sender-public.json -operation wg-release-1 -fence 1
```

After verified native WireGuard Remove, preserve the original endpoint's
local **public** key. Credential retirement is separate and explicit:

```sh
nodrix wireguard-local -config /etc/nodrix/agent.json -action intent -link LINK_ID
nodrix wireguard-local -config /etc/nodrix/agent.json -action retire -link LINK_ID -public-key ORIGINAL_LOCAL_PUBLIC_KEY
```

The public intent reports retained receipt presence, not key absence.
The exact Link-specific successful-Remove receipt, matching public key,
live resource absence and durable key retirement are STL's responsibility.
A successful `retired:false` receipt means no unlink was needed (native
absence verified); omitted/contradictory receipts or errors remain
unconfirmed. Never supply private keys, retire automatically on Remove or
reuse a retired identity.

Use each actual local endpoint's retained public resource, distinct
operation ID and current fence; check the receipt (including new
`current_fence`) after every step. No implicit takeover or release.
The exact selected-node socket route reuses the existing operation
handler and rejects a mismatched node/epoch before Journal admission;
ordinary `ops local-operation` remains unchanged. An older Agent
without that route can still use existing explicit local operations
with the public resource; no forced upgrade for unrelated operations.
A lost operation reply can be reconciled using the same retained public
JSON, operation ID, fence and actor (or the existing Journal recovery
workflow for an unresolved effect). An exact recorded receipt is
historical evidence. Local authority return synchronizes through the
existing reconciliation channel; central adoption can also use the
ordinary authorized typed Controller operation and exact public resource.

Installed service and independent-node acceptance remain open.
Never read private STL State, regenerate a lost handoff, change AllowedIPs
behind STL or infer peer reachability from saved intent. The existing
independent engine and logical-address ownership model remains authoritative.
Use the [upstream compatibility contract](https://github.com/ach1992/simple-tun-link/blob/v0.1.41/docs/INSTALL.md#current-state-compatibility-and-rollback):
compatible v11 reads are not a mutation; once successful publication writes
State v12, do not strip State fields or use incompatible old readers.

### Existing native Backhaul credential snapshot

Once a Backhaul instance is published, its root-owned marker binds the
exact admitted public spec, selected executable digest and native
configuration bytes. The instance's embedded credential is the existing
protected snapshot; inspection, managed repair and scoped retirement no
longer require re-reading its provisioning file. Changing or retiring the
provisioning file does not silently rotate a running/stopped instance's
credential. Intentional new configuration requires the existing explicit
lifecycle and provisioned material. This does not adopt foreign or
modified configuration, weaken the native process identity check or
establish remote authentication/payload readiness.

## FRP managed native endpoints

FRP uses the existing Agent registry, operation journal, controller queue and
repair revision. It is independent of STL and Backhaul. The structured
resource has engine `frp`, a unique instance ID and exactly one of
`frp.server` or `frp.client`. Examples (illustrative addresses and local
credential references, not default or provisioned values):

```json
{"engine":"frp","instance":"edge-server","frp":{"credential":"edge-token","server":{"control":"192.0.2.10:7000","proxy_bind":"192.0.2.10","force_tls":true,"tls":{"certificate":"edge-cert","key":"edge-key"},"allow_ports":[{"start":8000,"end":8100}]}}}
```

```json
{"engine":"frp","instance":"edge-client","frp":{"credential":"edge-token","client":{"server":"192.0.2.10:7000","enable_tls":true,"server_name":"edge.example","tls":{"trusted_ca":"edge-ca"},"proxies":[{"name":"app","protocol":"tcp","backend":"127.0.0.1:8080","remote_port":8001}]}}}
```

### Native transport and service settings

Choose the connection between nodes separately from each forwarded service.
The advanced fields in paired creation, standalone operations and native edit
use the same typed options as the console and JSON requests. Blanks omit the
corresponding native options. Explicit false and numeric zero are retained
where the provider accepts them. Server UDP port zero disables that listener.

| `frp.client.options.protocol` | Destination and listener |
| --- | --- |
| omitted or `tcp` | TCP `frp.server.control` |
| `websocket` | The same TCP listener. FRP TLS can run inside WebSocket. |
| `kcp` | UDP on the control address at `frp.server.options.kcp_bind_port` |
| `quic` | UDP at `quic_bind_port`. Upstream v0.73.0 uses a wildcard local socket regardless of the client source field. |
| `wss` | Dial an existing TLS endpoint forwarding WebSocket to frps. The [upstream WSS fixture](https://github.com/fatedier/frp/blob/v0.73.0/test/e2e/v1/basic/client_server.go) uses separate termination. |

For WSS configure the client dial override, expected server name and trust
for the TLS endpoint. Keep the unwrapped hop private. Requiring another
FRP TLS layer on that listener prevents this setup. NODRIX neither installs
a terminator nor changes TLS policy. Use WebSocket with FRP TLS for a
direct encrypted connection. KCP and QUIC each need a distinct UDP socket.
The paired form defaults the selected UDP port to the TCP bind number.
A manual dial address takes precedence, including a translated port.

For example, keep the server control socket above and add
`"options":{"quic_bind_port":7001,"udp_packet_size":1500}` to the server.
Set the client server address to `192.0.2.10:7001` and add
`"options":{"protocol":"quic","wire_protocol":"v2","udp_packet_size":1500}`
to the client. Check release support on both sides. Wire version defaults to
the selected binary's choice. FRP v0.71.1 rejects explicit system CA trust,
which v0.72.0 and v0.73.0 accept. Existing binaries remain operator-selected.

- Per role, configure TCP multiplexing, keepalives, pools, heartbeat, QUIC
  timing and stream limits, and matching UDP packet sizes. The server also
  has per-client port limits, user connection timeout and detailed errors.
  The client supports dial timeouts and the custom TLS first-byte setting.
- Each enabled or disabled proxy can carry its own `options`, for example
  `{"enabled":true,"use_compression":true,"use_encryption":true,"bandwidth_limit":"1MB","bandwidth_limit_mode":"server","health_check_type":"tcp","health_check_interval":5}`.
  HTTP checks can use `health_check_path`. Keep credentials out of paths.
  Select PROXY protocol v1/v2 only for a compatible backend. Disabled proxies
  stay editable and are excluded from registration selection and suggested
  service checks. A provider health check is independent of path monitoring.
- FRP options negotiate `frp_options_v1` and command v14, including replacement
  targets, material creation and lifecycle operations. Older peers cannot run
  an option-stripped command. The transport setting `tcp_mux` controls stream
  multiplexing independently of TCPMux proxy routing. Visitors, plugins,
  OIDC and new secret-bearing fields remain separate.

#### Shared FRP listeners

Use server options `vhost_http_port`, `vhost_https_port` and
`tcp_mux_http_connect_port`. Set `subdomain_host` for short names.
HTTP and HTTPS can share the same control socket when bind addresses
match. For encrypted TCP control sharing with HTTPS, explicitly set
`disable_custom_tls_first_byte` to false on frpc so ordinary TLS selects
the SNI route. TCPMux needs its own HTTP CONNECT listener. Set
`tcp_mux_passthrough` if the backend needs the CONNECT request.

In the panel or guided CLI select the proxy type and enter domains and
HTTP path prefixes as CSV lists. The API uses a per-proxy `route` object,
for example `{"custom_domains":["web.example.org"],"locations":["/app"],"host_header_rewrite":"backend.example.org"}`.
Use `subdomain` for a short name. Omit the dedicated remote port or use 0.
HTTPS passes TLS through to the backend, which supplies the certificate.
Registration compares a digest of the selected public route. A TCP socket
check tests the shared listener only. Exercise each host and path separately.
Routing requires `frp_routing_v1` and command v15 on affected operations.

Server `allow_ports` is optional; an omitted or empty list preserves native
FRP registration policy. Explicit ranges are compact local TCP and UDP
reservations against conflicting managed claims; they do not create sockets,
guarantee remote registration or exclude unmanaged native clients. For TCP and UDP,
`remote_port:0` requests native dynamic allocation. Client intent is not a
server-side reservation. Observed server sockets identify that process's
local listeners, not a named remote proxy, authenticated remote peer or
verified application path. `proxy_bind` inherits the control address when
omitted. Source binding is optional. For new native client snapshots,
omitted `login_fail_exit` is omitted from FRP JSON, so the selected native
release owns the default; explicit true (exit) and false (retry) remain
available. A complementary reviewed FRP pair with an omitted or explicit
exit setting admits the selected server before the client; independent
clients and explicit retry remain available without an added peer probe.
TLS configuration is explicit; TLS without an appropriate trusted CA or system
trust does not establish the selected remote identity. No new proxy admission
service or mandatory range policy is introduced.

The Agent's optional `frp.server` and `frp.client` configuration sections
each accept the existing native-service runtime fields: absolute binary,
root, credentials, systemctl, template, optional client SS path (required
for server); executable and template SHA256, service UID/GID and positive
observe_interval. They can be configured separately. Role-specific templates
are supplied under packaging/systemd, with distinct role accounts and roots.
A local administrator provisions the accounts, trusted executable/template
and protected credential material; these templates do not perform
installation. Token, certificate/key and CA fields reference local material
IDs. Published protected snapshots survive removal of original material
references; different intended material requires explicit retirement and
replacement, not an implicit update. The same-role owned process and
configuration are verified by exact digest/identity; repair or removal
does not operate on foreign artifacts. Recover ownership or reconcile
orphaned instances before reusing a lost-journal resource ID across roles.

Enable `"frp_runtime":true` in the existing telemetry configuration for
advisory local runtime collection. FRP server readiness requires its
verified TCP control listener, each configured UDP control listener and
each separate virtual host or CONNECT listener. Client readiness is local process only.
Both peer and service health remain unmeasured. Use independently executed
TCP/UDP evidence with exact dependency references to assess a path. Role
artifact discovery and FRP runtime/probe observations negotiate
`frp_native_v1`. The existing data-dependent SQLite compatibility boundary
also protects these new typed records: incompatible old readers refuse
only after an incompatible durable record has been stored. The old
Controller cannot dispatch unsupported effects through a new Agent or
acknowledge an unsupported extended telemetry record. Retained attempts
are not silently discarded or downgraded. Structured operations use the
existing queue, authorization, inspection and reconciliation contracts.
Optional registration observation is an extension of the same managed
server Resource, not a separate service or a proxy ownership registry.
A selected server may specify
`"registration":{"bind":"127.0.0.1:7500","credential":"edge-admin"}`.
The bind is explicitly selected, numeric and loopback-only; the example
port is not a default. The local reference names a private JSON material
file containing `user` and `password`. FRP requires these native admin
authentication fields in its protected instance configuration. They are
materialized only in the protected local snapshot; they are not carried
in commands, observations or diagnostics. The native admin interface is
not a NODRIX API or read-only native account; do not publish it externally.
The selected local TCP bind uses the existing claims. Clients may optionally
set `client_id` and `user`; omitted fields preserve native behavior.

The existing FRP runtime collector verifies the exact owned process,
configuration snapshot and established local TCP socket before sending
authentication to the selected native registry. Its paginated observations
retain typed identity/session, name/protocol, phase and either an observed
port or a public route digest (`route_sha256`). Observed churn marks a
snapshot incomplete. These observations are not atomic. An explicitly selected server and client revision plus proxy name
can be assessed against the exact observation as matched, historical,
ambiguous, not observed or unavailable. A match is advisory correlation:
not remote ownership, authentication of the intended client, an admission
policy or payload/path health. Existing observation history and freshness
qualification remain independent of this comparison.

Registration configuration and explicit native identity fields negotiate
`frp_registration_v1` in addition to `frp_native_v1`. Commands carrying
only these extensions use command encoding version 2. Ordinary commands and the
session/receipt envelope retain version 1. A lossy old decoder cannot
execute a projected version-1 intent. Exact incompatible attempts are
retained; see the existing data-dependent rollback boundaries.

Use **Operations → New operation → FRP** to prepare a server or client.
Select role-specific endpoint settings, local material references, optional
registration/TLS settings and repeatable port ranges or proxies. Zero or
blank TCP/UDP remote port selects native dynamic allocation. Preview/submit retains
the existing exact writer, fence and signed operation identity. The STL
form likewise exposes the existing UDP port only for GRE/FOU. Protected
WireGuard pairing remains its separate native local workflow.

From **Connectivity → FRP → Diagnosis → FRP registration**, choose an
exact opposite-role recorded endpoint (central or returned), and then a
configured client proxy. The page shows the exact record revisions,
correlation result, observed remote port where qualified, acquisition and
receipt provenance and independent age/authority states. Leave historical
observation fields empty to use causal retained selection, or choose the
server history stream, sequence and SHA256 explicitly. A stale historical
match is still a historical comparison; an ambiguous retained head never
becomes a match. Peer/service health remains unmeasured.

The equivalent read-only owner-local API is
`POST /v1/monitoring/frp-registration` and structured CLI is
`nodrix ops -socket /absolute/controller.sock frp-registration` with one JSON
query on stdin. Query fields are `Server` and `Client` (the existing
InspectSelection identities: node, resource, source, operation_id, fence,
epoch, writer_generation), `Proxy`, optional `Observation` (Node, Epoch,
Resource, Stream, Sequence, PayloadSHA256), and optional `Policy`
(DiscoveryPolicy durations in nanoseconds). It uses the same local owner
authorization and request budget as diagnosis. It neither probes the
network nor admits any operation. Native inter-node and installed evidence is separate; only the
representative core journey in [ROADMAP](ROADMAP.md) is an R1 gate.

## Directional reachability and contextual diagnosis

**Monitoring → Reachability** lists retained probe scopes by initiating node,
target and protocol. Location/network/ASN labels are configured assertions,
not inferred geographic location. A test in each initiation direction is a
separate definition; an echo or TCP connection requires a response and does
not prove independent one-way traffic. No reply is not proof of a down node.
Contact, local runtime requirements, probe outcome, and freshness are
separate. Probe elapsed time includes the entire attempt; it is not wire RTT.

**Doctor** opens an exact resource revision. Its findings include uncertain
coverage and the linked attempts on this page. Inspect opens the supporting
evidence. Declared membership and paired-node links are context only.
Repair review requires an eligible current observation and the existing
permission. Viewing the report or preview never submits a repair.

After a host reboot, old clock stamps cannot establish current freshness.
At startup the Controller reads the accepted sequence of each stream in
its epoch once. A verified poll after this read can establish that a new
acquisition follows those retained samples. This does not refresh them.
Until fresh evidence establishes order, expect partial or unknown results.
A delayed publication outside the snapshot still needs independent proof.

Add optional definitions inside Agent `telemetry.reachability`, for example
(the addresses/labels below are illustrative; use only authorized destinations):

```json
{
  "parallelism": 2,
  "probes": [
    {
      "interval": "30s",
      "spec": {
        "id": "site-a-to-b",
        "kind": "tcp",
        "layer": "underlay",
        "target_id": "site-b",
        "address": "192.0.2.20",
        "port": 443,
        "source_location": {"group": "region-a"},
        "target_location": {"group": "region-b"}
      }
    }
  ]
}
```

The existing sample timeout bounds each scheduled attempt. Configure positive
intervals and suitable concurrency (default one); the scheduler uses an
oldest-due heap and never overlaps scheduled acquisitions of the same probe.
It shares the existing collector, spool, authenticated publication, exact
ACK, and retention. A slow probe does not block native management. Without
the optional section, no such traffic is generated.

**Wire compatibility and ordinary Controller rollback.** The authenticated
poll advertises `telemetry_kinds` and optional `telemetry_features`.
`probe` alone establishes only kind-level support. The
`probe_dependencies` feature advertises typed support for nonempty
`spec.dependencies` and directed route dependencies, including a singular
route dependency. Legacy singular STL/Backhaul definitions keep their wire
identity. The extended canonical spec digest and full original observation
must not be rewritten for an older receiver. These advertisements are
advisory: actual admission and exact ACK remain authoritative; a missing
hint does not disable local acquisition or prevent sending to a working peer.

Upgrade the receiving Controller before relying on extended observations.
Ordinary Controller downgrade after their activation is **not transparent**:
the older probe decoder can reject the exact observation with HTTP 422,
even though it advertises `probe`. Older typed retained readers (including
Probe detail and consumers selecting that shape) may also fail on already
retained observations; raw history and digest remain readable. Pausing
future acquisitions does not remove already pending or retained shapes.
No upgrade is forced and no incompatible evidence is transformed.

After a valid extended observation receives HTTP 422 and the last
authenticated poll lacks the feature, the Agent reports the missing
shape capability, actual HTTP status/request ID, exact stream, sequence
and digest, and keeps the existing durable in-flight snapshot. It is not
a conflict latch; retries continue during normal management idle windows.
The same FIFO stream cannot advance other observations behind that head
until an exact ACK; independent management, local acquisition and other
Agents continue. The existing configured buffer budget can still evict
ordinary queued records during a prolonged interruption; cumulative
`dropped` counts local capacity eviction (not proof of remote loss).
The one prepared snapshot survives ordinary queue eviction and restart.
No new quota, automatic discard, fabricated ACK or sequence change.

Recovery: preserve the Controller database and the Agent journal/spool
(including its pending snapshot). Inspect the Agent delivery warning and
Controller request ID, node stream status/accepted frontier, and
configured buffer accounting. If needed, stop only the affected Agent
normally and use the existing offline `nodrix recovery node backup
-config /absolute/agent.json -artifact /private/new-directory` before
any deliberate state replacement; take a native Controller backup as
appropriate. Restore a compatible Controller executable against the
same authorized writer/database/epoch, not a stale database snapshot.
Resume normal Agent synchronization and verify the exact pending
sequence/digest in raw history, accepted frontier, and subsequent queue
drain; confirm the typed reader is available. Use the existing explicit
reconciliation path for a real identity conflict, not routine downgrade.
Assess any actual capacity eviction; no recovery procedure can recreate
unretained observations. If rollback must remain in place, plan for this
known unsupported extended-shape boundary and loss risk; keep the data
and use a compatible reader/receiver for recovery. Local scheduling
controls and the existing buffer budget remain operator choices.

Kinds: ICMP (system ping or optional absolute `ping_binary`), TCP connect,
TLS with system trust and hostname verification, HTTP/HTTPS expected status
(default 2xx; no redirects, body retention or environment proxy), UDP echo
(requires matching nonce responder), DNS (explicit resolver, A/AAAA question,
matching reply, TCP fallback on truncation). Address is numeric; optional
`bind_address` and `interface` constrain the source. ICMP resolves a
requested device/VRF and IPv6 scopes on the Agent before invocation.
Bound ICMP requires a ping executable with the iputils binding contract
(recognized with its version report); an ambiguous device token, missing
device, conflicting scope or unsupported binding tool is reported as
unavailable, never as a successful unbound measurement. A custom executable
path remains supported, including unbound probes. No ping implementation
is installed or upgraded automatically. The exact combined device/source
contract is tested with the installed iputils version. For socket probes,
observed local address family and any requested source address must match;
IPv6 address equality is canonical, and scoped link-local alias normalization
requires the actual Agent-side interface identity. This does not establish
an observed interface or end-to-end route. A binding failure is not target evidence. Host is a DNS question or HTTP/TLS identity, not a new
resolved destination. HTTP paths are literal non-secret paths; never put
credentials, tokens or private client config in a probe definition or label.
Use the existing authorized operator config path to edit definitions. Invalid
probe definitions identify the affected index, safe ID and validation cause.
Common collector settings remain a shared prerequisite. A malformed optional
source disables only that source; invalid reachability-wide settings disable
reachability, while independently valid probe definitions continue when
another probe is malformed. All definitions with the same ambiguous ID are
excluded; no arbitrary duplicate wins. The same validated definitions serve
scheduled and local on-demand measurement. Startup diagnostics identify
disabled sources/definitions without retaining invalid field values. An
explicitly invalid STL selection does not enable STL sampling by default.

Optional `service` and `path` object references have `id` and `revision`.
An optional `dependency` binds the declared probe to a specific managed
resource revision using `node`, `epoch`, `resource`, `fence` and
`spec_sha256` from the selected native record. These are declarations;
neither the binding nor a success proves the complete traffic route. The
contextual **Connectivity → Diagnosis & recovery** page resolves the exact
desired/returned record and links retained dependent observations. It
qualifies both source and receipt freshness, shows native component
requirements and suggests next checks. It does not perform automatic repair.
Native inspection and a new operation draft reuse the existing operator
workflow and fences. No successful repair is inferred from an inspection,
configuration change, or single observation: verify actual service traffic.

The list is a paged catalog of retained observations, not current Agent
configuration inventory. Historical label/dependency indexes find scopes;
the selected observation must still match, and no current verdict is derived
from an ambiguous or stale selection. Page membership, complete retained scope selection and exact selected
bytes share one read-only repeatable-read snapshot. Pages remain
independent across separate requests. Pruning removes both raw observations
and their derived index projections. Read windows are advisory.

```sh
nodrix ops -socket /run/nodrix-controller/api.sock -source-group region-a -target-group region-b -probe-kind tcp probes
nodrix ops -socket /run/nodrix-controller/api.sock -node NODE -id site-a-to-b probe
nodrix ops -socket /run/nodrix-controller/api.sock diagnosis < selected-record.json
nodrix ops -socket /run/nodrix-agent/api.sock -id site-a-to-b local-probe
```

Controller routes: GET `/v1/monitoring/probes`, GET
`/v1/nodes/{node}/probes/{id}`, POST `/v1/monitoring/diagnosis` (read-only,
JSON `selection` with exact node/resource/source/operation_id/fence/epoch/
writer_generation). The local Agent POST `/v1/probes/{id}/measure` requires
the existing `inspect` grant for `probe:<id>`; it runs the effective
definition (including a paused schedule) and returns direct evidence, not
a retained publication. GET `/v1/probes/{id}/definition` exposes effective,
managed and local definitions, conflict/retirement state and exact revision
under the same grant.

Managed probe definitions use the existing owner operation workflow and
Agent journal, not a separate scheduler or command queue. A verified
configuration receipt is not evidence of measurement success. Example
operation input for an enrolled node (use the intended reachable endpoint):

```json
{
  "id": "probe-create-site-a",
  "node": "NODE",
  "action": "ensure",
  "resource": {
    "engine": "probe",
    "instance": "site-a-to-b",
    "probe": {
      "spec": {"id": "site-a-to-b", "kind": "tcp", "layer": "endpoint", "address": "192.0.2.10", "port": 443},
      "interval": "30s"
    }
  }
}
```

Use the existing preview and submit commands. Updates use the exact
`previous_probe_revision` from the current configuration receipt or
authority record; set `paused` on the definition to suspend scheduling.
Removal uses the exact previous definition and revision, retains a
tombstone, and leaves observation history untouched. Adoption requires an
exact local definition match; local authority uses the existing fences.
If a local file changes after adoption, the Agent reports conflict rather
than silently replacing the local definition. Scheduling requires valid
local telemetry configuration. Local definition inspection:

```sh
nodrix ops -socket /run/nodrix-agent/api.sock -id site-a-to-b local-probe-definition
nodrix ops -socket /run/nodrix-controller/api.sock -node NODE -resource probe:site-a-to-b authority
```

For an explicit central run, submit the same typed resource with action
`measure` and the exact effective revision in `previous_probe_revision`.
This read-only attempt can run against a paused or local-only definition;
it does not mutate desired configuration or wait for a periodic schedule.
The existing job receipt contains the typed `probe_result` and original
configuration revision, including real outcome, timing and source evidence.
A verified receipt means the attempt completed, not that the target was
reachable. The ordinary jobs history retains these explicit results
independently of periodic telemetry retention. Use the actual job ID to
request cancellation via `nodrix ops -socket /run/nodrix-controller/api.sock -id ID cancel-measurement`.
Cancellation is requested until a terminal Agent receipt arrives; an
already completed result is not rewritten. Interrupted acquisitions
remain uncertain and require a new explicit attempt. This is not a
configuration mutation or a synthetic scheduled observation.

**Monitoring → Reachability → Probe definitions** provides the structured
owner form, exact-revision actions, latest central configuration and explicit
measurement jobs, and links to retained observations. Reports distinguish
local-only definitions, managed definitions, conflicts, retired definitions,
unknown catalog and the independent desired/returned records. A report is
advisory, not a live status or an authority grant. Its timestamp is the
Controller receipt or unchanged-digest confirmation. The Agent publishes
changed snapshots on optional authenticated poll opportunities independently
of native management. Older or disconnected peers do not prevent local use.
An exact catalog containing FRP dependencies (managed, local or effective)
requires the negotiated FRP resource codec for publication and unchanged-
digest confirmation. A legacy peer cannot refresh the retained report:
the Agent preserves its full local snapshot, defers the incompatible
publication, and resumes exact publication or confirmation after a compatible
session. Independent management continues. Compatible-only catalogs keep
their ordinary publication and confirmation behavior.
The Controller retains only the latest advisory snapshot, rejects out-of-order
publication, and never changes authority or desired state based on it.
Use the same read API through the owner CLI:

```sh
nodrix ops -socket /run/nodrix-controller/api.sock -node NODE probe-definitions
nodrix ops -socket /run/nodrix-controller/api.sock -node NODE -id site-a-to-b probe-definition
```

A definition may declare service/path identity and revision, a legacy
single native `dependency`, and any additional exact `dependencies` (STL,
Backhaul and directed route resources). Component identities bind node,
epoch, resource, fence and specification digest. The structured form uses
the same typed contract. Duplicate or competing revisions for one
component are invalid; missing and retired records do not block measuring
an otherwise valid definition. Definition detail compares each declaration
to current-fence management records in one snapshot; central verified
mutations supersede earlier returned state at the same fence. Local
authority and missing records remain unknown. The existing Backhaul
monitoring consumer optionally accepts `RelatedProbes` (a paged ProbeQuery)
and derives the selected service/path and native component scope from its
actual typed intent. Selected retained observations can match all, some,
or no declared components; a changed revision remains distinct from an
older matching observation. This is declaration/record correlation only:
no path traversal, runtime health, simultaneous acquisition or workload
delivery is inferred.

See [public connection checks](#public-connection-checks) for optional
external measurements. Dedicated path/MTU/throughput qualification,
alert policy, automatic failover and PasarGuard integration remain separate
work.

The same native owner socket supports structured CLI (JSON stdout, errors on
stderr/nonzero exit, native typed JSON stdin for writes). Select the actual
service socket configured for the authorized local operator. Example:

```sh
nodrix ops -help
nodrix ops -socket /run/nodrix-controller/api.sock overview
nodrix ops -socket /run/nodrix-controller/api.sock -limit 25 nodes
nodrix ops -socket /run/nodrix-controller/api.sock -node NODE resources
nodrix ops -socket /run/nodrix-controller/api.sock -node NODE jobs
nodrix ops -socket /run/nodrix-controller/api.sock -node NODE capacity
nodrix ops -socket /run/nodrix-controller/api.sock -id OPERATION_ID job
nodrix ops -socket /run/nodrix-controller/api.sock preview < command.json > prepared.json
nodrix ops -socket /run/nodrix-controller/api.sock submit < prepared.json
```

Use the returned next_cursor with the same filter and writer. List reads are
repeatable-read snapshots per request, not a transaction across pages. Malformed
or ambiguous filters are rejected; an unavailable or incomplete list is not
a successful empty result. Preview
does not reserve an authority fence or test network effects; review the exact
typed command before submission. The queue rechecks writer, node, authority,
and immutable operation identity. A prepared CLI request uses the same local
UID identity on submission. See `internal/protocol/types.go` for typed
resource and operation schema. Existing native direct enqueue remains
available; Web review is not an added API-wide approval requirement.

For paginated lists, `nodrix ops -help` shows the filters by action.
Use exact `-node` on nodes, services and other node-scoped lists.
Use `-engine` on resources or jobs to match the engine component of
the recorded scope. For jobs and path runs the CLI flags `-from` and
`-until` correspond to `since` (inclusive) and `until` (exclusive) in
the API and MCP. Supply RFC3339 timestamps. Keep the same filters
when continuing with `-cursor`. Use `-state active incidents` to exclude
resolved and never-opened domains. An unrelated option such as
`-engine frp probes` returns an argument error before sending a request.

```sh
nodrix ops -socket /run/nodrix-controller/api.sock -state active incidents
nodrix ops -socket /run/nodrix-controller/api.sock -node west nodes
nodrix ops -socket /run/nodrix-controller/api.sock -engine frp jobs
nodrix ops -socket /run/nodrix-controller/api.sock -source east -direction a_to_b -workload tcp path-runs
```

CLI failures retain a safe JSON error response on stdout when available,
and report structured diagnostics on stderr with a nonzero exit status.
The diagnostic distinguishes request rejection, read/request failure and
unknown submission outcome, with HTTP status and request ID when available.
For an unknown submission outcome reconcile the original operation ID; do
not infer that the request was never admitted from a transport failure.

The Controller's local API adds GET /v1/overview, /v1/nodes,
/v1/resources, /v1/jobs, /v1/nodes/{node}/telemetry/capacity; and
POST /v1/operations/preview, /v1/operations/submit,
/v1/resources/inspect. All use existing Unix peer authorization. No new remote listener is needed. Discovery adds only an optional typed telemetry kind to the existing protocol and the local read endpoints above. Existing inventory,
authority, job detail, telemetry history/stream, registration and revocation
endpoints remain. Agent-local operations and resource queries use its own
authorized socket. The CLI is not a remote connection broker.

The panel serves embedded licensed Vazirmatn v33.003 for Persian. Its original
SIL Open Font License notice is bundled beside the asset. Language and theme
are local preferences. Save feedback identifies the actually saved policy or
queued operation; retained safe draft values and current revision are distinct
on a conflict. The token and custom Telegram API URL are never echoed in an
error draft. Switching language on a prepared review or failed form preserves
the safe view context without replaying the underlying write. The resulting
view retains the original operation or diagnostic identity.

## Operational logs and native retention

In **Operations**, filter by `rejected` and `uncertain`
separately. For example, run
`nodrix ops -socket /run/nodrix-controller/api.sock -state rejected jobs`,
then repeat with `-state uncertain`. The `jobs` catalog operation accepts
the same individual states.
For an uncertain job check current state before considering a retry. For
a rejection inspect the receipt and settings. Job details require the
corresponding grants.

Use **Operations → Rejected or uncertain** for both
states together. You can also filter jobs by creation time.
The local CLI accepts `nodrix ops -socket /run/nodrix-controller/api.sock -state attention jobs`.
Add RFC3339 `-from` and `-until` before `jobs` for an inclusive start and
exclusive end. The HTTPS API and MCP share the same `jobs` input, e.g.
`{"state":"attention","node":"alpha","since":"2026-12-01T00:00:00Z","until":"2026-12-02T00:00:00Z","limit":25}`.
Keep the same filters for cursor pages. Summaries suggest
`next_action` values `review_receipt` or `verify_current_state` where relevant.

The application emits structured diagnostics to stderr; packaged systemd
units use the native service manager's output routing. There is no separate
NODRIX log daemon, database or file rotation service. Inspect the effective
unit on the actual host (including overrides) rather than assuming that all
logs reach the default journal. Use the existing authorized local account;
this workflow does not grant journal access or change service permissions.

Select the exact Controller, Agent, network-restore or engine instance unit.
Packaged examples are `nodrix-controller.service`, `nodrix-agent.service`,
`nodrix-network-restore.service`, and instances of the packaged Backhaul
and FRP templates. A customized template can have another name. For a
deployment worker use the actual transient unit returned by its retained
plan/submission, not a guessed name.

```sh
systemctl show "$UNIT" --property=Id,LoadState,ActiveState,SubState,MainPID,FragmentPath,StandardOutput,StandardError,LogNamespace
journalctl --unit "$UNIT" --since "$SINCE" --no-pager -o short-iso-precise
journalctl --unit "$UNIT" --since "$SINCE" --no-pager -o cat
journalctl --unit "$UNIT" --follow
```

Choose SINCE as an actual timestamp or relative time understood by the
installed journalctl. The second output form retains the application message
(the structured JSON when emitted); other native output may be plain text.
Follow until the observation is complete. Use the selected log namespace
where the effective manager configuration routes output there. Absence of
journal entries may mean unavailable access, a different output destination,
rotation, an absent process or a different boot; it is not proof of success
or failure. The service exit/result and native readback are separate evidence.

Correlate timestamps, node/epoch, request/trace and operation identity,
diagnostic stage/class/cause and native unit/process state with the actual
retained Controller/Agent record. For uncertain admission or activation,
inspect the existing receipt/worker status before deciding whether to retry.
Preserve unique failure evidence before any retention action. Treat raw
native output and configuration as potentially sensitive; share only
necessary excerpts with credential material redacted. Do not copy private
keys, join secrets, DSNs or protected recovery files into diagnostics.

Use the host's existing journald policy rather than adding an application
log-rotation task:

```sh
journalctl --disk-usage
systemd-analyze cat-config systemd/journald.conf
```

These observations are journal-wide, not per-NODRIX-unit accounting; the
second requires a systemd version supporting cat-config. Inspect the actual
host's journald.conf and drop-ins otherwise. Native Storage, SystemMaxUse,
RuntimeMaxUse and MaxRetentionSec settings are operator-selected shared
host policy, not NODRIX defaults or mandatory requirements. Native rotation
can be requested by the authorized host administrator with journalctl's
rotate operation if needed. Vacuum operations delete archived journal data
across services in the selected journal/namespace, not only NODRIX entries;
do not perform them solely to clear a NODRIX service or without the host's
retention decision and preservation of needed evidence. Do not manually
truncate journal files. If the actual unit routes output to an independently
managed file or sink, use that destination's native retention mechanism.

The Agent SQLite journal, durable operation records, Controller PostgreSQL
data, telemetry spool/history and backup archives are not service log files.
Their lifecycle uses the existing application storage/retention and
[recovery](RECOVERY.md) contracts; journald rotation must not be replaced
with deletion of these records. No new retention period, automatic deletion,
permission or installed-host claim is introduced by this guidance.

## Delegated HTTPS API and MCP (R1 development contract)

The optional machine listener is independent of the Agent mTLS listener,
the owner Unix socket and the human Web session. Both remote transports
invoke one typed catalog of native Controller operations. It is disabled
unless explicitly enabled in the selected Controller configuration. Select
an HTTPS address and independently provisioned certificate/private key paths
under the existing operator authority, for example:

```json
"remote_access": {
  "enabled": true,
  "listen": "127.0.0.1:9443",
  "cert": "/absolute/path/to/api-cert.pem",
  "key": "/absolute/path/to/api-key.pem"
}
```

This is a configuration fragment, not an instruction to expose an existing
host. Integrate it with the selected Controller config and activate via the
approved deployment procedure. Use a certificate trusted by the client;
do not disable certificate verification. Native request bytes and timeout
settings also govern the optional listener. If its startup fails, the
Controller logs the separate failure without disabling its management
plane. Observe the actual ready address and verify access.

### Client grants and credential lifecycle

The existing local owner retains sole access to client admission via the
verified Unix socket. Prepare an exact change before applying it, so a lost
response cannot lose the newly generated bearer or create a second change.
Example protected selection JSON for a read-only client:

```json
{
  "id": "inventory-reader",
  "grants": [
    {"operation":"nodes","node":"*","resource":"*"},
    {"operation":"resources","node":"node-a","resource":"*"}
  ]
}
```

Choose actual node/resource IDs. Explicit `*` matches all values of that
dimension. Each grant is a conjunction; rows do not combine across node,
resource, operation or action. An empty action selects non-command
operations, not native mutation actions. Command previews and submissions
need their respective operation grants with the exact action or `*`. For a
route operation authorize the selected route and attachment; probe and path
operations check participating dependencies. A whole-node or Controller
aggregate uses the corresponding wildcard scope. An explicit empty grant
list grants no operations. `expires_at` is optional RFC3339 UTC time; no
forced lifetime or client count is imposed.

```sh
nodrix access -selection /absolute/private/selection.json -output /absolute/private/new-issue issue
nodrix ops -socket /absolute/controller.sock access-save < /absolute/private/new-issue/change.json
nodrix ops -socket /absolute/controller.sock -id inventory-reader access-client
nodrix ops -socket /absolute/controller.sock access-list
```

Preparation produces a private new directory containing the exact
`change.json` and, only for issue/rotation, a `token` file. It does not
contact the Controller. Supply the retained request to the local owner
socket after review. Keep the token private; neither argv, CLI output nor
database metadata contains the bearer. PostgreSQL retains only its SHA256
digest and grants. The local TUI offers equivalent preparation and selected
admission actions. Read the client revision before editing. For rotation,
use `issue` with `expected_revision` and the intended complete grant list;
for a grant-only change, use `edit` with that revision and the complete
list. Revocation selection contains only `id` and `expected_revision`;
prepare with `revoke` and submit the retained file to `access-revoke`.
Reconcile an unknown outcome through the selected client and exact
revision; retry the same retained request, never generate another revision
merely because the response was lost. Revocation/rotation rejects subsequent authorization checks, including
new calls on an existing MCP connection. An invocation that has already
passed its authorization check can finish; this is not cancellation of
in-flight requests or durably admitted native jobs.
A restored Controller configuration does not reopen the archived access
listener; the new writer does not authenticate archived client grants.
Select and issue fresh credentials explicitly for the new writer.

### Machine consumers

Authenticated `GET /v1/api` exposes the typed operation catalog and input
schemas. Call `POST /v1/api/{operation}` with a single JSON object and
`Authorization: Bearer <token>`. MCP uses Streamable HTTP at `/mcp` with
the same bearer and catalog; no OAuth issuer or Gateway is required.
Discovery does not confer authority. Select client permissions for the
actual operations and scopes, not an assumed local UID. The JSON result
includes a correlation request ID, outcome and typed result/error.
`completed` describes the call, not completion of native effects; admitted
jobs must be reconciled by exact job/run/plan identifiers. A
`submission_unknown` outcome is not proof of failure or success. The
server performs no implicit retry. No raw shell, arbitrary path proxy,
local privilege delegation, credential readback or backup payload download
is provided by this catalog.

Core coverage includes scoped node/resource/job browsing, exact retained
state, capabilities/capacity/history/probes, diagnosis, FRP registration,
typed operation preview/submit/inspection, path preview/submission/status/
ranking, route transitions, node enrollment and remote Agent update,
incident/delivery metadata and Controller storage inspection. Global list
operations require grants over the scope they return; selected exact reads
perform narrower checks. Doctor's optional historical operation selection
returns no retained history for an ID outside the client's diagnosis scope,
just as for an absent ID; authorized records retain native mismatch evidence.
The authoritative operation names and schema are
the live catalog. Recovery metadata operations `recovery_catalogs`,
`recovery_catalog` and `recovery_backup` use the currently configured
backup catalog selections; grants use `backup_catalog:<catalog-id>` as
the resource and the Controller node wildcard. Discovery returns opaque
catalog IDs, browsing selects a catalog and optional page limit/cursor,
and detail selects the exact backup ID. Archive state and retained
operation/delivery metadata are separate; arbitrary local paths, archive
contents, credential material and provider destinations are not exposed.
Public-listener and field qualification remain distinct from the local
fixture evidence; broader external and parity campaigns are deferred.
Use ROADMAP and #69 for actual R1 gates.

In the live owner Web interface, open **Settings → API / MCP access**.
Use the grant rows and optional expiration to prepare the exact issue,
edit, rotation or revocation; inspect the revision and confirm. Save a
new credential privately **before** applying the change. It is shown only
in the initial issue/rotation preview, not included in submitted fields
or the language-switch view, and never available from later metadata.
If it was lost before submission, cancel and prepare another credential.
For an uncertain submission, inspect the retained Client/revision before
retrying.
Check Controller logs for startup failures.

Compare HTTPS settings on disk with the active
listener on this page. Review any pending changes and restart the selected
Controller unit explicitly. Replacing certificate or key contents at the
same paths also needs a restart. A successful bind supplies the actual
port for the copyable API and MCP endpoints. Replace HOST or a local
bind address with the certificate name trusted by your client. Verify
trust and reachability from that client, then try a granted read. Each
channel shows its latest successful authenticated operation in this
process. Discovery and failed calls do not update this evidence. A past
success cannot prove current permissions or client trust settings.

Search by operation, node or resource. Without JavaScript, search the
inventory, enter exact IDs and use **Add grant** for more rows.
**Test draft permissions** checks one operation, node, resource and optional
action against the proposed rows. It creates no credential and performs no
operation. A match covers that scope only. A live request also needs a
current credential and every additional scope and operational prerequisite.
After confirmation, check the rotation or revocation notice and revision.
Previously admitted work may still finish.

### Human accounts and linked API/MCP authority

Correct invalid account fields in the returned
form. Re-enter a password if creating an account or replacing its password.
Review and confirm the corrected selection. When the stored account has
changed, reload it and compare the latest grants before making a new edit.

If sign-in returns HTTP 503, retry after checking the Controller service
log for the request ID, PostgreSQL availability and session storage.
Local installation Owner access remains independent of the human account
database. Invalid credentials and disabled accounts share the HTTP 401
response.

The Controller supports one PostgreSQL-owned grant set per human account.
A linked bearer has its own stable connection ID and selected channel
(`api` or `mcp`), and resolves that account's current permissions; it does
not copy grants into the credential record. An API-linked credential cannot
authenticate on MCP, or vice versa. This selects actual transport authority,
not whether a client is AI. Existing standalone clients keep their own
grants, compatible credential format, and independent lifecycle.

The trusted installation Owner can use the authenticated local Unix API:

| Method/path | Purpose |
| --- | --- |
| GET `/v1/access/accounts` | List accounts, optional `limit` and `cursor` |
| GET `/v1/access/accounts/{id}` | Read selected account/grants/revision |
| POST `/v1/access/accounts/save` | Create or revise account |
| GET `/v1/access/accounts/{id}/connections` | List its linked connections and effective state, optional paging |
| POST `/v1/access/connections/save` | Issue, rotate, revise expiry or revoke selected connection |

These are **local Owner administration**, not remotely callable machine
operations. The existing CLI/TUI uses the same verified Owner socket:
`nodrix ops -socket /absolute/socket human-accounts`,
`-id ACCOUNT human-account`, and `-id ACCOUNT human-connections`.
The two list actions support the existing `-limit` and `-cursor`
options. Submit an exact, privately prepared JSON document through
`human-account-save` or `human-connection-save` using stdin; the
Controller's native validation and Owner peer authorization remain
authoritative. The existing Controller TUI groups these read and
confirmed document-submission actions with standalone access management.
Do not submit raw passwords or bearers in JSON. Account saves select `id`, a fresh `revision`,
`expected_revision` for edits, the complete `grants` list (the existing
operation/node/resource/action contract), and explicit `enabled`,
`api_enabled`, `mcp_enabled` values. Supply an Argon2id PHC
`password_hash` on creation or deliberate password replacement; omit it
on other edits. The hash is input-only and neither returned nor logged.
For local private preparation, use the existing `nodrix access`
command with `-selection /absolute/selection.json -output /absolute/new-directory human-account`.
The selection contains the account ID, current grants, explicit enablement
flags and expected revision for edits. Select a private `password_file`
when creating or replacing a password; omit it to preserve the current
password. The existing Argon2id implementation prepares the hash and
the generated revision in the private `change.json` output; no
password or hash is emitted in the preparation result. Use
`human-connection-issue`, `human-connection-edit`, or
`human-connection-revoke` with the connection selection fields described
below (omit the generated revision, digest and revoke flag).
The existing guided access preparation in TUI accepts the same actions.
Retain the exact document for submission and retry; the issue action
writes its bearer separately to the private output directory.
Keep account and credential preparation documents private.

Connection saves select `id`, `account`, `channel`, a fresh `revision`
and, for edits, `expected_revision`. Issue or rotate with the SHA-256
digest of a privately generated NODRIX bearer (existing `NewAccessToken`
format, 256 random bits). Retain the bearer separately; never submit it
in the save document. For an expiry-only edit retain the current digest
by omitting it; select optional RFC3339 `expires_at`, or omit it for no
expiration. Use `revoke: true` without a digest to revoke. Account and
channel bindings do not change for an existing ID. Read the exact revision
on an uncertain result and retry the identical prepared document where
appropriate; do not automatically reissue. Observe both credential
`state` and account/channel `effective_state` in connection readback.
In Web Settings, Users & Permissions shows the current account revision;
linked connection details show their independent revision, expiration,
effective state and last update. Review and confirm the exact selected
change. A completed review is shown as recorded; an attempted submission
without a completed response calls for checking current readback before
repeating the exact retained review. Browser preparations are scoped to
the existing session. If that session is lost, sign in and reconcile the
current record before preparing a different change. This is not a
durable browser preparation store; previously admitted native work is
governed by the durable Controller workflow below.
Retired credentials remain retired on revocation; a fresh credential
under the current writer must be selected explicitly.

Human-account authentication verifies the existing Argon2id credential
and returns an opaque in-process session identity. The shared
`HumanAccess` application adapter invokes the same typed catalog,
scope and dependency checks as HTTPS/MCP, and checks current account
authority for each invocation. Human self-service channel and connection
changes use an authenticated human session (or the local Owner), not
a machine operation that can re-enable its own access. Account
administration, channel selection and permission edits are separate
from native effects. For linked/human mutations the transaction rechecks
the current authority before admitting effects; if the effective grant
document changed during the request, reconcile and retry with current
grants. Already-admitted Jobs and verified effects remain valid.

A human reviewed creation plan retains the stable account actor
(`human:<id>`), origin, writer and exact authority lifetimes of the
account, selected channel and linked connection where applicable.
No password, bearer, browser session or copied grant set is retained
in the plan. Native Job actors remain the account identity;
request diagnostics identify the invoking channel and connection, and
the durable creation review records their binding. Each new stage uses
current grants and dependencies in its native admission transaction.
Closing the session or rotating an active credential alone does not
cancel confirmed work. Revocation, expiry, account disablement or
disabling the originating channel ends that authority lifetime and
pauses future stages, not existing Jobs. Renewal or re-enablement alone
does not revive the old review. The same authorized human can explicitly
re-review the remaining intent through another still-authorized channel
with the normal correction and confirmation operations; verified siblings
and earlier receipts are preserved. Other accounts, connections and
standalone clients remain independent.

Native database backup includes account and connection state in the complete
current ordinary/bound Controller schemas. Same-writer restore preserves durable eligible
authority but requires a new browser session. Distinct-writer restore
retires previous credentials/reviews; reconcile Agent journals, issue
fresh linked credentials as needed, and explicitly re-review remaining
intent. Keep the local provisioned recovery Owner and offline recovery
path independent of the live database.

The live Web panel authenticates database-backed human accounts separately
from the installation Owner. Each human session revalidates the selected
Store, writer, account and password authority. The Owner manages accounts,
permissions and linked connections under Users & Permissions; a human
manages their own API/MCP channel enablement and linked credentials under
API & MCP Access. Human-scoped node, resource, job, logical service and
connection lists, exact node/job/service/connection details, retained reviewed
workflow history, and versioned node metadata and
logical service catalog edits use the shared application adapter and
current grants. Navigation visibility is not authorization.
Owner-only handlers remain separate and must not be exposed directly to
delegated accounts. The local Owner CLI/TUI supports account and linked
connection reads, private preparation and confirmed document submission
as described above. Resource and job views distinguish Controller verified intent from
returned local state, authority and recorded receipts; an unknown
observation is not absence or live health. The shared snapshot rendering
does not expose Owner-only actions to human accounts. Exact job details
require their existing participating-resource grants, separately from
list visibility. The human Connections view reuses the existing member
evidence and retained workflow history presentation. List, exact detail and
workflow status have independent typed grants; a missing independent read
is indicated without suppressing a successful observation or exposing
Owner controls. Historical association revisions remain read-only. These
GET views do not admit or advance operations. The scoped ordinary connection
forms below use the same pair preview, exact confirmation, correction preview
and logical association save operations as the application adapter. Inventory
and capability reads are independently scoped advisory operations. The
existing-connectivity chooser lists only retained resources permitted by the
selected task's existing grants: dependency preview for a transfer, or
logical association save for reuse alone. General inventory/detail access
is neither required nor implied; read-only resources do not become selectable.
Submitted but unobserved references remain distinct from fresh choices.
Preview, confirmation and save recheck the existing native authority and
exact retained references. Confirmation and save return the recorded
identity and revision even without detail/history read access. A signed
session-bound review is reauthorized at confirmation; grant edits do not
impose an extra admission restriction. Locale changes retain submitted
values or the exact review, never old advisory observations.

Human **Monitoring** uses the existing typed capacity, streams and history
reads. The fleet page follows the current inventory grant before pagination;
each retained capacity gauge additionally requires the existing capacity
grant. Exact-only telemetry accounts may still enter a Node and resource
directly without an inventory grant. An exact history-only link selects
the granted resource rather than issuing an all-resource history query.
The three sections are independently authorized: a denied or unavailable
section is identified explicitly and does not suppress successful evidence.
Select **Diagnosis** on an authorized central or returned resource record
in Connectivity for the existing contextual Doctor. Its retained selected
revision, management/runtime evidence, associated probes and findings use
the same application grant checks as API/MCP, including all returned
dependencies. The current account is revalidated on every read, including
pagination and locale changes. These views do not admit native inspection,
diagnosis execution, repair or other Jobs; those remain separate workflows.
Native and browser qualification uses retained synthetic records, not live
traffic. Subsequent operator increments are tracked in [#69](https://github.com/AChWorks/nodrix/issues/69).
Only essential ordinary-use gaps and representative installed acceptance
remain R1 gates; advanced correction and cross-interface expansion are deferred.

## Node organization and logical services (R1)

In the Owner or appropriately authorized human Web workspace, open a node
to edit its groups and labels. The optional `name` and `location` labels
provide operator-friendly display values; the authenticated Node ID remains
visible and is the selection identity in every operation. Use the quick
Edit link where both detail and metadata editing are authorized. In Nodes,
use the group filter or search across the node identity, labels and groups.
Owner and Human lists reuse the same paginated inventory presentation:
administrative enrollment/writer state, last authenticated contact and its
freshness at the Controller's page observation time, reported adapters,
and the last authenticated management-route and platform report. The
freshness window uses the existing default discovery policy; missing,
historical or inconsistent evidence is not a live health verdict. A loaded
route index without exact route settings is displayed as an index, not
inferred direct reachability. The guided TUI node selection also displays
the optional name/location and contact qualification while retaining exact
Node ID input and paging. Detail links retain their existing authorization
and no extra heartbeat, per-row lookup, native effect or grant is added. A metadata edit carries the current revision and Controller writer generation; the same retry is idempotent, while a competing edit requires reloading and explicit reconciliation. Failed catalog saves retain the submitted non-secret draft with an authorized current readback when available. Changing the language retains only a signed session-bound submitted draft, not an old server observation; the human view re-reads current authority and records. A grant change invalidates the stale presentation, not the native exact-retry contract.

Nodes also shows retained interface addresses and scoped catalog counts for
the displayed page. Interface candidates are reported prefixes, not chosen
management routes, confirmed public/NAT addresses or DNS/reachability proof.
A unique retained report may be stale; source and receipt freshness stay
separate. Non-retired logical groups and workflows count independently by
catalog identity. Associated peers are distinct other catalog participants,
not necessarily directly connected peers. Present engine records count
distinct STL/Backhaul/FRP authority keys using current-writer, current-fence
central/returned precedence; unqualified records have a separate count.
Neither count measures live processes. Node detail additionally shows
reported engine versions, observed local CPU count, memory/swap/filesystem
gauges and cumulative interface bytes when the existing evidence qualifies.
No throughput or peer-loss estimate is inferred. Human supplements use
the existing independent capabilities, connections, resources, capacity
and history grants, with full catalog-participant checks and fresh session
authorization in the supplement snapshot. A dash denotes unavailable or
out-of-scope evidence, not zero. Basic inventory remains available if the
supplement fails. Its separately labeled snapshot time may differ from
the inventory read. This page-scoped projection reuses existing retained
observations and catalog readers; no collector, persisted model or native
operation is introduced.

Node detail includes a bounded preview of non-retired Connection associations,
their authorized peer labels and Engines, Services whose retained dependency
scope includes that Node, and retained network-test progress. Use the
contextual catalog links and paging for additional records. Select a Connection
or path run to read exact member or receiver evidence in the same read-only
supplement snapshot; the selected record must actually involve the Node.
Current and historical lifecycle evidence is not live payload health, and
finished test jobs do not imply a successful receiver measurement. Node,
Connection list/detail, Service list/detail, aggregate path-run listing,
exact path-run read and workflow history retain their independent native
grants. A Service node filter matches recorded dependencies without dropping
the other participants' grants. Open the existing dedicated workspace for
native management; no new execution or automatic test is admitted here.

Open **Connectivity → Services** to create a ServiceID and stable endpoint IDs with logical address, protocol and port. To associate an existing resource, choose its exact central or returned record on Connectivity, then choose an existing or new service. Keep or remove associations independently of native resources. Enter selected retained path run IDs as evidence. Review the saved revision, recorded binding state, and historical revisions. Retiring a service is a logical catalog change, not native removal. A reference matching the retained record is not a live health check. After a writer change or resource replacement, explicitly select a new binding when needed. The human workspace uses the same forms through the typed scoped service operations; service list visibility, exact record/history read and save are independent grants, with existing participant checks. A save-only grant does not require list or detail access: a successful save is reported with its recorded identity and revision even if subsequent detail readback is unavailable. The UI preserves selected retained path references without linking a human account to Owner-only native operation pages.

The structured owner-local equivalents are `nodrix ops -socket <controller-socket> -group <id> nodes`, `node-metadata-save`, `services`, `service`, and `service-save`. Read the existing node or service first to obtain the exact revision and writer generation; save actions accept the typed change document on stdin. Select an exact historical service revision with `-service-revision`. Interactive Controller menus expose these same operations, including prepared-document saves. The delegated catalog exposes `node_metadata_save`, `services`, `service`, and `service_save` with explicit operation/node/resource scope. Service reads and writes use exact binding and path dependencies; group membership does not imply authorization. Neither service catalog edits nor metadata edits submit a native operation. Native lifecycle remains separately explicit.

## Internal multi-endpoint creation-stage admission (R1)

The Controller's internal `SubmitPreparedStage` and `ReadPreparedStage`
reuse the existing prepared operation envelopes, node/resource authority,
schema activation and immutable Job/Receipt records. For a selected
multi-endpoint stage, new admissions commit together or roll back together.
Native execution is still independent per Agent; an uncertain or rejected
effect on one side does not roll back the successful side. Read the exact
selected children together from one retained snapshot. A missing history
record is not proof that no effect occurred. Reconcile an uncertain native
result with the existing Agent journal before considering another effect.

An explicitly selected reused managed dependency binds its current
effective central or returned operation record and authority fence. A
takeover alone does not publish returned configuration. A later verified
central operation supersedes the returned record even at the same fence.
New dependent admissions check these selected records under the existing
node locks; replay of already admitted exact children does not re-admit
effects when a dependency changes. This check is neither a native
reservation nor liveness, handshake or payload evidence. External/direct
connectivity requires no managed dependency selection. Shared links can
serve multiple independent consumers; ordinary native dependency and
ownership checks remain authoritative. No new wire/storage schema,
provider default, mandatory probe, or usage policy is introduced.

The internal `SubmitCreationStage` / `ReadCreationWorkflow` contract
persists the stable workflow ID, consecutive attempt revision, logical
stage ID, actor/writer, ordered ordinary Job IDs/fingerprints and selected
dependencies. Stage membership and new Job admission are one PostgreSQL
transaction, with the existing schema and node locks. Reopening the
Controller reconstructs stage selection and child outcomes from retained
records; it does not queue work. Exact submission replay returns the
original revision even after later attempts; changed membership at the
same revision conflicts. Missing history is not proof of no effect and
must not cause readmission of the recorded Job identity. A deliberate
correction may retain the successful original Job and add a new reviewed
operation for the affected endpoint in another revision. Receipt states
are historical local effect evidence, not current native or bilateral
payload health. Dependency selections are not live leases.

The additive Controller-only `creation_workflow_stages` relation is
operational data in the existing native full-database backup. It adds no
new Agent command/receipt schema or incompatible native history meaning.
Older readers continue ordinary jobs without presenting or advancing
creation workflows; they are not complete workflow consumers.

The internal `ConfirmCreationPlan` contract additionally retains exact ordered
reviewed remaining stages in `creation_workflow_plans` (native operational
data, included in full-database backup). It checks the application's current
authority for every selected stage and atomically publishes the review and
first admission. `AdvanceCreationPlan` consumes the latest retained review,
admits at most the next selected stage after verified preceding receipts,
and checks current scope and exact dependencies again. The admission
frontier and stage membership commit together; missing history cannot
be interpreted as new work. `ReadCreationPlan` reconstructs intent and
receipt progress after restart without resubmitting caller commands.
An explicit corrected review can retain successful Job identities and
replace rejected attempts; unresolved effects must first be reconciled
through existing receipts. Historical writers are not rebound automatically.
The Controller's Unix-owner, configured human Web and independent
delegated API/MCP creation applications and the linked human-account application adapter share this consumer.
Its confirmed plan carries authenticated local-owner review provenance
and the actual peer UID, or authenticated panel-owner provenance and the loaded human principal; neither is a separate grant. A signed Web review is session-bound until confirmation, but the confirmed plan does not retain the session or password. Logout or session expiry does not cancel admitted intent. The worker compares the current loaded panel principal; disabling or replacing it stops new admission after configuration reload. The normal Controller
worker finds current unfinished reviews whose previous stage is verified,
rechecks the current authority for the recorded origin and exact plan revision,
and admits the next stage through ordinary Jobs. Discovery is advisory
and keyset-paged; contention, partial/uncertain effects, removed authority,
changed dependency selection and historical writers do not silently admit
new effects. On restart the worker reconstructs progress from PostgreSQL,
not from a second queue or a caller resubmission. Generic internal plans
are not automatically treated as authenticated owner reviews.

### Delegated creation and connection management

The shared HTTPS and MCP catalog exposes `creation_preview`,
`creation_pair_preview`, `creation_correction_preview`, `creation_confirm`
and `creation_status`. Submit the same typed drafts and review documents
described below; HTTP uses POST to `/v1/api/<operation>`, with the existing
bearer and result envelope. MCP uses the identical native operation names,
schema, grants and result. Preview is read-only, and exact confirmation
admits the first stage once. Retain the workflow ID and reviewed document.
No open API/MCP connection, stored bearer, duplicate permission store or
separate native Job queue is needed after confirmation.

The review records the stable client ID, writer and the client row's
authority generation. Token rotation and grant edits while authority remains
active preserve this generation. Each new stage checks the current
`creation_confirm` grants on its exact actions, resources and explicit
dependencies inside the same PostgreSQL transaction that admits its Jobs.
A grant edit and admission serialize on that existing client row. A
selected dependency can be covered by the same action grant or an
actionless grant for that operation; no additional `operation_submit`
grant is required for the already reviewed workflow. Loss of scope blocks
only new affected stages; restoring scope during the same active lifetime
allows continuation. Revocation, expiry and writer retirement end that
authority lifetime. A renewed client with the same ID can inspect its old
history, but must explicitly re-review the remaining intent. For an
unchanged ready frontier under the same writer use
`creation_correction_preview` with the workflow ID, current expected
plan/stage revisions and empty operations and dependencies, then confirm
its returned review. After a recorded writer replacement, use the same
correction operation (and current credentials for a delegated client).
Explicitly select current retained records for dependencies on already
admitted resources; dependencies between unadmitted planned commands
are prepared with their exact earlier command in the new review. For a
settled protected-pairing creator, the correction preview can preserve the
exact previously selected dependency after verifying the current resource,
selected journal's pairing-receipt evidence and accepted writer ancestry.
The same review selects an already received original receipt unchanged or
a fresh recipient-bound delivery of the existing original. Confirming an
incomplete delivery retains the review before admitting new native Jobs;
status shows `waiting_handoff` and the ordinary scheduler continues after
durable receipt and current-authority verification. The original stays
node-local, and no successful creator is re-executed. Both participants
must have completed the selected handover. A backup predating the creator receipt can recover the missing derived
managed record from the exact selected current journal and already
admitted workflow stage. It neither repeats native creation nor replaces
an existing desired/returned record. Conflicting evidence or a backup
predating workflow admission remains subject to explicit reconciliation. Do not
replay an uncertain creator or substitute a new original.
The Owner panel, scoped human workflow and local console use the same
correction eligibility. Actor, origin and current permissions still apply.
A settled historical partial/rejected stage can be corrected by explicitly
selecting rejected children. Verified siblings stay in immutable history
and the pair view, rather than being admitted into the new writer's stage.
Pending or uncertain historical effects require reconciliation, not
automatic replay. No old admission or successful effect is re-created. Independent clients with the required
current read scope may inspect exact workflow history; changing another
principal's reviewed workflow does not transfer its confirmation authority.

`connections`, `connection_detail` and `connection_save` reuse the
revisioned unified catalog and member evidence. Each native member uses
its actual resource scope. Pair-only endpoints without a managed member
use the logical resource `connection:<id>` on the selected node (an empty
non-pair association uses this logical resource with node `*`). Existing
wildcard grants continue to work. A group edit checks both prior and
proposed memberships; page slots and cursors contain only fully scoped
connections. No metadata save grants native authority or creates a Job.
Use `instance_lifecycle_preview` with the exact verified inspection ID,
new operation ID and intended action, then the existing
`operation_submit` for the resulting prepared lifecycle command.

These operations use the shared typed application catalog with either
independent scoped machine clients or linked credentials resolving the
current human account grants and channel authority. The live Web human
session uses the same application boundary. Comprehensive scoped browser
operator workflow parity is deferred to R5; actual authorization remains required.

### Parallel paths to one destination (R2 development)

In **Connections** start a new connection. Configure a native path and
choose **Add another path**. Keep Node B and choose the same Node A or
another source. Each path can use its own compatible connectivity and
transfer settings. For example, select Backhaul and FRP on A to C, then
Backhaul on B to C. Choose distinct instances and listener reservations
on shared nodes. Node B identifies the common participant, without
forcing a particular transport role or payload direction.

Edit or remove staged paths before **Review all paths**. Staging changes
only the form. A path can reuse an existing link without creating it
again. A metadata-only association stays in the individual workflow.
Review the endpoints, resource identities and any warnings before
**Queue all paths**. The list groups paths by node pair within the
current page and retains each connection's own progress and evidence.

The Controller checks selected paths together for conflicting native
binds, resource ownership and private endpoint identities. Separate
paths can refer to the same existing dependency. A sibling cannot both
create and independently reuse that resource in one submission. Inventory
observations are advisory. With inventory access, the review checks
retained and pending resources and address overlaps. Missing inventory
access or partial observations leave a warning. The Agent still checks
native state when it executes the work.

For HTTP or MCP use `creation_batch_preview` with a `paths` array of
ordinary `creation_pair_preview` inputs. Choose a distinct `workflow_id`
for each path and keep the same `pair.node_b`. Retain the review securely.
Pass its result unchanged to `creation_batch_confirm`. Both operations
use the corresponding existing grants, `creation_pair_preview` and
`creation_confirm`, including each command and dependency. All submitted
reviews are checked before any admission. Each path then commits separately
under current authority. A successful HTTP or MCP call can contain mixed
outcomes. Inspect each returned `workflow_id`, `state` and optional `reason`.

| State | Operator action |
| --- | --- |
| `confirmed` | Follow `creation_status` for native execution and check actual traffic. |
| `failed` | The request for this path was rejected. Inspect the reason and reconcile changes before retrying. |
| `skipped` | Cancellation stopped this request before it submitted this path. Inspect current status and retry only if needed. |
| `unknown` | Check the original workflow and jobs before another attempt. |

If the response is lost, reconcile every original workflow ID. Replaying
an identical reviewed path uses its existing identity. A new workflow ID
would be a new operation. Cancelling a request does not undo accepted
jobs. Use the individual workflow for correction, lifecycle and removal.
Inspect shared dependencies before removal and verify sibling traffic.

### Connections in Web and interactive console (R1 development)

The behavior and coverage descriptions below document implementation, not an
additional release checklist. Under the narrowed ROADMAP, verify the ordinary
operator journey and safe failure disposition in #69. Existing correction and
continuation paths remain available; advanced editing, parity and interrupted
operation recovery gaps are deferred unless they demonstrably block ordinary use.

In Web, open **Connectivity → Connections**. In the Controller console,
open **Operations and monitoring → Connections** for guided creation,
details and correction. Individual resources and logical services are in
**Resources and services**. With a selected role, daily tasks appear first
and the main menu keeps its existing shortcut numbers.

In Web, select both nodes and choose the connection goal. Check the resulting
path and transfer settings, then verify which node owns each address and port.
Review new operations separately from reused resources. Both interfaces compile the same typed
pair selection and use the existing Controller review and ordinary Jobs.
Select two Node IDs, direct/external connectivity, explicitly reused
resources or a new plain STL link or protected pairing (WireGuard, IPsec,
WSS, QUIC or MASQUE), with an optional Backhaul or FRP transfer.
The forms derive complementary endpoints and allow independent bind/dial
overrides. Capability and inventory observations are advisory; actual
native validation, authority and claims remain the Agent/Store boundary.
All seven plain STL modes, per-end MTU/TX Queue and applicable GRE settings,
all implemented Backhaul role/transport options and mappings, and FRP
port ranges, registration and independent TLS material/identity references
are available without requiring advanced settings. Blank native settings
remain omitted; explicit supported zero/false values are preserved.

**Verify a forwarding connection**

1. Select Node A and Node B. For an existing IP route, select direct
   connectivity. To forward traffic, also select a transfer engine such as
   Backhaul. A direct association alone creates no forwarding listener.
2. Check the server side, control port, entry address and destination
   against the intended route. A loopback destination refers to the Agent
   on the destination side. Start a receiver there before testing.
3. Review and confirm the draft. Open that workflow and check both Agent
   results. Send a known payload to the configured entry port and compare
   its size and digest at the destination. An established control session
   alone does not demonstrate delivery.
4. If the receiver sees nothing, check its listening address and port,
   the mapping and the status of both endpoints before submitting changes.
   A restricted account may only be able to inspect the connection.

New Connection configuration can suggest unambiguous observed endpoint
addresses, complementary private link prefixes and control/link ports.
The read-only local operation is `connection-suggest` (POST
`/v1/connections/suggest` on the owner Unix API); scoped human Web reads
use the existing per-node capability grant. Missing, stale, ambiguous,
partial or unauthorized observations do not become positive evidence
and never prevent manual entry. Prefix and port proposals consult local
network observations and applicable retained and queued/dispatched/uncertain
managed intent. RFC1918 private pools and the dynamic port range
49152–65535 are proposal preferences, not admission restrictions or
reserved allocations. Suggestions do not establish end-to-end topology,
external address reachability or simultaneous allocation safety; existing
typed Review and native validation remain authoritative. Refresh fills
only empty fields and preserves explicit settings, including zero. The
configured Web draft submits selection and settings together. Applying a
changed node, path, or engine selection refreshes only affected generated
suggestions and filters out inapplicable reuse choices; manual values and
unaffected settings remain available for Review. Clear an individual value
and refresh to request a new suggestion. A changed selection returns to
configuration, even when submitted to the preview endpoint. The planned
composition shows the two nodes, selected layers, transfer roles, derived
or overridden endpoints and credential source; it is not a live connectivity
assessment. Automatic transfer endpoint derivation and shared token creation use the existing
form compiler and material workflow. For Backhaul or FRP, choose a retained
credential reference independently for each selected node, or enter a known
local reference manually. The searchable Web picker and paginated TUI
use current-fence present retained resources of the selected engine; the
Owner-local read is `connection-credential-references` (GET
`/v1/connection-credential-references`, with node and engine). Human
suggestions require the existing resource `authority` read scope, not an
additional creation grant. The picker exposes reference and resource IDs,
never credential material, and is not proof of live availability or equal
peer material. If both references are empty, the existing shared-token
workflow generates material. If only one is entered, its reference is used
on both nodes. Missing/denied suggestions do not prevent manual input or
ordinary automatic generation. Independent bind/dial overrides remain
available. Refresh does not create a Job or
a prepared native review. The ordinary connection planner does not replace
native claims, correction, or lifecycle operations.

Every connection has an operator-editable display name, suggested from the
selected pair when omitted in Web/TUI. The name in a native creation review
is part of the exact first reviewed plan; later corrections do not revise it.
Rename an existing connection in its detail view without changing its ID,
reviewed plan, member ownership, native configuration or Jobs.

A direct or reused-only selection saves a revisioned logical association
with its explicit pair, even when it has no managed members. No native
Job or Service is invented. Existing standalone/multi-node associations
without an explicit pair remain valid. Details show retained member and
runtime evidence, exact inspection, lifecycle/edit and Service attachment
actions. The TUI can retain the exact review privately, confirm once,
inspect durable status and correct rejected members without replacing
verified siblings. Web review remains session-bound until confirmation.
Authorized human Web accounts use the same ordinary forms and native
participant checks, including explicit rejected-stage correction and review
of remaining intent. Connection details distinguish the original reviewed
reference from the current retained record. A changed current record may
represent an independent replacement; explicitly select its actions, without
implicitly rebinding the connection or its services. Choose **Inspect for
edit / lifecycle** on the selected member. The latest retained lifecycle
inspection matching the current writer, fence, specification and effective
record is shown with its actual Job state and completion time (with
independent Job-read authority). Reopen its progress/result or manage the
verified inspection directly; a read or resume never submits another Job.
A later effective record, including a lifecycle change with identical
configuration, invalidates this convenience projection. In the Controller
TUI, open a Connection's details, select **manage**, choose the current
member and resume its inspection, inspect again or open its Doctor report.
No inspection ID needs to be copied. A fresh inspection remains available;
the retained observation is not live proof. From a verified native
inspection, review an available independent lifecycle action, supported
Backhaul/FRP configuration edit or (Web) STL MTU/TX Queue edit. Review a targeted repair
from the existing Doctor advisory only when it identifies an exact repair
revision. These forms reuse the existing typed preview and submission
operations, including current participant authority for explicitly selected
dependent effects. Inspection, preview, submission and job read remain
independently granted. A successful submission is reported even without
job readback permission; a retained observation is not live health proof.
For an ordinary rejected native member, select the rejected attempt in
the existing correction form and edit the relevant typed fields (including
the matching unadmitted peer when needed). Web and TUI retain the other
settings and material references; unchanged settings can be retried.
An exact preview identifies conflicting selected bind claims; a known
retained managed reservation is an advisory, not a live socket check or
a guarantee of availability. The Agent revalidates the actual effect.
The verified siblings and original receipts remain in history.

In the Web correction form, Advanced dependency correction explicitly
replaces selected exact references in remaining stages. The chooser
projects retained records under the existing correction-preview scope;
leaving a reference unchanged does not rebind it. Review and confirm the
exact new plan before admission; verified siblings remain retained.
Once confirmed, eligible stages continue under durable current authority
without a browser session. Historical association revisions remain
read-only; logical retirement does not cascade native removal.

The guided protected modes use the selected compatible native provider,
including reviewed original creation, protected delivery, exact recipient
import and supported local MASQUE certificate-generation selection.
Use the reviewed Backhaul/FRP native configuration editor and STL tuning
for ordinary applicable member edits. Role/material/layout replacements,
advanced correction and guarded recovery of missing creator results are
not implied. See the R1 work item for representative installed evidence
and deferred cases. The FRP native omission change above preserves
previously materialized snapshots without rewriting them.

### Structured local creation workflow (R1 development)

Use the configured Controller owner socket and the same Unix peer UID
authorization as other `nodrix ops` operations. These structured local
operations are an application integration and automation path, not the
separate engine or authorization contract. The delegated listener uses the same
typed workflows with the scope rules above.

For the ordinary two-server task, select both Node IDs and the actual native
resource specifications; the application prepares stable operation identities
and stage dependencies for you. The draft is a JSON object with
`workflow_id`, `pair` (with `node_a` and `node_b`), and optional
`connectivity`, `reuse`, and `transfer` arrays. Each new connectivity or
transfer entry contains `node` and the existing typed `resource`. Each
reuse entry is an exact retained central/returned `InspectSelection`.
Omitting new and reused connectivity uses the addresses in the selected
native resources directly. Omitting transfer creates only the selected
connectivity. These phases describe the task, not permanent engine
categories or a limit on the general orchestration model. Existing-only or direct-only
selection needs no native creation Job; use the logical connection catalog
and optional explicit Service binding instead of inventing an effect.

```sh
nodrix ops -socket "$CONTROLLER_SOCKET" creation-pair-preview < pair-draft.json > review.json
# Inspect the returned exact plan and digest.
nodrix ops -socket "$CONTROLLER_SOCKET" creation-confirm < review.json
nodrix ops -socket "$CONTROLLER_SOCKET" creation-pairs
nodrix ops -socket "$CONTROLLER_SOCKET" -id "$WORKFLOW_ID" creation-status
```

The pair list supports the existing `-node`, `-q`, `-limit` and
`-cursor` query contract. It groups retained reviewed pair-creation tasks,
not arbitrary pre-existing standalone resources. The list shows the
selected servers, constituent engines and receipt-derived progress;
detail's `pair_details.resources` separates the historical operation
admission or explicitly reused dependency from the current retained
configuration selection. A changed selection stays visible alongside
the original; it is not silently rebound. A current selection may be
explicitly used in the existing `service-save` bindings, independently
of the creation workflow. Neither the list nor current retained presence
certifies native runtime/receiver health. No separate connection
authority, native configuration store or automatic Service mutation
is introduced. The unified local catalog below also exposes explicitly
grouped existing resources. Human-oriented Web/TUI interaction remains
separate from these structured local operations.

For a general explicit plan or a corrected remaining-stage review, use:

```sh
nodrix ops -socket "$CONTROLLER_SOCKET" creation-preview < draft.json > review.json
# Inspect the returned exact plan and digest; confirm only the intended review.
nodrix ops -socket "$CONTROLLER_SOCKET" creation-confirm < review.json
nodrix ops -socket "$CONTROLLER_SOCKET" -id "$WORKFLOW_ID" creation-status
```

The draft selects `workflow_id`, `expected_plan_revision`,
`expected_stage_revision` (both zero for a new workflow), and ordered
`stages`. Each stage contains its logical `id`, ordinary typed
`commands`, and explicit `dependencies`. Use the native engine resource
specifications and stable operation IDs already supported by ordinary
operation preview. The single read-only PostgreSQL snapshot prepares
current command identities/fences and exact dependencies. A dependency
on an earlier planned command selects its node, resource key, operation
ID and `source: central`; the review binds its prepared epoch, writer
and fence. Reusing existing connectivity instead selects the exact retained
central/returned resource revision. External/direct connectivity needs no
managed dependency. No native settings or engine topology are inferred.
Review the whole returned document before confirming it; a changed draft
requires a new preview. Exact confirmation replay recovers the original
admission. It is not a second execution or another native retry.

Status distinguishes pending, uncertain, partial, rejected, ready,
complete, missing history and historical writer. When ready, the next
admission finding is a read-only preview of current authority, selected
dependencies and commands, not a reservation or guarantee of success.
For an uncertain child, use the existing exact reconciliation procedure.
For a settled failure or changed selection, preview an explicit corrected
remaining plan with the current plan/stage revisions, keeping successful
retained commands exactly as observed and new IDs for corrected attempts.
Do not silently re-preview a successful child's operation identity.
For an existing pair workflow the general corrected review retains the
same explicitly selected servers. The previous admitted stages and
latest corrected selection remain separate from superseded unadmitted
intent; an exact retry is not a fresh creation draft.
For an ordinary rejected Ensure or a changed remaining selection, the
correction helper derives the remaining plan from the retained review:

```sh
nodrix ops -socket "$CONTROLLER_SOCKET" creation-correction-preview < correction.json > review.json
nodrix ops -socket "$CONTROLLER_SOCKET" creation-confirm < review.json
```

Select `workflow_id`, `expected_plan_revision` and
`expected_stage_revision` from current status. The optional `operations`
array selects each affected `operation_id` and an optional replacement
typed `resource` of the same identity. Omitting the resource explicitly
retries that rejected Ensure with unchanged settings; it receives a new
stable attempt identity. Select each rejected child being retried; exact
verified siblings and unchanged remaining commands are retained. The
optional `dependencies` array selects `stage_id` and the exact
`before` and `after` InspectSelection records. Dependencies pointing to
an explicitly corrected earlier command follow its replacement identity.
An independent verified, equivalent no-effect Ensure of a successful
ordinary member does not invalidate correction permanently. The preview
includes the exact current retained selection in its reviewed dependencies
while preserving the original successful Job and receipt. A later refresh
requires a new review; confirmation never silently rebinds the member.
Compatible peers can report optional `creation_ensure_continuity_v1`
evidence (the exact retained Ensure origin, not permission to remove).
The native incarnation witness, where available, must agree. Legacy
receipts without that witness qualify only retained managed-record
continuity, not proof of an unobserved native incarnation. Changed or
unqualified evidence requires inspection/reconciliation or a new reviewed
selection of the valid resource; no automatic inspection or upgrade
prerequisite is added to ordinary Ensure.

An uncertain or pending effect must first be reconciled. The general
explicit remaining-plan preview remains available for other changes,
including alternate resource identities and stage selection.

#### Terminal failed creation and safe cleanup

A correctable rejected stage stays available for reviewed correction.
If a verified required member of a partial ordinary pair is subsequently
verified removed, preserving that stage is no longer possible: the
attempt becomes terminal and leaves the active connection workflow.
The original failure/receipt history remains visible. Do not confirm a
stale correction or recreate the successful members automatically.
Refresh current state and use a new reviewed creation when appropriate.

Automatic cleanup may remove only an exact fresh native incarnation
proved by its original successful Ensure receipt, with unchanged
ownership, current removal authority and no retained independent/shared
use. Protected STL identities/material, preexisting or reused resources,
and unproved or changed effects remain untouched. The provider and Agent
recheck the selected incarnation. A legitimate new use before cleanup
dispatch wins, including an unsettled STL tuning operation explicitly
selecting the candidate as a provider dependent; during a dispatched or uncertain cleanup only conflicting
new use of that resource receives a retryable conflict. Inspect and use
ordinary Reconcile for an unresolved effect, then refresh/retry or choose
another resource. Independent operations and explicit authorized
management remain available. No timeout establishes verified absence.

The internal guarded Remove is command v11 with negotiated
`creation_cleanup_v1`. It uses the ordinary Job and Journal rather than
a second queue; current Controller and Agent layouts retain durable guarded operation history. The
optional fresh-creation proof does not itself grant removal authority.
Retain the exact compatible reader for backups containing guarded
operations. Earlier compatible peers can continue ordinary operations;
do not strip a retained guarded selection or proof to force replay.
Inspect the retained cleanup status and its exact Job where authorized;
a preserved or unresolved resource is not a verified deletion.

For read-only connection evidence use:

```sh
printf '%s' '{"workflow_id":"example-workflow"}' |
  nodrix ops -socket "$CONTROLLER_SOCKET" creation-evidence
```

Instead of a workflow, supply `members`, an array of exact retained
central/returned InspectSelection records, for independent or adopted
resources. These are explicit selections, not an inferred peer or a
persisted connection group. An optional `policy` is the existing
DiscoveryPolicy (`SourceMaxAge`, `ReceiptMaxAge`, `ContactMaxAge` as
positive duration values in nanoseconds). The single read-only snapshot
shows historical admission and the current retained selection separately,
with management contact and qualified Native runtime observations for
applicable STL, Backhaul and FRP members. Stale, unqualified or missing
evidence is not treated as failure or success. For a pair of current Backhaul records,
recent authenticated sources can also establish reciprocal TCP control
socket observations. Matching tuples verify neither continuity nor
application delivery. The read does not enqueue probes or effects.

### Connection application checks

On Overview and the owner’s Operations page, the latest observed response
problem on each affected preview path names the initiator, target and
observation time. Expand the row for evidence or open Quality for the
selected path. Operations shows current path issues for the selected node
independently of the job history window, search and state. The Operations preview
respects `operating.connection_preview`. Back restores the local Overview
filters in browsers with history support. Job details link back to the
filtered history. A missing reading differs from a measured zero.

An active check alert in Quality follows the initiating node, check ID,
origin and definition revision. It does not count towards path downtime.
In Alerts, review a supported application check, select the matching
connection and review its kind, ID and revision before confirming a path
rule. Confirming the check alone keeps the rule check-only. The Controller
rechecks the binding before saving. Neither a shared endpoint nor a
matching display name transfers the incident to another path revision.

In the owner panel, choose Monitoring during New Connection review or
open Set up monitoring on an existing connection. Set up later preserves
the connection-only workflow. For a single connection, review the method,
origin, available listener and any expected HTTP status. Leaving the status blank accepts 2xx.
The optional next step waits for current
records. A blocked setup links back to the connection. Pick an entry or
direction, check the destination, change the method or interval as needed,
then review and confirm the signed check. Saving a connection never
implicitly submits a measurement. The review binds the exact plan snapshot
and has a separate confirmation action. The job receipt, scheduled collection
and latest response are separate states.

Scoped clients can read `spec_sha256` directly from each authorized
`authority` snapshot. Check the dependency against `connection_detail`,
including source, current fence, presence and operation identity.
Copy the matching digest without re-encoding the resource.
Review the check via `operation_preview` before `operation_submit`,
then inspect the job and `probe_definition` or `probe_health`.

Private links suggest ICMP to the overlay peer. Backhaul and FRP suggest
TCP or UDP echo on a forwarding entry. Combined paths offer both. UDP echo
requires a compatible responder. Wildcard addresses and dynamic ports need
a concrete destination. For purely logical associations use an independent
endpoint check in Reachability. Add check creates another check for the
connection. Edit check changes a managed check including its pause setting.
Choose 30 seconds, 1 minute, 5 minutes, 15 minutes or Custom for another
duration (for example, 2m). With JavaScript disabled the custom field
remains visible and is used only when Custom is selected. Review check
shows the exact interval before confirmation. Manage check opens the native record and
its actions. Local-file ownership still requires explicit adoption of the
exact definition before a controller edit.

If a member restarts or is replaced, **Edit check** identifies the changed
member and shows its previous and current operation IDs. Each edit compares
against the last verified selection for that check. Request a lifecycle
inspection of the current member. Once the active, centrally owned record
has a verified inspection, reopen **Edit check**, check the destination
and expected response, review and explicitly confirm the current records.
A changed selection invalidates an open review. A missing, locally owned
or inactive replacement needs attention on the member first.

The Controller keeps the selection on the managed check job. It does not
rewrite the connection's original records or reassign a Service. Old
measurements remain in history. Delivery stays unknown until a qualified
measurement of the new revision arrives, even if the endpoint and settings
are unchanged. A connection check omits `observed_at` when there is no
applicable observation. A restart receipt alone never proves delivery.

If delivery works but local readiness is unknown, check **Collection settings**
on each member node for the reported sources. Find sample times in
**Monitoring → Nodes → [node name] → Observation history** and member
freshness in the connection details. Fresh default profiles enable passive STL,
Backhaul and FRP monitoring for managed resources. The editable 30-second
sample delay is shared between managed reads. With several resources a
full round takes longer. See [monitoring cadence](#monitoring-cadence-and-hourly-history).
Existing profiles and custom templates keep their settings. No application
probe is created by this default.

A completed creation workflow records verified setup operations. The
automatic read-only inspection can still be queued. Neither result proves
current application delivery. For a safe, operator-selected
endpoint use the existing scheduled reachability configuration above.
For manual configuration, use `overlay` for ICMP, `endpoint` for TCP or TLS,
or set `layer` to `application` and choose HTTP(S) with an expected status,
DNS or UDP echo as appropriate for that endpoint. Supply `path.id` and
`path.revision` (decimal string) from the active connection, and
`dependencies` for every selected member with its exact node, epoch,
resource, fence and spec SHA256. Initiate from a member node. Test the
opposite direction separately if needed. Never send unsolicited test
payloads to arbitrary customer services. No target is automatically created.

Connections and Monitoring read the same current path snapshot. Compare
Agent contact, local engine state, reciprocal control sockets where
supported, and each configured test separately. The application, endpoint
and overlay summaries cover visible checks only. Mixed results require
inspection by initiating node, target, method and time. Source and target
location labels come from the check definition when supplied. They do not
verify geography or the route taken. Public observations appear separately.
Unverified observer contact, a paused
schedule or a changed dependency gives no current verdict about the
target. A fresh local binding failure or missing ping utility identifies an
observer problem even with recent authenticated contact. Timeouts and an
open socket without an HTTP response are unconfirmed. A refusal or an
unexpected response is a problem observed by that check.

The API and MCP operations `connections` and `connection_detail` carry
the same `health` and `checks` projection. Scoped callers need independent
`probe_health` access to the check and its complete dependency scope.
Checks outside that scope are omitted from both the rows and the summary.
The two optional times on detail also require matching `history` access.
No additional write or probe permissions follow from connection access.

For an observed response or issue, detail reads retained observations
for each authorized check. Within the current source series and
definition, `last_failure_at` is the most recent observed issue. On a
successful check, `recovered_at` is the first observed success after that
issue. These source times describe samples. An absent time
can reflect incomplete history, ambiguous order or permissions. Use
Reachability history for a longer investigation. The read changes neither
retention nor incident state.

A check establishes only the selected protocol result at that time.
It cannot identify every hop,
validate unrelated mappings or prove user throughput. A successful local
bind, TCP handshake or byte counter cannot substitute for the expected
response. A source age upper bound over three configured intervals suppresses
a positive display even within the longer discovery window. Contact, source,
receipt, configuration and exact native authority checks still apply.
Choose the interval with allowance for sample delay, publication and queue
latency. The collector can launch one due probe after a managed observation
without waiting for a full resource traversal, using the existing scheduler
and parallelism. The visible panel refreshes evidence every 30 seconds by default
without starting a test. Without JavaScript reload the page for a new snapshot.

The runtime never automatically compensates or retries rejected native
effects. Protected handoff delivery is a separate coordination contract;
its receipt does not advance a reviewed native creation workflow. The
integrated native creation/import/adoption and operator surfaces remain
to be completed. Service bindings use the existing revisioned logical
catalog; they do not allocate or remove network resources. Selected
native observations and actual receiver evidence remain distinct from
historical admission status.

### Public connection checks

#### Automatic checks

New ordinary Controllers start with Check-Host enabled every 300 seconds.
Automatic consent, scheduling, backoff and results are scoped to the writer
and observer. The same address, method and port cannot merge results across
sources. Check-Host remains the only built-in public observer. Observer
unavailability is separate from a failed response at the destination.
**The IP, TCP port if selected and results may become public.** Check
authorization before enrolling agents or adding services. In Overview the
Owner can pause, resume or change the interval in seconds. Pausing prevents
new reservations. Work already admitted can finish. Restart preserves the
schedule. A recovered writer starts paused and needs its own decision.
Use a fresh Preview database. Existing Preview databases are never upgraded
or discarded automatically.

- Enrolled nodes contribute Ping candidates from recent, unambiguous Agent
  network discovery. Controller access addresses and Spoof source material
  are not inventory sources. Known managed overlay addresses/interfaces are
  excluded. Discovery cannot establish ownership of a reported IP.
- Active services contribute public numeric ingress addresses, including
  those without bindings. TCP, HTTP and HTTPS use TCP with the listed port.
  Other protocols use Ping only. No DNS expansion or UDP service verdict.
  A service editor can change future public targets even without policy
  permission. Delegate service editing and Agent enrollment accordingly.
- The Controller runs independently of browsers. It spaces requests over
  the interval, sharing one measurement per method, IP and port. Capacity,
  provider failures and exponential backoff can delay a cycle. Negative
  observer results alone do not trigger provider backoff. Only the latest
  receipt and a pending attempt are needed for display. A sample becomes
  stale after two intervals or the attempt budget, whichever is longer.
- The Owner sees current targets in Overview and related entries on current
  connection details. Inspect Iran and comparison locations separately.
  A timeout is unconfirmed. Missing observations are not failures.
  Refreshing or opening a page does not submit a check.

Use `nodrix ops -socket "$CONTROLLER_SOCKET" automatic-checks` to read
and `automatic-checks-save` with JSON on stdin to change the policy.
Local GET/POST use `/v1/automatic-checks`. Delegated API and MCP operations
`automatic_checks` and `automatic_checks_save` require explicit fleet scope
(`*`). Copy `policy.writer_generation` and `policy.revision` into
`writer_generation` and `expected_revision`. Supply `enabled`, positive
whole `interval_seconds` and `confirm_public` (true when enabling).
Refresh after a conflicting edit.

Optional Controller JSON object `public_checks` tunes operational defaults.
Use nonnegative, representable values. Omitted or zero selects the default.
No API key is required. Allow Controller HTTPS to check-host.net.

| Key | Default | Purpose |
| --- | ---: | --- |
| `node_source_age_seconds` | 900 | Maximum source age for node discovery |
| `node_receipt_age_seconds` | 900 | Maximum receipt age for node discovery |
| `observers_per_region` | 2 | Requested observers per region, subject to availability |
| `concurrency` | 2 | Simultaneous automatic attempts |
| `max_backoff_seconds` | 3600 | Backoff ceiling, never below normal spacing |
| `timeout_ms` | 0 | Override both adapter (10 s) and attempt (15 s) budgets |
| `poll_interval_ms` | 1000 | Provider result poll interval, keep below the adapter budget |
| `response_bytes` | 1048576 | Maximum bytes per provider response |

Set both discovery ages in line with Agent capability publication intervals.
Provider options apply to manual and automatic requests. External limits
and shorter caller deadlines still apply.

#### One-time checks

Open a current connection in Connections or Monitoring and expand the
Check-Host form. Select a **public IP you are authorized to test**, then
choose Ping or TCP with the intended port. Confirm disclosure before each
new check. [Check-Host](https://check-host.net/about/api) may publish the
target and results. The Controller sends the numeric address, optional TCP
port and selected observer identifiers. No path names, private probe
definitions, login material or URLs are sent. The manual operation is independent of the schedule.

Check-Host discovers available locations at submission. The adapter
by default selects up to two Iranian networks and two comparison networks with
distinct ASNs when available. Locations are provider-reported. An absent
Iranian observation means no measurement there. Compare the same IP,
method and port within the same run. Check the individual rows when a
region is mixed or a result is partial. An inconclusive result means the
provider responded but no observer supplied usable evidence. Latency is the mean for successful
Ping replies or the TCP connection time in milliseconds. A timeout alone
cannot establish filtering. If an observer or the provider fails, inspect
the source and retry explicitly if appropriate.

A public reply is independent of a private receiver's response. If a
public TCP connection succeeds while the application check fails, inspect
the selected forwarding entry, receiver and engine evidence. A shared
public IP does not transfer health between connections. This view never
reroutes traffic, changes an incident or sends a notification.

#### Authorized operations

The local owner can use `nodrix ops -socket "$CONTROLLER_SOCKET" external-check`
or POST to `/v1/connections/external-check`. API and MCP use `external_check`.
Read the current `kind`, `id`, `revision` and `current_writer_generation`
from `connection_detail`. Supply those first three fields and copy the
writer value into `writer_generation` (including an empty value for the
ordinary writer). Add these fields to the same input document.

| Field | Value |
| --- | --- |
| `provider` | `check_host` |
| `address` | Public numeric IPv4 or IPv6 without a scope identifier |
| `method` | `ping` or `tcp` |
| `port` | TCP port 1 to 65535, omitted for Ping |
| `confirm_public` | `true` after disclosure approval |
| `request_id` | Fresh 32-character lowercase hexadecimal request identifier |

Use the same actor and unchanged request for replay. A reservation commits
before submission. A duplicate returns the receipt without repeating
the external effect. Newer admissions take precedence even if an older
measurement finishes later. After an interrupted request, inspect its
receipt before deciding to submit a new ID. Provider IO is bounded by
the request deadline and the adapter budget (ten seconds by default). The Controller
reserves a portion of the remaining time to persist partial results and
return them before the response deadline. The Controller
reports an unfinished reservation as interrupted after the attempt budget (fifteen seconds by default).
An interrupted submission may already have reached the provider.

Scoped initiation requires both `external_check` and `connection_detail`
on all participants. Reading observations requires `external_health` in
addition to the respective connection read permission. A submitter without
report access receives just a receipt. API and MCP `external_health`
take `kind`, `id`, `revision` and optionally `request_id` to read
a particular report for the current revision. Without the identifier
the latest submission is selected, as in the connection views. The
Controller reports the check window using its own admission and completion
times. The receipt freshness policy defaults to 15 minutes measured from
admission. Stale results are historical, and an inconsistent clock gives
no current verdict.

### Unified logical connection catalog (R1 development)

```sh
nodrix ops -socket "$CONTROLLER_SOCKET" connections
printf '%s' '{"kind":"workflow","id":"example-workflow"}' |
  nodrix ops -socket "$CONTROLLER_SOCKET" connection-detail
nodrix ops -socket "$CONTROLLER_SOCKET" connection-save < group-edit.json
printf '%s' '{"kind":"group","id":"existing-connection"}' |
  nodrix ops -socket "$CONTROLLER_SOCKET" connection-detail
```

The list merges the retained pair-creation workflows and explicit logical
groups using the distinct `kind,id` identities; no workflow row is copied
into another table. Use `-node`, `-q`, `-limit` and `-cursor` as with
ordinary list operations. Use `-state active`, `-state retired` or `-state all` for association filtering (unfiltered CLI/API lists retain both kinds; Web defaults to active). It returns selected Nodes, constituent engines,
group revision/retirement or receipt-derived workflow progress; runtime
evidence is qualified on detail, not inferred from a list badge. A group
may contain a single standalone member, existing/adopted members or shared
members from different connections. No inferred peer or native effect.

An explicit group edit selects `id`, `name`, `retired`, the current
`writer_generation`, `expected_revision` (zero for a new group), and
`members`, an array of exact central/returned InspectSelection records.
Only explicitly selected new references must match the current retained
record; unchanged historical references survive metadata edits. Saving an
identical edit again returns the same revision; a stale edit does not
overwrite newer intent. An explicit empty member array is valid metadata.
Retirement or membership removal does not stop, detach or remove a
native instance or change its other groups or Service bindings.
For a historical explicit group revision, include `revision` in
connection-detail. Workflow detail projects the latest reviewed plan;
complete historical workflow evidence remains in creation-status.
Workflow detail returns the independent current name revision (absent/zero
before the first rename). Save a workflow name using the same connection-save
operation with kind set to workflow, id, name, current writer_generation and
expected_revision equal to name_revision (zero initially). Do not supply
membership, pair or retirement changes with a rename. The Controller checks
current authorization over the retained participants and exact writer/revision;
identical replay returns the retained receipt. Names are searchable before
pagination, without a parallel association. Name changes keep the current
Controller schema version. Native database backup includes the revisions.

For a reviewed workflow, use **Review deletion** on its detail page or
the equivalent guided console task. Review the exact eligible native
members and preserved shared, independent or reused members. Confirmation
retains a single deletion commitment, prevents further creation-stage
admission and automatic compensation, and uses ordinary native Jobs
and receipts. Already admitted Jobs are not canceled. A compatible
authenticated Agent poll advances the relevant work; an offline member
remains pending. Reconciliation, inspection and exact selected removal
are ordered so dependents are handled before their prerequisites.
Ownership, current revision and other use are checked again before
removal; stopped instances need not be activated. Verified absent
managed intent can be settled without removing a replacement instance.
An unknown or rejected effect is not proof of removal. Unresolved
protected pairing and blocked or changed selections require explicit
recovery using the current authoritative evidence, not hidden retries.
Existing independently verified removal receipts can settle blocked
members. The association retires when its eligible members are settled;
preserved members remain distinct from verified cleanup, and the original
plan, commitment and receipts remain available in history.

The Unix-owner CLI accepts the same exact selection used for retirement:
`connection-delete-preview` reads `workflow_id`, `plan_revision`,
`stage_revision` and `writer_generation`. Review the returned document,
then pass it to `connection-delete-confirm`. Exact confirmation replay
recovers a lost acknowledgment without duplicating effects.
`creation-status` exposes the retained deletion commitment and its
progress. There is no separate delegated Delete grant or native executor.
For blocked cleanup, correct the reported cause and use **Review retry**
on the same connection detail (or choose Retry in the guided console).
The same preview/confirm CLI selects only currently eligible blocked
members. The new review is bound to the committed deletion and its
current progress; changed authority, selection, shared use or intervening
progress requires another review. Completed and pending peers are
untouched. A rejected inspection or removal can receive a new exact
inspection and selected removal; an uncertain prior removal retains
its original operation and shared-use guard, with a new reconciliation
rather than a second removal. A failed reconciliation of an uncertain
ordinary creation can likewise be reviewed again without repeating
creation. Earlier review and Job references remain in history.
Unqualified native identity, changed authority, missing history or
protected pairing recovery can still require the appropriate ordinary
exact recovery; Retry never adopts a replacement or bypasses it.

For metadata-only closure of a reviewed workflow, use **Review retirement** on its detail page or
the equivalent guided console task. The review is read-only. Retire
after verified cleanup requires exact, current-authority removal receipts
for all admitted native mutations; a rejected ensure, missing history,
unknown effect or changed fence does not by itself establish absence.
Reconcile and remove eligible resources through the existing native
operations first. Alternatively select **Detach association only**,
which records the reviewed logical retirement without requesting native
removal. Neither choice cancels already admitted Jobs, removes a reused
dependency or rewrites the original review and receipts. Both stop
admission of new stages and new automatic compensation for that
workflow. Original resources remain independently manageable.

The same Unix-owner CLI accepts the exact selection and review:
`connection-retirement-preview` reads a JSON object with
`workflow_id`, `plan_revision`, `stage_revision` and
`writer_generation`; `connection-retirement-confirm` accepts
`{"review": REVIEW, "mode": "verified_cleanup"}` or mode `detach`.
Refresh the review after a changed selection; repeat the exact confirmed
document to recover a lost acknowledgment. This retirement command is metadata-only; it does not initiate the
reviewed native deletion workflow.

The detail reports both selected historical and current retained records,
with the same management and qualified Native evidence as creation-evidence.
Peer/payload must be established independently. Use the exact current
member selection in the ordinary Service binding or resource operation
path; a logical group is not a new scope of authority or a requirement
for ordinary standalone engine management.

For independent lifecycle actions, select the current member's record,
set an explicit inspection operation `id` and `lifecycle: true`, and
submit the ordinary `inspect` operation. After the verified inspection:

```sh
nodrix ops -socket "$CONTROLLER_SOCKET" instance-lifecycle-preview < lifecycle-selection.json > prepared.json
# Review the exact prepared command and submit only the intended effect.
nodrix ops -socket "$CONTROLLER_SOCKET" submit < prepared.json
```

The selection contains `inspection_id`, `operation_id`, and the selected
native `action` (e.g. stop/start/restart/detach/adopt). The local preview
and existing Web handler share the same verified inspection-to-command
preparation and ordinary preview. The Agent remains responsible for
exact ownership/native selection and effects. An explicit `remove` can
also be prepared from the verified managed native inspection. The
ordinary Remove journal, claims, dependency checks and receipt contract
are retained; the Agent and native provider recheck the selected
ownership/identity/revision. An owned stopped or drifted configuration
does not require activation before removal. An uncertain removal retains
its claims until exact reconciliation; replaying its Job does not remove
a replacement instance. This is an individual native operation, not
connection-level cascading Delete. Ordinary unselected Remove remains
available under its existing ownership contract. Lifecycle changes do not
rewrite group history or silently rebind Services; refresh current detail
and explicitly select a different reference when desired. These commands
use the existing authenticated Unix owner socket. They are not an
additional delegated API/MCP or new human-facing layout.

## Independent engine instance lifecycle (R1)

Open **Connectivity → Tunnels & Engines** and match the node, resource and role.
**Native runtime** uses the same scoped evidence as Monitoring. Expand **View evidence** for freshness and local components. A named connection opens its path and checks when detail access permits. **Returned local state** records an explicit return of local authority. A missing handback says nothing about current traffic or process state.

Expand **Details** for the intended record and choose **Inspect lifecycle**. Open the verified operation and use **Edit native configuration** for an eligible Backhaul or FRP instance. Compare the retained settings with the proposed values before queueing. **Back to configuration** reopens the draft. **Inspect saved configuration** alone does not select a lifecycle revision for editing.

Review the independent management intent and native activation. Choose Start, Stop, Restart, Detach or explicit Adopt where applicable, review the exact prepared selection and confirm. Refresh the observation if its ownership or native revision has changed. The Controller queues the selected operation; the Agent independently verifies it before execution. An inspection or prepared preview does not change the instance.

| Operation | Effect |
| --- | --- |
| Stop | Pause/stop the selected native instance durably, keeping configuration, artifact selection and claims. |
| Start | Resume that exact managed instance. |
| Restart | Restart the selected managed instance (resume if stopped); no unrelated native service restart. |
| Detach | Relinquish management without stopping or removing native configuration. Logical references remain independent. |
| Adopt | Explicitly acquire management of the exact observed active or stopped configuration. |
| Remove | Existing separate native removal workflow with ownership/dependency checks. |

Controller and Agent interactive consoles provide the **Instance lifecycle** workflow. For machine consumers use the existing typed inspect, job, preview and submit operations; set the inspection selection's `lifecycle` boolean to true. A verified lifecycle inspection returns `desired_lifecycle`, `native_lifecycle`, `lifecycle_revision`, `native_instance_identity` and `native_instance_revision`. Construct the exact action with `instance_lifecycle` containing `revision`, `native_identity`, `native_revision` (and `native_state` for adopt), using the inspection command's resource, node, epoch, writer and fence. Use a fresh operation ID for a deliberate new action; retain the same prepared document for exact retry. Owner CLI and delegated HTTPS/MCP use the existing operation/action/node/resource grants; local Agent actions use its exact local authority/takeover and typed release. Do not interpret a stopped instance as an absent configuration or automatically repair an intentional stop. A restart with uncertain execution cannot be certified solely by observing that the instance is active.

These operations require the selected installed adapter's compatible native activation contract. STL uses conditional pause/resume/restart; Backhaul and FRP use the verified owned unit lifecycle. No automatic activation of a dependent instance, forced upgrade, or new OS permission is implied. Command v3 and negotiated feature `native_instance_lifecycle` preserve exact typed admission. The current Controller and Agent schemas contain lifecycle state from initialization. Restored-writer handover admits exact post-snapshot records atomically with history and authority, without feature-driven schema changes. The selected Writer, epoch and fence remain part of lifecycle inspection and review. Restoring or transferring authority does not resume an intentionally stopped instance. A verified local effect does not prove peer or application traffic; installed-native qualification remains separate.

## Receipt delivery and reconciliation

If either the remote receipt or local evidence endpoint returns HTTP 413,
the Agent retains the entire receipt in SQLite and logs the operation and
scope. Later receipts for that scope wait behind it. Each authenticated
cycle retries the head once while independent management and telemetry
can continue. Check the configured request envelope at the Controller and
any intermediary, then allow the original receipt to synchronize. Verify
the original operation and fence before retrying anything manually.
A malformed request or an older peer returning 400 requires diagnosis.
Never discard the journal or resubmit an effect to bypass a size error.

Job admission (including scheduled path runs), dispatch and evidence
acceptance upgrade an asynchronous PostgreSQL session
(`synchronous_commit=off`) to `on` for the transaction. Existing
`remote_apply` is preserved. Keep durable storage and WAL flushing enabled.
This protection leaves the database default unchanged.

In the local `ops` CLI, `handoff-cancel` takes the path ID via `-id`
and reads no JSON. A lost response to `connection-delete-preview` or
`connection-retirement-preview` reports `read_failed`. A lost response
to confirmation or cancellation can mean `submission_unknown`. Inspect
the exact operation before repeating it.

## Actual coverage boundary

| Surface | Native implemented scope | Not implied |
| --- | --- | --- |
| Controller / Agent | Typed STL GRE and IPIP (native/FOU/GUE), L2TPv3, WireGuard, IPsec ESP/NAT-T, WireGuard WSS/QUIC and MASQUE through their compatible native contracts, paired and adopted Spoof Direct TUNs with verified attachment; Backhaul TCP/TCPMUX/WS/WSS/WSMUX/WSSMUX/UDP with native mappings/options; FRP forwarding; logical IPv4 and engine-neutral route bindings; independent engine installation/selection/migration, native lifecycle, enrollment, exact receipts, local authority, adapter discovery, directed manual path/probe operations and retained evidence; durable reviewed pair creation/correction, unified logical connections and explicit Service binding; recipient-bound protected native handoff delivery and durable receipts, reviewed automatic WireGuard/IPsec/WSS/QUIC/MASQUE/Spoof pairing and import, exact guarded terminal compensation | Universal mode/environment or traffic support, managed Spoof attachment without a native witness, installed automatic pairing across every provider, arbitrary engine/provider management or automatic Service rebinding |
| Web | Overview, profile-based Add node, prepared-bundle onboarding, node registration/details/revoke, labels/groups, revisioned logical services and endpoints, per-node discovery and contact evidence, scoped native resource/operation workflows covering all plain STL modes, native Backhaul transports and role-specific options, FRP and typed route attachments, independent instance lifecycle inspection/review, contextual FRP registration diagnosis, manual path qualification and schedules, retained monitoring and recovery/storage/settings, owner-local delegated Client lifecycle, human login/session isolation, Owner account administration, own API/MCP channel and linked credential administration, scoped node/resource/job, logical-service, connection, retained workflow-history, monitoring and contextual Doctor reads, versioned node metadata and logical-service catalog edits; unified Connections list/detail, plain-STL/direct/reused and WireGuard/IPsec/WSS/QUIC/MASQUE Quick Link + optional Backhaul/FRP reviewed creation with native role/transport options and per-end tuning, metadata grouping, typed rejected-member correction and exact dependency correction, scoped member inspection/lifecycle, Backhaul/FRP native configuration edit, targeted repair and STL tuning, durable Owner and scoped human continuation | Universal protected material/role transitions and advanced correction, installed generated-profile Web/SSH onboarding and installed Web pairing acceptance, implicit OS account/grant provisioning, live topology/health, automatic path optimization, complete alert/chart policy presentation, DNS/CDN or comprehensive provider-specific native editing/replacement workflows |
| Interactive CLI / TUI | Local role selection, EN/FA menus, guided private initial configuration, Node identity, local/release first-install and retained-worker preparation/confirmation, native lifecycle and enrollment preparation, guided native resource operations sharing the Web native mode catalogs and form compiler, independent instance lifecycle operations, optional Controller trust generation, explicit APT preview/apply and reuse, guided path/probe definitions, local WireGuard selected-document workflow, delegated-client and local Owner human-account/linked-connection private preparation and confirmed admission, typed metadata/service document operations, logs/recovery; guided unified Connections, direct/reused/plain-STL and WireGuard/IPsec/WSS/QUIC/MASQUE Quick Link + optional Backhaul/FRP, review/status, typed rejected-member correction and ordinary native edits | Universal protected material transitions and advanced failure/dependency correction, full public-bootstrap and independent Agent install/join, other native package-manager integration, all advanced workflows as forms, installed visual/operational acceptance, complete Web settings or complete delegated human operator parity |
| Structured CLI / local API | Fresh Controller local host setup, dedicated native database provisioning, resumable local installation with actual process/panel readiness, native owner reads, typed preview/queue/inspect, local native discovery and diagnosis, FRP correlation, protected operator-local native workflows and owner-authorized protected Agent handoff delivery, engine preparation/version selection and typed single-node remote update, local Agent operations, durable reviewed pair/correction and unified connection catalog with native detail, independent lifecycle, explicit Service binding, owner-local delegated client management and human-account/linked-connection reads, private preparation and exact submission over the local Unix API | Complete delegated human operator CLI parity, arbitrary remote local-owner access or universal native protected material automation |
| HTTPS API / MCP | Optional separate TLS listener, current client credentials and scoped grants, shared typed operations/catalog including scoped logical services and node metadata, scoped Connections list/detail/save and native lifecycle preview, reviewed pair/remaining-stage confirmation with durable current-grant continuation, revocation/expiry/rotation and explicit fresh remaining review, scoped Recovery metadata; user-linked credentials with current account grants and channel-specific authority | Human account/channel/credential administration by a machine credential, unrestricted protected material access, arbitrary shell/files, archive download or local-owner delegation |

The typed Backhaul resource supports `tcp`, `tcpmux`, `ws`, `wss`, `wsmux`, `wssmux` and `udp`. Only TCP accepts the additional UDP forwarding flag; UDP transport claims a TCP control listener, UDP tunnel listener and UDP entries. TLS server material is referenced by protected local credential IDs and snapshotted with the owned instance; native client verification behavior is unchanged. The alternative `native` configuration supports multiple address/port mappings, inclusive ranges, explicit destinations, bare destination ports and same-port loopback forwarding. An empty native server mapping list is control-only. Shared interval claims and exact listener counts identify verified, missing, partial and conflicting ownership without implying payload delivery. Role/transport-specific options preserve omitted, explicit zero and false values; native behavior supplies defaults. Address-qualified ranges render as individual native mappings where upstream lacks an address-qualified range grammar. The upstream resolver's destination grammar and actual network reachability remain provider concerns. No new artificial range-count limit applies.

The single-node Web form, Connections endpoint configuration and guided
console share the native STL and Backhaul mode catalogs and endpoint
compiler. Provider-specific applicability controls fields and options;
FRP reuses its native compiler, and route attachments use the same typed
representation in the console and Web. Catalog round-trip and browser
regressions detect presentation drift. Protected STL handoff remains a
separate pairing workflow rather than a substitute plain-link operation.

Native Backhaul commands, including advanced TCP and instance lifecycle, use wire v4 and negotiated `backhaul_transports` (plus the applicable operation feature). Ordinary TCP and its v1/v3 operations use their exact representations. The current schemas include native records and restored-writer handover state from initialization. Native v0.7.2 loopback qualification covers all seven transports, multiple mappings and bidirectional TCP/UDP payload where supported; it does not prove installed cross-host operation. Native diagnostics and storage are described below. Separate installed A/B direct and composed IPv4 evidence covers all seven transports; full installed verification of operator forms, additional applicable compositions and independent-host/field acceptance remain separate obligations.

#### Automatic material for reviewed pair creation

Leave both Backhaul or FRP token references empty to select one new shared
token for the reviewed pair. The Controller preview is read-only; confirmed
stage admission generates and retains the selected token once. Backhaul WSS
and WSSMUX servers with both TLS references empty select a self-signed
certificate/key for the chosen dial host (365-day default). This does not
change native client verification or establish public trust. An FRP
registration listener with an empty credential reference selects generated
registration material. FRP TLS otherwise keeps native defaults or the
explicitly selected references. Existing named references are preserved;
when only one token reference is supplied, the other selects that existing
reference and it must be available to its native role.

The existing Controller PostgreSQL store retains generated sources;
authenticated job dispatch delivers only the exact selected material to the
authorized Agent, which publishes it in the configured native credential
directory without replacing a different existing source. Ordinary plan,
job and receipt documents carry references, not credential bytes. Full and
compact Controller backups include the retained sources. Exact replay and
remaining-stage correction reuse retained generated material; removing one
instance does not retire shared sources or another instance's snapshot.
Retained material is not automatically rotated or garbage-collected with
instance removal. Use existing explicit native configuration and certificate
lifecycle operations for changes. A missing retained source needs recovery,
not silent generation of a different credential.

Automatic pair material uses command v12 and negotiated
`creation_material_v1`; the current Controller and Agent layouts retain exact selected material history. Existing named local
references and ordinary jobs do not require new engine versions. An
incompatible Agent cannot receive the generated material job.

#### Shared local certificate material

NODRIX owns an engine-independent local certificate generation store. It does not require a domain, a public CA, an active Controller, or any listening port to generate a self-signed pair or import an existing issuer's pair. Use the selected local OS provisioning account; the store is private to that account and may be configured on each authorized node independently. A generation identifier is the SHA-256 of the canonical public PEM chain prefixed by `cert-`, not a private key digest. The private key must match the leaf. Import validates the pair, current validity and optionally selected DNS/IP identities; public trust and the consumer's peer verification policy are separate. New generations are staged and durably published together without replacing older ones. Existing Certbot live symlinks are supported as explicitly selected import sources; their opened regular files must be trusted. No public ACME contact or DNS change is performed by these commands.

Select an absolute store below an existing trusted parent and provide a protected local JSON plan:

```json
{"store":"/var/lib/nodrix/certificates","method":"self_signed","names":["localhost","127.0.0.1"],"validity":"8760h"}
```

```sh
nodrix deployment-local -action certificate-provision -plan /path/to/plan.json
```

Omitted names default to localhost for self-signed generation; omitted validity defaults to 365 days. To import externally issued or renewed material instead, select `method: "import"` and absolute `certificate` and `key` source paths, with optional `names` for identity checks. The result contains public metadata, validity, generation and local material paths, never key bytes. `certificate-inspect` accepts a plan with `store` and `generation`; `certificate-list` accepts only `store`, listing qualified and individually unqualified generations without repairing them. Retained expired generations can be inspected. Reimport of the same valid pair is idempotent.

To use a shared generation with Backhaul or FRP, select the optional Agent-level `certificates` store path and set the existing TLS `certificate` and `key` references to the same exact returned `cert-...` generation identifier. Independent legacy flat credential references and token/CA selection retain their existing meaning. A shared generation selection never falls back to another generation or flat file when unavailable. The native adapter snapshots the pair into the exact owned instance using its existing protected file layout; no service account needs broad access to the certificate store. Panel can use the returned exact PEM paths through its existing local TLS file configuration where the selected account has access, sharing the validation implementation while retaining existing optional ACME behavior. Do not automatically broaden access to a store or its key for a different service account.

Importing a renewal stages a new generation, **not** a change to an already-owned native configuration. Apply a selected generation to an existing managed TLS consumer using the typed operation `certificate_apply`. Backhaul TLS server and FRP server/client with an existing certificate/key pair reuse the same protected snapshot transaction. The selected generation must be present in the node-local store. Trust anchors, credentials, native options, artifact selection, claims and desired active/stopped intent remain unchanged. An active instance may be interrupted while its owned service is restarted; an intentionally stopped instance stays stopped. This does not change the upstream verification policy.

For the structured owner CLI or scoped HTTPS/MCP, request an exact lifecycle inspection of the current resource (see **Instance lifecycle** above), retrieve the verified command and receipt, then prepare a new command using the same `resource`, `node`, `epoch`, `writer_generation`, `fence` and authorized actor. Use a fresh ID, `version: 5`, `action: "certificate_apply"`, omit `instance_lifecycle`, and include:

```json
{
  "certificate_application": {
    "generation": "cert-<selected public chain SHA-256>",
    "activation": "<receipt desired_lifecycle>",
    "selection": {
      "revision": "<receipt lifecycle_revision>",
      "native_identity": "<receipt native_instance_identity>",
      "native_revision": "<receipt native_instance_revision>",
      "native_state": "<receipt native_lifecycle>"
    }
  }
}
```

These are fields of the complete command; replace the placeholders using actual provisioned and inspected values. Review with `nodrix ops -socket /absolute/controller.sock preview < command.json`, submit the resulting exact prepared command with `nodrix ops -socket /absolute/controller.sock submit < prepared.json`, and inspect its job and receipt. A local Agent owner can use the existing `local-operation` command and exact local authority. A verified receipt changes the desired spec to the selected generation and reports `previous_certificate_generation` when the old pair was valid as retained material. The previous pair is preserved in the common store before inactive snapshot retirement; its current expiry remains separately observable. A malformed prior pair is not published as a qualified rollback generation.

After an interrupted operation, ordinary `reconcile` observes the exact pending outcome and completes safe retirement without restarting the service. If activation or snapshot selection is unresolved, use a fresh typed `reconcile` command, version 5, same original resource/node/fence, no `certificate_application`, with `certificate_recovery` containing the original `operation_id`, `source` (`local` or `remote`), exact original `fingerprint`, and explicit `direction` (`resume` or `rollback`). Recovery uses the retained preparation, not a new certificate or a new configuration. A durably selected terminal outcome must finish reconciliation first; to reverse it afterward, inspect the current instance and select a retained qualified generation in a new `certificate_apply`. Same-document retries are idempotent. Review actual native activation and peer traffic independently; a management receipt is not proof of peer connectivity.

Command v5 and negotiated `native_certificate_application` protect mixed-version execution; applicable engine features are also required. Current schemas retain the exact history and explicit writer binding. Restore using a current reader. Existing authorization, local authority, recovery and protected credential custody apply; no extra admission probe, public CA or listening port is required. Do not overwrite marker-bound files or treat native Backhaul WSS payload as proof of peer certificate validation. Automatic external issuance/renewal integration and additional DNS-01/TLS-ALPN-01 providers remain separate candidates, independent of the tunnel's listening port. Dedicated Web/TUI presentation remains part of the outstanding operator workflows.

#### Native Backhaul diagnostics and usage storage

Both roles support optional `backhaul.native.options.pprof`, `web_port` (native monitor disabled at zero), and `sniffer`. Omission does not enable a diagnostic listener. Backhaul v0.7.2 starts the Web monitor only when `web_port` is positive; with sniffer enabled it writes native per-port usage counters periodically (not captured packets). `pprof` uses native fixed TCP ports 6060 (server) / 6061 (client); the native Web and pprof listeners are wildcard, unauthenticated HTTP. They are opt-in native endpoints, not part of the authenticated NODRIX API. Select host exposure deliberately; do not enable them on an untrusted public interface without appropriate network access controls. Their actual binds participate in the shared socket claims. Diagnostic absence or an invalid usage sample is separate from native process/peer/payload activation evidence.

The adapter maps the native `sniffer_log` file to `backhaul.json` within the exact owned instance, not a remote-selected host filesystem path. The published config, owner marker and TLS materials remain immutable; only that existing root-owned, engine-group-writable data file is mutable. The packaged systemd template grants write access to this file alone under `ProtectSystem=strict`. A custom locally selected template/root must supply the corresponding native write path. Update template selections through the existing authorized template/version lifecycle, not an in-place unverified fragment edit. Stop/start/restart and selected artifact rebind retain the usage file; explicit owned removal retires it with the instance. If a local administrator removed the data file, exact owned stopped start can recreate an empty native counter file without replacing existing data. Unexpected names, links or untrusted ownership are not accepted. Native file reads publish only an advisory persisted total, port count and file update time; incomplete/changed snapshots are unknown, not zero traffic or a reason to restart. Native counter semantics and reset behavior are not promoted to verified throughput.

New Backhaul clients created through the forms retain an editable native
configuration even when every advanced field is blank. Existing snapshots
keep their original settings. The seven v0.7.2 transports are `tcp`, `tcpmux`,
`ws`, `wss`, `wsmux`, `wssmux` and `udp`. The upstream `mux_session` field
has no runtime consumer in this release. Usage log paths remain managed.

Native `skip_optz` preserves the provider's omission/explicit value semantics. The existing separate unprivileged service account and capability bounding set are unchanged. Backhaul may attempt host-wide sysctl tuning and fail under this authority; local service startup does not certify applied kernel tuning. Do not grant broader host authority or infer optimizer success from a configured flag.

### R1 engine and platform qualification boundary

The following distinguishes observed development and controlled private
installed evidence from a Stable support declaration. The selected
Debian 13 amd64 environments are tested references, not fixed runtime
allowlists. Actual host prerequisites and selected provider capabilities
remain relevant; no claim for untested architectures or kernels is inferred.

The table records historical qualification and unqualified cases, not an
active backlog. The narrowed [ROADMAP](ROADMAP.md#2-release-r1--network-manager-active-target)
and [#69](https://github.com/AChWorks/nodrix/issues/69) alone determine which
gaps block R1. Deferred field, recovery and matrix coverage is not a release gate.

| Target | Observed representative qualification | Unqualified cases / limitations (not all R1 gates) |
| --- | --- | --- |
| Linux amd64, Controller / Agent | Exact private artifact and source rebuild, native PostgreSQL/SQLite/mTLS; actual private systemd installation, independent update, compatible rollback/re-upgrade and selected local-file fallback under origin failure; manual/offline generated-identity enrollment; actual mTLS alternate path, total partition, local authority, stale-command rejection and Controller restart with uninterrupted native payload; composed owner Web/SSH prepared-bundle journey through real private SSH/SFTP and native preparation, with an isolated service-manager fixture; local generated-profile HTTP catalog/form validation, durable identity-view binding and native preparation with both issuer selections; actual ordinary Web/SSH installation using an exact private reusable profile, verified Controller-local artifact fallback, certificate-time failure and successful same-selection Retry on a fresh Debian 13 amd64 Agent, with unchanged prepared identity and authenticated contact ([installed SSH evidence](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7735009874)). | [Preview 4](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7801430148) verified public assets, private mirror SSH enrollment and two-Agent Backhaul TCP traffic with preconfigured adapters. Other transport variants and field evaluation remain open. |
| Panel direct HTTPS / ACME | Real local direct HTTPS listener, trusted synthetic CA, certificate replacement on new handshakes, invalid material rejection and recovery, secure owner session and EN/FA; offline ACME cache reuse across independent listeners and configuration/ALPN checks | Live direct ACME issuance/renewal and selected installation/ingress qualification remain separate; no public CA contact in the local test |
| STL native GRE | Actual native five-peer keyless GRE TCP/UDP, independent lifecycle and scoped removal, directed and shared-address FIB; bounded exact-candidate direct/GRE/IPIP/FOU comparison and existing A/B installed-baseline bidirectional comparison | Independent physical-host and field performance, including representative management cost at field scale |
| STL native WireGuard | Actual protected operator-local pairing, keyed GRE/WireGuard independent lifecycle, directed traffic and exact scoped removal in native Linux fixtures; selected active/stopped tuning and repair/receipt replay with STL v0.1.41 | Full installed operator journey, remaining applicable composition and independent physical-host/field qualification; no universal host compatibility claim |
| STL IPIP | Actual five-peer native mapped-user namespace lifecycle and bidirectional TCP/UDP on the selected Debian 13 guest; exact candidate private IPIP bidirectional comparison, existing installed baseline A/B IPIP simultaneous traffic | Exact installed field and sustained independent physical-host performance; earlier cross-VM baseline is not the current candidate |
| STL GRE/FOU | Actual two-peer and five-peer native private Linux lifecycle, source-bound FIB and receive mappings; TCP/UDP in both directions, GRE standby and sibling continuity, exact stopped removal; exact candidate and STL v0.1.41 in the authorized Debian 13 guest; connected 60-second per-protocol bidirectional load with actual Controller/Agent/PostgreSQL management, telemetry and concurrent API reads; native Agent/Controller restart and alternate/partition continuity | Independent physical-host, field performance and larger/longer workload remain separate. Mapped unprivileged user namespaces cannot establish the required kernel authority for FOU mutation; module presence alone is not qualification |
| STL GRE/GUE, IPIP/FOU/GUE, L2TPv3 | All seven plain profiles, including these modes, exercised in paired isolated native Linux namespaces: exact provider creation/readback, tuning, lifecycle, route witness, scoped removal and bidirectional ICMP; actual native bound database restore with synthetic management effects | End-to-end application TCP/UDP evidence for remaining compositions, installed operator journey and independent-host acceptance; ICMP is not application traffic |
| STL WSS / QUIC / MASQUE / IPsec ESP and NAT-T | Actual A/B private installed native lifecycles with acknowledged Controller/Agent operations, receiver-hash-confirmed TCP/UDP and scoped retirements; separate selected native MASQUE recovery, WSS arming and protected handoff recovery fixtures | WSS positive post-reboot/extinction reconciliation and distinct QUIC/IPsec positive native reconciliation; installed protected cross-node transfer/native import and complete installed operator journey; no WAN, continuous-session or new reboot acceptance |
| STL Spoof | Existing committed Links support protected resource projection, explicit ownership, native lifecycle, TX queue, peer attachment, monitoring and guarded removal. See [managed carriers](#managed-carriers-through-the-shared-api-and-cli). | Agents use native Setup Code v2 review. No ordinary Quick Link or general prefix routing. |
| Backhaul / FRP | Actual installed owned-systemd lifecycle; Backhaul v0.7.2 all seven paired transports on direct IPv4 and existing IPIP paths (92 receiver-verified samples), selected stop/start with sibling continuity, native IPv6 control/entry and hostname backend loopback; FRP v0.71.1/v0.72.0 two-VM independent in-place migration and reverse (20 acknowledged operations, 24 matched TCP/UDP samples) | Full installed verification of forms and composed services, remaining applicable composition and field/mode qualification; explicit bracketed IPv6 backend resolver limitation belongs to Backhaul v0.7.2, not a NODRIX admission restriction |
| Independent engine distribution | Exact verified released artifacts, compatible installed selection, native installation and independent version transitions/rollback for STL, Backhaul and FRP in scoped fixtures; native state and unrelated instances preserved | Complete installed operator workflow and selected distribution/mirror/field acceptance; no forced upgrade or fixed version ceiling |
| Reviewed creation, unified Connections and Recovery | Actual PostgreSQL/mTLS/SQLite Controller and Agent workflow acceptance, durable selective correction, exact logical catalog and native detail, explicit Service binding, independent member lifecycle, actual Full/Compact ZIP restore and Controller process restart; installed FRP ordinary native edit, port-conflict correction, exact terminal automatic cleanup and independent TCP/UDP payload | Every protected pairing/provider combination and advanced operator correction/recovery; synthetic native-effect fixtures do not certify installed traffic |
| Native address and route / service composition | Representative shared and independent claims, typed route and service composition, directed repair and scoped cleanup; real shared logical address and paired FIB in private fleet | Remaining installed physical shared-address/FIB/RPF, independent-host service/performance acceptance |

The existing A/B guests have separate kernels but share a single
physical host; their measurements are not independent physical-host or
WAN evidence. The exact artifacts, kernel/provider versions and measured
results live in the [R1 work item](https://github.com/AChWorks/nodrix/issues/69),
including [installation](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7469045902),
[Backhaul/FRP](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7469126784),
[IPIP](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7469716533),
[GRE/FOU native lifecycle and fleet](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7470555564),
[manual enrollment](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7469773457),
[bounded baseline performance](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7470301716),
[exact native performance and Agent restart](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7470819403),
[connected native management resilience](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7470852819)
and [connected resource-cost comparison](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7470924056).
Reuse the later exact [plain profiles, tuning and Backhaul matrix](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7484670198),
[independent distribution and FRP migration](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7497389470),
[installed WSS/QUIC/MASQUE/IPsec ESP](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7504571592),
[protected recovery and Spoof contract](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7505288745),
[installed IPsec NAT-T](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7505496450),
[isolated native recovery](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7515042985),
[reviewed creation, connection catalog and restore](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7519115814),
and [remaining recovery acceptance](https://github.com/AChWorks/nodrix/issues/28#issuecomment-7518666221).
Do not repeat qualified native transport tests absent a changed contract
or material risk. The active R1 checkpoint owns current dependencies and
unapproved interaction/security decisions, not this evidence summary.
The connected comparison sustained 200 Mbps TCP in each direction for 60 seconds
and approximately 100 Mbps UDP per direction for 60 seconds at selected offered
rates in the 2-vCPU guest, while 937 Inventory/History reads and actual telemetry
collection/delivery progressed. UDP receiver loss was about 0.04%; no reported
telemetry drops. These are measured reference workloads, not saturation tests,
production capacity, mode rankings, or runtime limits.
The active issue owns local/VM finalization and the later field/release
acceptance. Per the Owner decision, independent physical-host and field
qualification is deferred, not assumed successful. This table does not
establish production readiness. The private prepared Web/SSH, local generated-profile and direct
TLS fixture scopes are described in [the validation guide](../validation/stage-b/README.md).

The approved product direction and unresolved acceptance remain in
[PROJECT-SPEC.md](PROJECT-SPEC.md), [ARCHITECTURE.md](ARCHITECTURE.md) and the
authoritative development issue. The above describes implemented capabilities,
not final product completion or distribution readiness.

## Coordinated path qualification

From **Connectivity → Network Tests**, select the two enrolled nodes,
one or both directions and numeric sender/receiver IPs. Expand the options
for each direction to specify interfaces and endpoint-local managed resource keys.
The latest readings on a results page are scoped to its matching directions
and workloads. Check the measurement time and expand the details for raw values. Preview
resolves the selected resource fences and specification digests. Choose
TCP or UDP, listener port, duration, parallel streams, rate per stream,
optional payload/block size, and an overall coordination window. Blank
rate/payload uses the native default; rate zero explicitly requests the
native unlimited mode. Offered-volume estimates are not measured bytes
and exclude overhead. Review the exact scope and confirm the actual
traffic. Reuse the run ID for an exact submission retry, not a new
measurement. A new attempt needs a new run identity.

In Network Tests, **Repeat test** opens an editable draft with fresh run
and plan identities. Check the addresses and current dependency selections
again. Only an explicit confirmation submits traffic. The history table
keeps matched directions separate. Receiver goodput and UDP packet loss
and jitter require correlated reports. A dash means unavailable. Sender
RTT is the single-stream direct TCP mean from iperf3 (microseconds
displayed as milliseconds). The chart uses run order on the filtered page
and separates declared workloads and sender settings. Lines require adjacent
runs with matching observed settings at both ends. Incomplete receiver
metadata leaves standalone points. The chart is not a continuous
latency monitor or a ranking of equivalent network conditions. Interface
MTU observations do not measure path MTU.

For overlapping runs on the same pair, a waiting connector takes priority
over a later queued listener. This keeps single-slot Agents from waiting
on opposite tests. The original coordination deadlines still apply.

Select both nodes or enter their IDs in **New test**,
then use **Check iperf3 on selected nodes** before reviewing the test. The
panel reads the most recent authenticated report within the configured
contact window. A missing or stale observation is unknown. The Agent
checks executable availability during its regular poll without running
iperf3. This advisory check neither reserves a listener nor blocks review.
On an affected Debian node, install the client with `sudo apt-get install iperf3`
and decline daemon startup. Verify the Agent's PATH or the configured
absolute `path_workload.iperf3` override and execute permission, then check
again after the next poll.

The direct coordinated executor uses installed iperf3 and ss, one-off
foreground processes, numeric endpoint and optional device binding. It
does not require STL, change routes/MTU, install native tools, or start
permanent listeners. A selected dependency must match its local owned
native intent before and after execution; these checks do not establish
uninterrupted traversal. The receiver must first expose its owned
listener and exact process token through the authenticated poll. The
sender then uses the remaining window. Both directions can proceed
independently within the existing measurement concurrency budget; the
ordinary effect timeout is not the workload lifetime.

For an existing translated TCP service, optionally specify a numeric
entry IP:port and the connection initiator role for each direction. The
selected listener port and the non-connector node IP identify the backend
listener, not the translated entry. For reverse traffic the initiator
can be the receiver. The typed direction JSON adds
`"service":{"entry":"192.0.2.10:55211","connector_role":"receiver"}`
(forward initiation uses `"sender"`). Without this object the direct
executor remains unchanged. The service executor binds the connector's
selected source address/interface, prepares a one-off owned TCP listener
on the other node, and correlates independent payload bytes, SHA-256,
receiver-local elapsed time, stream IDs and the exact listener token.
Both directions of the same run can share the backend socket without
sharing operation identity or cancellation. The final role releases it.
Before a header claims an exact, still-unclaimed stream identity, its
temporary socket/reader is accounted separately from admitted payload
streams. Outstanding live identities bound each listener's pending
population; a shared Agent budget also uses sampled process descriptor
headroom, retaining spare capacity for other operations. When capacity
is contested, the least recently progressing unclassified connection
can be closed and joined to admit another candidate; a slow legitimate
header can be affected before its identity is established. There is no
shorter unconditional handshake deadline, extra workload stream/rate/
duration ceiling, or automatic payload retry. If descriptor observation
is unavailable, the transient working set follows the current Go
execution-worker count. Scope cancellation/expiry shrinks eligibility
and promptly retires excess unclassified sockets; admitted streams
are never evicted by the pending budget. Temporary Accept errors retry
with cancellable backoff. The Agent log summarizes evictions, scope
retirements, rejected headers, capacity refusals and temporary Accept
errors by run/backend without logging listener tokens. Descriptor
headroom is sampled, not a reservation or a guarantee against unrelated
resource pressure or unbounded authorized payload demand.
This uses the existing service forwarding configuration; it does not
create or alter a proxy or route. A missing service capability in the
authenticated session defers its operations and retained receipts.
The separate typed service action prevents older direct-only Controllers
from interpreting a translated workload as direct traffic. Plan downgrades
with the compatible writer and synchronized service receipts; an older
Agent journal reader is not qualified for pending service operations.
Service workloads currently implement TCP, with an unpaced default
rate and 64 KiB default payload block; neither the block default nor
the scheduling estimate is a traffic limit. A partially transferred
stream is retained without qualifying a complete receiver result.
Actual receiver bytes and time are distinct from offered estimates.
These paired observations do not prove cryptographic data-plane
authentication, uninterrupted routing, or generic UDP proxy behavior.

Observe the child operations and retained receiver evidence in the run
detail. Independently captured native reports must match session cookie,
reciprocal stream tuples, selected workload and receiver process; a
sender aggregate is not sufficient. A completed process is not a
successful measurement until both reports correlate. Different directions
can have different protocols/paths. Compare retained results only under
comparable parameters and conditions. Source time is not clock-qualified
freshness, receipt time is separate, and a finite test is neither current
health nor peak capacity. The lightweight optional STL diagnosis is not
throughput. Current native executor context records the selected raw-report executor,
its selection reason, native exit status, and, when an explicit local
interface is selected and observed, its before/after ifindex and MTU.
These are advisory local boundary observations, not measured PMTU,
data-stream MSS or proof of traversal. Missing or changed readings remain
unknown/changed. When an exact selected managed STL link matches the sender's numeric
endpoints and local interface, the Agent may use the provider's native
throughput command. Discover the installed machine contract through
`link throughput-capabilities --json`, not a version allowlist. The
supported contract was introduced in STL v0.1.40. It must advertise
attempt/evidence schemas, local-role verification, exact Link revision,
interface index and the selected workload options. The configured pinned
artifact and the authenticated Controller receipt-format capability must
also qualify. The receiver remains an independently owned native iperf3
one-off process. Pass the revision and ifindex from exact owned Link
inspection to the provider; its lease revalidates them before active
diagnostics and payload. Retain the provider's requested/admitted
identity, attempt, local-role evidence and attachment boundaries.
Correlate the actual session digest and every reciprocal stream tuple
with the independent receiver report; do not use sender estimates.
An older/unsupported provider or a workload outside its advertised
capabilities keeps the generic exact numeric/device-bound executor
eligible before any native invocation. Preserve an explicit iperf3
binary override. No implicit retry or second benchmark after a native
invocation, including a rejected or interrupted attempt. STL remains
optional; no Link, route or MTU mutation or extra NODRIX lock across
traffic. The local wrapper's reaping does not prove descendant cleanup;
the separate provider attempt records direct native-child cleanup.
Abrupt loss or partial evidence remains unknown/unqualified, never
permission to repeat traffic.

The comparison view exposes independently reported native parameters,
including native defaults and the optional control-socket MSS. It
distinguishes matching parameters from different endpoints/parameters,
same capture and insufficient evidence. Matching reported parameters
do not establish matching external conditions or a performance
improvement. A translated application result is not comparable to a
direct iperf3 result merely because the logical endpoints match.
Native dispatch has been qualified with the official v0.1.40 artifact
on isolated existing two-guest GRE links (independent TCP and UDP
receivers and exact Journal replay). This is separate from installed
Controller-to-Agent activation, actual native cancellation and older
Controller return acceptance; see the current PR #66 evidence.

The existing owner socket also supports `nodrix ops -socket /absolute/socket
path-runs`, `-id RUN path-run`, `-id RUN path-cancel` and
`path-submit` (typed PathRun JSON on stdin; see the protocol definition).
The Web preview/submit flow retains its exact signed intent; local owner
API uses `GET/POST /v1/path-runs`, `GET /v1/path-runs/{id}` and
`POST /v1/path-runs/{id}/cancel`. Cancellation is intent, not proof of
termination. Wait for terminal child receipts and inspect cleanup.
A disconnected Agent may finish an admitted bounded attempt locally.
Reconnection can deliver the exact result without repeating traffic.
Interrupted durable admissions become uncertain rather than being
silently executed again. Do not delete pending jobs or rewrite receipts.

Complete/cancel and synchronize outstanding workload operations where
practical before a deliberate current-version artifact switch. Exact
pending commands and receipts remain durable across interruption and
restart. The disposable recovery fixture verifies independent management,
retained receipt replay and configured envelope rejection. Never
reactivate a retired writer.
The same receipt recovery rules apply to native path tests and ordinary
operations. See [receipt delivery](#receipt-delivery-and-reconciliation).

### Assisted ranking of selected retained path runs

Use the existing owner-local socket, with a JSON comparison request on
stdin: `nodrix ops -socket /absolute/socket path-rank < ranking.json`
(`POST /v1/path-rank`). This is a read-only analysis, not a discovery scan,
benchmark, configuration proposal or activation. Example (illustrative
run IDs; select actual retained IDs):

```json
{
  "reference_run_id": "current-run-1",
  "comparison_context": "same controlled workload and external conditions",
  "candidates": [
    {"id": "current", "run_ids": ["current-run-1", "current-run-2"]},
    {"id": "alternative", "run_ids": ["alternative-run-1", "alternative-run-2"]}
  ],
  "objectives": [
    {"direction": "a_to_b", "metric": "goodput_median_bps"},
    {"direction": "b_to_a", "metric": "goodput_min_bps"}
  ],
  "constraints": [
    {"direction": "b_to_a", "metric": "goodput_min_bps", "minimum": 1000000}
  ],
  "receipt_max_age_seconds": 3600,
  "minimum_samples": 2
}
```

The caller selects the reference and candidate repetitions; no fixed
sample count, receipt-age window or throughput threshold is imposed.
Each repeat group must describe the same exact selected plan revision,
direction membership, endpoint/entry/listener, dependency identity and
workload; the run ID and coordination window are not path identity.
A changed boundary attachment (ifindex/MTU/name) between selected repeats
does not qualify as one comparable attachment. Repeated report identity
does not increase the sample count. Missing runs, partial receipts,
revoked/retired writer scope, changed exact dependencies, unknown native
parameters, missing selected-interface observations and differing
directions are explicit non-ranked states, not zero capacity or failed
links. All retained receiver readings remain available.

One read-only repeatable-read snapshot reuses the existing path-run
correlation and retained exact dependency selection. Current retained
management identity is distinct from current native liveness or route
authority; no selected managed dependency is a supported direct-path
case. Receipt ages use both Controller terminal-receipt timestamps;
they are not authenticated source ages. A common comparison context is
an operator assertion, not observed matching external conditions.
Different direct path IPs can be compared for the same directed logical
node pair and address family with matching observed workload parameters;
the differing IPs remain explicit. Translated service comparisons also
require matching selected service entry, initiator, backend listener and
actual paired-workload profile. A finite test does not certify sustained
capacity, independent failure domains or synchronized opposite payload
windows.

Available objective/constraint metrics: `goodput_median_bps` and
`goodput_min_bps` (maximize); `goodput_spread_bps` (max minus min for
at least two qualified runs, minimize), `udp_loss_median_percent` and
`udp_jitter_median_ms` (minimize; only when every selected qualified
UDP report contains the relevant receiver-local metric). Missing data
cannot satisfy a constraint or become zero. Constraints and receipt-age
selection affect advisory comparison only, not workload admission.
Default objectives, when omitted, are median receiver goodput in each
reference direction. No fixed weighting or arbitrary tie breaker:
non-dominated candidates form a Pareto frontier, and equal/trade-off
candidates remain visible. Each direction has its own advisory frontier;
the pair frontier uses only complete same-run pairs and never combines
individually winning directions from different runs. Inspect the exact
sample IDs, state, report digests, scope, metrics and reasons before
selecting a candidate. Partial summaries are not ranked. Latency,
cost/efficiency and broader stability need comparable evidence from the
appropriate existing observation sources; they are not inferred from
throughput. No change to Web interactions, no automatic repair, route
selection or failover follows from this result.

### Tunnel quality and stability reports

**Overview** shows recent local engine checks separately from the recorded
lifecycle and application delivery. The response issue count covers displayed
paths with at least one current application error. Open policy findings
depend on configured incident rules. A zero count cannot establish uptime. Each history strip shows up to 12 retained attempts in receipt
order under the same check definition. The most recent matching receiver
speed in the configured recent job preview appears separately per protocol
and direction. Missing matches are unknown. Check the measurement timestamp
before treating any past speed as representative.

The unfiltered **Monitoring** fleet shows active incidents and a one-hour
path preview alongside node resources. **Monitoring → Quality** opens with
a 24-hour report. Automatic selection uses the first page of active
connections and recent test creations within the window, subject to list
and unrestricted detail/report grants for that selection. The displayed
window applies to retained measurements. Current check status and node
capacity are separate. Previews do not assert comparable conditions.

Expand the filters to choose connections, saved Network Tests or both. Each current connection also links to its report. Pick a
preset or a custom UTC window. Use **Show report** for a read-only snapshot.
A saved report URL retains selections and optional weights. Relative windows
move on reload. The usual Network Tests review and scheduling flow controls
traffic. Viewing this report starts no measurements or repairs.

The same Controller read is available through local `POST /v1/tunnel-quality`,
`nodrix ops -socket /absolute/socket tunnel-quality` (JSON on stdin) and
the scoped `tunnel_quality` operation for Web, API and MCP clients. Example
input with illustrative IDs and times follows. Omit either selection list
to read the other independently.

```json
{
  "from": "2026-12-30T08:00:00Z",
  "until": "2026-12-30T09:00:00Z",
  "connections": [{"kind":"group","id":"path-one"},{"kind":"workflow","id":"path-two"}],
  "run_ids": ["baseline","alternative"],
  "comparable": true,
  "weights": {"speed": 2, "latency": 1, "stability": 1}
}
```

Select unique current connections by kind and ID. Receipt windows include
the start and exclude the end. The two receipts of a qualified measurement
must both fit. Current CPU and memory are independent whole-node context
outside the historical window. A missing value stays unknown.

- A connection shows each visible check separately with provider, source,
  target, layer, revision and sample coverage. Hourly success uses observed
  successes divided by successes, definite failures and unanswered attempts.
  Unknowns, missing hours and discontinuities cannot establish uptime. The
  optional `max_gap_ns` overrides the default of three check intervals.
- Confirmed durations use retained policy transitions for the exact check.
  Overlapping closed spans count once per check. The total is clipped to
  the window. Mean recovery uses complete spans only. An open or interrupted
  event does not acquire an invented recovery. Do not sum across checks.
- Set `comparable` only for equivalent purposes and external conditions.
  The report groups matched receiver workloads separately per direction.
  For translated TCP, different ingress ports on the same host can share
  a group only when both runs uniquely match selected, current application
  HTTP or HTTPS checks at their own entries, with equivalent observation contracts and
  exact dependency revisions per path. Initiator, peer, role, endpoint
  addresses, backend listener and workload must agree. An unranked valid
  measurement can still identify its connection. Best marks refer to
  individual runs within the group and include ties. TCP RTT requires compatible single-stream sender
  evidence. Compatible senders form RTT subgroups. A missing RTT does not
  invalidate other senders. Packet loss and jitter belong to the measured UDP direction.
  Stability groups compare compatible checks on different connections with
  the same source and peer, matching cadence and covered windows.
- Weights are optional nonnegative relative values. Zero omits a metric.
  With all weights zero the report shows separate measurements only.
  Speed uses the observed rate divided by the group maximum, latency the
  group minimum RTT divided by observed RTT, and stability the measured
  success fraction. The weighted mean is expressed out of 100. See
  `score_state` if no score is available. A stability contribution requires
  a unique matching check with the same full versioned dependencies and
  initiator and peer, current scope and comparable coverage. A translated
  service must also match its exact entry. Its initiator may be the payload
  receiver. Prefer a unique HTTP or HTTPS check over an endpoint check.
  A unique TCP or TLS endpoint alone can identify an exact entry but cannot
  qualify alternate ports. UDP and DNS checks do not identify TCP services.
  A shared pair of nodes is insufficient.
  This is advisory evidence. It cannot prove the actual kernel route.
- Scoped access requires `tunnel_quality` and the corresponding
  `connection_detail` or `path_run` grants across the participants.
  Check visibility, history, node capacity, incident and transition
  permissions remain separate. Exact IDs work without list grants.
  External observer results stay separate from private delivery. New
  observers must retain their own provider identity, scope, direction,
  time and comparability semantics.

### Assisted active/primary and alternative review

The same `path-rank` request optionally accepts
`"selection_review": {"active_id": "current", "primary_id": "alternative"}`.
Both IDs must name groups in the request; they may be equal. These are
operator-declared roles, not observed active FIB state or a durable
policy. The reference run is separate: when a selected active run is
unqualified, an explicitly selected comparable reference may still
qualify alternative groups. No implicit baseline replacement.

The nested `selection_review` reports complete retained pair versus
directional-only evidence, each candidate's objective comparison with
the active group (dominates, dominated, tradeoff, equal or unknown),
declared attachment relationships per direction, shared node/resource
dependencies (including the same resource at a different revision),
and alternatives for independent requalification. Identical declared
attachments are not distinct standbys merely because plan IDs,
throughput values or resource revisions differ. Missing or inconsistent
selected intent stays unknown. A differing attachment or an empty
shared-dependency list is not proof of independent failure domains.
Both directions must be qualified from complete retained pairs for a
pair-level alternative review; this does not restrict directional
ranking or manual path use.

Primary recheck guidance distinguishes an unqualified primary, a
declared active primary, equality/dominance, tradeoffs and a dominated
primary. A slower otherwise qualified alternative may still be useful
during failure; no fixed failover threshold or tie breaker is added.
Recheck active, primary and alternatives independently, including
shared dependencies and actual application transfer. The result does
not provision a standby, switch a route, assert a present outage,
authorize an effect or execute automatic failover/failback.

### Opt-in scheduled path qualification

From the signed workload review, save a **paused** schedule or explicitly
activate recurring execution. In the path qualification history, inspect
and edit its interval, optional budgets and activation state. The
schedule retains the selected endpoint/dependency intent; a different
workload requires a new reviewed schedule. Pause stops new admission
but does not cancel an admitted run. Cancel that run separately if
needed. A read-only or unavailable configuration does not offer writes.

The Controller uses its existing configuration generation and durable
path jobs: the first eligible run is admitted immediately on activation,
then the next run becomes due after the configured interval from the
last terminal child. Concurrent admission is serialized by schedule ID.
Restart or configuration edit reconstructs history; there is no missed-run
catch-up burst. A pending child or regressed clock is not treated as
successful completion. An offline Agent can defer terminal evidence;
inspect the run rather than silently creating another attempt.

Optional per-run and lifetime budgets reserve nominal offered
application bytes (positive explicit per-stream rate times streams
times duration, divided by eight, rounded up separately for each
direction). Blank means no selected budget; zero reserves no positive
traffic. These are **not** wire-byte measurements, strict runtime
transfer limits, overhead estimates or restrictions on manual runs.
Each admitted attempt consumes its reservation, including cancellation,
failure and uncertain outcome. Previously unknown/default/unlimited
rates cannot be counted as zero when adding a total budget. A stable
schedule ID retains its reservation history; changing its interval or
budget does not reset it. During recovery, either role can prove a
direction. If an entire direction is missing, an exact match between
the retained run fingerprint and the selected template preserves the
full reservation. Otherwise a selected lifetime budget remains unknown
until a later handover supplies enough evidence. No synthetic jobs are
created. The actual receiver reports remain the
source for measured delivery.

Local administration can configure the optional `path_schedules`
section in the protected Controller configuration instead of the panel.
For example, a paused private UDP template (illustrative addresses and
node identities, not a deployed configuration):

```json
"path_schedules": [
  {
    "id": "private-pair-periodic",
    "interval": "1h",
    "paused": true,
    "max_offered_bytes_per_run": 125000,
    "total_offered_bytes": 1250000,
    "run": {
      "id": "",
      "plan_id": "private-pair",
      "revision": 1,
      "window_seconds": 30,
      "directions": [
        {
          "direction": "a_to_b",
          "sender": {"node": "node-a", "address": "192.0.2.1"},
          "receiver": {"node": "node-b", "address": "192.0.2.2"},
          "port": 5201,
          "protocol": "udp",
          "duration_seconds": 1,
          "streams": 1,
          "bitrate": 1000000
        }
      ]
    }
  }
]
```

Use actual enrolled nodes, available private endpoints and exact
dependency scope. With no section, no scheduled workload is started.
Restoring a Controller from an archive does not implicitly reactivate
heavy schedules: configure them explicitly on the authorized new writer.
For a planned downgrade to a strict older configuration decoder,
pause and reconcile admitted runs, preserve the current configuration
and durable evidence, and omit the unsupported `path_schedules` section
from the older writer's configuration. Never reactivate a retired writer.
This is separate from lightweight reachability scheduling, path ranking
and automatic activation of a selected route.

### Explicit native repair (existing owned Backhaul)

STL also delegates this existing management operation to native
`link repair` for selected existing saved intent. It uses the provider's
revision guard when available and the same Journal ownership/fence and
repair revision. A correlated saved record with failed activation can
be repaired by its existing authorized manager; it is not evidence of
healthy activation or a basis for adoption. No internal repair
implementation, automatic retry, or protected re-creation is introduced.

Use the existing owner operation workflow; no second executor or
automatic restart worker. The current implementation qualifies an
existing exact owned Backhaul configuration whose unit is stopped
(inactive/failed with no main PID). An already exact resource is a
verified no-op. Missing/foreign configuration, an active but incomplete
process, an unresolved native effect or an unsupported adapter is not
a reason to recreate, restart or adopt. Ordinary `ensure`, including
intentional new creation, remains unchanged.

The selected native observation or authorized Agent resource status
contains optional `repair_revision` when that adapter supports repair
and the exact managed local incarnation is available. It is derived
from the existing indexed verified ownership-operation history, current
writer, node/epoch, resource specification and authority fence. This
is not a secret, lease, permission or current liveness proof. A removed
and recreated same-spec resource, takeover/return or reconciliation
requires the corresponding current revision; successful repair itself
does not replace the desired ownership intent. A missing token from
an older Agent is not interpreted as a failed resource.

Doctor's `RecoveryPlan` can suggest reviewing `repair` with the exact
revision and qualified observation; it never enqueues it. Select the
current managed resource, fence and revision explicitly, then use the
existing owner CLI/API preview and submit, for example (illustrative
IDs/digest; use the actual selected records):

```json
{
  "id": "repair-existing-service",
  "node": "selected-node",
  "action": "repair",
  "fence": 0,
  "repair_revision": "ACTUAL_MANAGED_REVISION_SHA256",
  "resource": {
    "engine": "backhaul",
    "instance": "selected-instance",
    "backhaul": {
      "role": "client",
      "transport": "tcp",
      "tunnel": "127.0.0.1:19001",
      "credential": "existing-reference"
    }
  }
}
```

`nodrix ops -socket /absolute/socket preview < repair.json > prepared.json`,
review the exact result, then explicitly
`nodrix ops -socket /absolute/socket submit < prepared.json`.
Controller preview and queue admission check the current verified
present intent and selected fence; current central desired state
supersedes the earlier returned record at that fence (including
removal). Agent admission checks the same local owned specification,
incarnation, authority, pending effects, dependencies and existing
claims under the native operation lock. The adapter rechecks native
ownership and current stopped condition before starting the existing
unit. The Controller does not rewrite desired state on repair receipt.
Local authorized operations use the same command with Agent identity
and current local authority/grant via the existing local socket;
ordinary manual local operations remain supported.

The additive authenticated `native_repair` capability prevents sending
the action to an older Agent. A capable Agent retains new receipts and
defers repair commands while an older Controller cannot accept them;
other management continues. Exact operation replay returns the same
durable receipt. An uncertain native result retains the pending effect
and claims for explicit existing reconciliation/readback, not automatic
retry. Verify independent application/peer and directional payload after
a verified local repair; a local receipt does not prove remote health
or established-session preservation. No automatic policy, new UI,
STL repair implementation, or standby/route change is enabled here.

### Explicit guarded route transition and failback

The native route transition currently consumes two independently managed
IPv4 host-route slots to the same logical destination, with distinct
verified native STL links. Stage the primary and standby through ordinary
authorized route operations. Additional higher-metric alternatives may
remain configured. Independently qualify the candidate attachment and
peer/payload using the existing path/probe workflow before selecting a
plan; historical ranking and local route presence do not prove live health.
The plan is an explicit operator decision, not an automatic policy.

Use a new plan ID with one selected direction or a reciprocal pair. Each
direction specifies its node, peer, exact primary/standby resource specs
and current authority fences, and mode. For example (illustrative IDs,
replace with current retained identities):

```json
{
  "id": "service-path-change-1",
  "directions": [{
    "node": "node-a", "peer_node": "node-b", "fence": 0,
    "standby_fence": 0, "mode": "withdraw",
    "primary": {"engine": "route", "instance": "primary",
      "route": {"link_id": "lnk_11111111111111111111111111111111",
        "source": "192.0.2.1", "destination": "192.0.2.2", "metric": 20}},
    "standby": {"engine": "route", "instance": "standby",
      "route": {"link_id": "lnk_22222222222222222222222222222222",
        "source": "192.0.2.1", "destination": "192.0.2.2", "metric": 100}}
  }]
}
```

```sh
nodrix ops -socket /absolute/socket route-plan-prepare < plan.json
nodrix ops -socket /absolute/socket -id service-path-change-1 route-plan
# Review both local preparation receipts and independent path evidence.
# submission.json contains id and the returned preparation_sha256.
nodrix ops -socket /absolute/socket route-plan-submit < submission.json
nodrix ops -socket /absolute/socket -id service-path-change-1 route-plan
nodrix ops -socket /absolute/socket -id service-path-change-1 -run-id RUN route-plan
```

The complete preparation or effect group is admitted atomically in the
existing Controller jobs, but execution across nodes is not atomic.
Preparation makes no native change. Both route ownership incarnations,
known managed link/source dependencies, authority, claims, pending
effects and native FIB selection are rechecked under the scoped Agent
lock. Other ordinary route slots share that destination lock; independent
destinations remain concurrent. External dependencies are still allowed,
with native identity readback rather than journal ownership evidence.
Native withdraw removes only the exact preferred slot, retaining standby
and unrelated routes. Restore requires a new exact reviewed plan and the
retired specification; it does not blindly recreate an occupied slot.
Old plans cannot silently resurrect retired primary routes on boot.
The additive route_transition capability defers unsupported dispatch
and receipt delivery during mixed-version management.

Inspect each child on `partial_or_failed` or `switching` and its separate
`effect_resolution`: `not_admitted`, `pending`, `uncertain`,
`pending_and_uncertain` or `resolved`. A coordinated effect group owns
its member destination scopes until every admitted child has a verified
or rejected receipt. A competing route mutation, including a fresh
rollback, cannot race an outstanding peer. Unrelated destinations and
read-only preparation remain available. Reconcile uncertain native
effects through existing reconciliation and explicitly cancel work that
must no longer be attempted:

```sh
nodrix ops -socket /absolute/socket -id service-path-change-1 route-plan-cancel
```

Cancellation durably retires the selected review and requests cancellation
of still-dispatchable children. It never manufactures a terminal receipt,
reverts an applied effect or interrupts already admitted native mutation.
A prior poll may already have delivered the command: an admitted result
wins, and an uncertain result still requires exact reconciliation. The
Agent records a rejected receipt only if its exact journal identity was
not previously admitted; replay after restart cannot launch that retired
command. A peer lacking the negotiated `route_cancellation` capability
will not receive a canceled switch; it can finish earlier read-only
preparation and independent work. A partition does not release scope
ownership. Controller rollback to a version without this cancellation
contract is not qualified while canceled effects are outstanding. Once
all admitted children are resolved, prepare a fresh explicit
single-direction rollback or reciprocal failback (mode restore) against
verified current state. Reconciliation may verify native effect without
qualifying FIB selection. Never assume that resubmitting an earlier plan
retries its effect or that both peers changed. Local selection, current
retained intent and payload_state are separate. An optional exact post-effect
path-run ID qualifies only correlated positive receiver payload with matching
direction, endpoints, selected route dependency and observed sender
interface boundaries; missing or stale evidence remains unqualified.
It is historical measurement, not a continuous liveness/flow guarantee.
FIB is the observed local source/UID context. External kernel writers
are outside the journal lock. A verified local route does not establish
peer reachability or physical failure independence.

No autonomous health-triggered switching, automatic rollback/failback,
production activation, general multipath policy or Web/MCP parity is
introduced by this explicit native workflow. Backhaul and non-STL service
recovery remain independently usable; this route adapter is not a
mandatory dependency for other NODRIX operations.

### Configured probe health and historical incident operations

The owner-local API and CLI distinguish a configured probe from historical
measurement evidence. Inspect an individual probe with:

```sh
nodrix ops -socket /run/nodrix-controller/api.sock -node NODE -id PROBE probe-health
nodrix ops -socket /run/nodrix-controller/api.sock probe-health-set < selected-probes.json
nodrix ops -socket /run/nodrix-controller/api.sock probe-health-evaluate < health-policy.json
nodrix ops -socket /run/nodrix-controller/api.sock incidents
nodrix ops -socket /run/nodrix-controller/api.sock -policy POLICY -revision REV -domain DIGEST incident-transitions
nodrix ops -socket /run/nodrix-controller/api.sock incident-reconcile < evaluation.json
```

Use the actual configured owner socket path. Probe health qualifies
management contact, catalog receipt freshness, effective configuration
revision, authority and source/receipt freshness in one database snapshot.
Only evidence from that exact effective origin, revision and specification
can report an observed response or response issue. An unconfirmed response,
paused or unreported configuration, stale evidence, authority conflict or
acquisition failure is not a host, tunnel or service outage. Dependency
composition and retained measurement are independent evidence fields.
Freshness windows are caller-selectable using existing discovery options;
no new probes or background collector are started by a read.

The selected-set read (POST `/v1/monitoring/probe-health-set`, read-only)
accepts `selections`: an array of objects with `node`, `id`, `origin`
(`local` or `managed`) and the exact effective `revision` from the
reported configuration. Optional `service` and `path` select declared
object IDs/revisions; optional `dependencies` selects exact native
node/epoch/resource/fence/specification records. For direct endpoints
no native dependency is required. Optional `policy` uses the existing
positive discovery age windows in nanoseconds. The request does not
discover or scan all targets, execute tests, alter a configuration or
admit effects.

All selected definitions, management contact, dependency records and
eligible raw evidence share one database snapshot and one retained-source
elapsed-clock evaluation instant. The reader batches exact scopes and
deduplicates native dependency reads. It does not scan retained history
for a changed or unrelated selection. Missing, paused, unqualified and
changed configurations remain explicit unknown members. The separate
retained observation can still show a successful test when its declared
dependency records no longer qualify the selected scope.

Groups compare the same declared target, test protocol, layer,
endpoint, expected response, service/path revision and target labels.
Each member retains its own source address/interface, source labels,
exact dependency records and measurement reference. The coverage counts
describe only the selected members; distinct Agent node identities are
not proven independent physical failure domains. Mixed observations,
response issues, unconfirmed responses and unknown evidence stay
separate; neither a complete selected group nor matching dependency
records prove live traversal or continuous service availability.
Group member indices address the returned ordered Members array.
The nested findings provide protocol- and evidence-specific next checks.

The existing read-only `diagnosis` request can optionally include
`probe_health_selections` with the same exact selection objects. The
Doctor scopes them to the native dependency derived from its selected
resource record. The result includes `CurrentProbeHealth` and
`ProbeReadMode=selected_configured_health`; supply the existing
`probe_limit` or `probe_cursor` explicitly to also read historical
association coverage (`both`). With no selected configurations the
historical behavior is unchanged. The Doctor's runtime, management,
native diagnosis and selected-probe reads preserve independent snapshot
boundaries; the nested configured-health set is coherent within itself.
The additive `RecoveryPlan` is an assisted, read-only cause-specific
plan. Its steps carry references to the exact qualified local observation
or selected configured probe where applicable. Management loss,
historical/absent selected records, recorded local authority,
unqualified runtime, missing STL interface, administrative/operational
state, Backhaul configuration/process/listener issues, and scoped
DNS/TLS/application/response evidence remain separate. Native absent
STL cases can suggest reviewing the existing owned `ensure` operation.
Exact-config stopped Backhaul with a valid current managed revision
can suggest reviewing the new explicit `repair` operation above; older
observations preserve the earlier advisory ensure check. Both require
actual native inspection and authority, ownership, claims, revision
and unresolved-effect checks. A present
but down STL interface may already pass the current exact readback;
ordinary ensure is not a universal repair. Conflicting or missing
listeners are not reasons to restart blindly. Local authority or
unqualified management contact does not suggest a remote effect.
Only explicitly selected qualified configured probes contribute
response-specific steps; historical association pages do not become
active recovery evidence. Mixed responses and local faults require
scope/acquisition/traversal reconciliation, not a tunnel-wide verdict.
Post-change verification separates local components from peer,
application and both selected payload directions. The plan is not an
operation preview, reservation or authorization; admission is always
`not_attempted`. No change to the existing Web interaction or operation
queue, no automatic repair or route switch.

Incident reconciliation is explicit historical evaluation, not live alert
delivery. Supply `policy` (ID, Revision and Threshold), positive
`receipt_max_age_ns` and either `link` with `link_metric`, or
`node` with `node_metric`. Use the existing native counter range
and metric (including boot and namespace identities), not an inferred
wall-clock interval. Threshold durations and receipt age are nanoseconds;
threshold values use the selected metric's units. Preserve the policy ID,
revision, native origin and definition when extending an evaluation.
Changing the definition requires a new revision. The current writer is
checked at commit; no retired writer may advance the ledger.

Browse immutable policy/domain records and use the returned
`NextCursor` with `-cursor` and the same filters. Inspect the exact
policy/revision/domain digest using `incident-transitions` and continue
with `-after-sequence` from `NextAfterSequence`. A sequence is
domain-local. Reconciliation returns newly committed transitions;
recover a lost response from the durable timeline. Historical transitions
remain available after raw observation pruning and are not delivery
eligible. These operations do not authorize notification, route changes,
automatic repair or failover.


### Monitoring cadence and hourly history

Agent-local `telemetry.source_intervals` accepts positive Go duration strings by source.
For example, `{"node_resources":"15s","backhaul":"2m"}` sets the enabled node
sampling period and a target duration for one enabled Backhaul sweep. Other
managed families are `frp`, `stl` and `route`. These settings enable no
sources. Omitted or invalid individual entries inherit `sample_delay`, with
diagnostics for invalid input. By default managed reads share one pause
after each acquisition, independent of the node period. A family override
spreads one pass across its managed keys. Budget it for real read cost
and inventory size. Late work is not queued for catch-up. Capability and
probe schedules retain their own settings. On a connected configuration,
collection initially waits up to the shortest of one second, the poll
interval and the sample delay for a first authenticated poll. Offline
collection then proceeds even without a source clock bound. Previously
captured evidence stays unchanged. New samples may arrive faster
than on older builds that slept between unrelated tasks. Check byte budget,
observed and received times, CPU, storage growth and drops after upgrading.

The Owner socket can stream a projection of one exact retained resource
by Controller receipt window (RFC3339, inclusive start and exclusive end).
Use a private destination if exporting. Choose the gap tolerance for actual
cadence and clock bounds. For example, with the variables set for that installation,

```sh
nodrix ops -socket "$CONTROLLER_SOCKET" -node "$NODE" -resource "$RESOURCE" \
  -from "$FROM" -until "$UNTIL" -rollup hour -max-gap 90s history
```

UTC buckets omit empty hours. First/last receipt, last observation, gaps,
discontinuities and mixed revisions show coverage. Freshness applies to
the last returned publication. No samples means unknown. Memory, swap and
root gauges retain measured fractions. CPU and network report counts are
coverage. Use existing counter analytics for their qualified rates and STL
interface rates. Work scales with the selected retained window. Prefer
short windows for busy nodes and export needed summaries before enabling
raw retention. There is no extra periodic rollup writer or automatic deletion.

Probe success counts include only observed expected responses. The denominator
includes definite issues and unanswered attempts, excluding local unknowns.
Elapsed time covers the check. Variation compares adjacent successful checks.
The ICMP no-reply fraction uses definite single echo outcomes only. These
statistics cannot establish continuous uptime, wire jitter or path-wide loss.
Comparable pairs can show sampled interruptions and recoveries, including
the last recovered receipt span. Missing clock proof, changed identity, gaps
or unknown results break continuity. Use an explicit sampled policy below
for durable incident decisions.

Backhaul and FRP can report systemd service IP counters when installed with
`IPAccounting=yes` and working kernel support. Keep the exact installed
template and its protected digest paired. Verify both counter properties on
the running unit after a manager reload. Disabled or unavailable counters
remain absent. Rate intervals use the same invocation, increasing monotonic
time and nondecreasing counters. Rates include control, forwarding and IP
overhead. Never sum opposite endpoints as payload. Local process or STL
interface transitions are distinct from endpoint response and end-to-end
delivery. Use a scoped check or a controlled transfer for that evidence.

### Recurring sampled probe health evaluation

The same Controller generation can evaluate explicitly configured
`probe_health_policies` without starting new network measurements. An
omitted section starts no evaluator. Each entry contains a `policy`,
an evaluation `interval` (Go duration string), and optional `paused`.
For example, the following is a **configuration template**, not an
existing node or a required default. Replace the selected identity and
revision with an actual current reported configuration.

```json
{
  "probe_health_policies": [
    {
      "interval": "10s",
      "paused": false,
      "policy": {
        "id": "endpoint-check",
        "revision": "v1",
        "rule": {
          "selection": {
            "node": "NODE",
            "id": "PROBE",
            "origin": "managed",
            "revision": "REPLACE_WITH_EFFECTIVE_CONFIGURATION_DIGEST"
          },
          "freshness": {
            "SourceMaxAge": 60000000000,
            "ReceiptMaxAge": 60000000000,
            "ContactMaxAge": 60000000000
          },
          "include_unconfirmed": false,
          "open_samples": 2,
          "recovery_samples": 3,
          "open_for_ns": 5000000000,
          "recovery_for_ns": 5000000000,
          "max_gap_ns": 30000000000,
          "severity": "warning"
        }
      }
    }
  ]
}
```

All age and confirmation duration fields in the rule are nanoseconds.
Choose the policy and evaluation cadence for the actual probe cadence,
poll/source-clock bound, receipt delay and operational needs. Zero
confirmation duration selects distinct-observation count alone; a
positive duration additionally requires a proven lower bound between
the first and last sampled acquisitions. Max gap is a confirmation
policy on the proven upper acquisition separation, not a usage cap.
Explicit `include_unconfirmed` includes no-reply/timeout observations
as scoped response conditions; otherwise they are unknown. No observer
loss, invalid acquisition or missing dependency is interpreted as a
destination failure.

The first qualified head seeds a baseline without counting an existing
observation. Later distinct, strictly ordered evaluated heads can
confirm a sampled condition or its recovery. Re-reading the same
publication cannot advance confirmation, even after time passes or
after observer recovery. Unknown evidence clears pending confirmation
and marks an active incident unresolved once, without resolving it.
A verified recovery is required to resolve that incident. A changed
collector incarnation or unqualified inter-sample gap breaks the
confirmation run; a changed writer/clock domain seeds a fresh baseline.
A same-domain Controller process restart preserves the checkpoint.
These are sampled evaluations, not proof of consecutive *all* probe
attempts or uninterrupted service health between observations. A probe
may run more often than the evaluator reads a retained head.

For an explicit evaluation, supply the same policy object (without
the schedule wrapper) to the owner-local API
`POST /v1/monitoring/probe-health/evaluate` or the CLI command above.
This commits decisions, not network or notification effects. Policy
identity/revision and rule are immutable; use a new revision for changed
confirmation/freshness/selection rules. Pausing the schedule or changing
its evaluation interval does not alter that rule. A paused evaluator
does not automatically resolve incidents; the last committed checkpoint
is not a present-health lease.

The existing incident policy/domain/checkpoint/transition ledger records
sampled decisions with `EvidenceMode=sampled_probe_health` separately
from historical interval decisions. The incident ledger itself remains non-delivery-eligible. A separately
activated alerting configuration may atomically admit a new notification
obligation alongside a newly committed sampled transition; it never
replays a retained decision. See notification operations below.
The existing incident list and timeline support both modes, including
durable sequence pagination after a lost evaluation response. Compact
confirmation proofs identify the first/last exact publication and
ordered sample-chain digest; they do not duplicate raw history or
reconstruct pruned intermediate payloads. The checkpoint's
`ChangedAt` and `LastObservationAt` describe committed changes, not
every attempted evaluation; evaluate or read qualified current evidence
for current state. A storage/read failure is logged with its stage and
does not manufacture a decision.

Workers with the same cadence share the existing configuration-generation
lifecycle. Equal freshness policies batch selected scope reads and
deduplicate multiple policies on one exact probe; each policy commits
independently using the existing optimistic checkpoint and writer fence.
An unchanged checkpoint is not rewritten. Configuration replacement
stops the prior workers before starting the new generation. Restored
sampled policy configuration is retained (it causes no new traffic or
delivery), while a changed writer/clock invalidates prior pending
confirmation. Existing raw retained head selection remains proportional
to retained history; fleet-scale recurring load and WAN acceptance
remain to be measured. No new persistence table or collector is needed for evaluation itself.

### Confirmed connection responses

To follow a specific delivery path, add this optional member to the
sampled policy's `rule` above, alongside `selection` and `freshness`.
Replace the illustrative values with the current connection identity.

```json
{"connection": {"kind": "workflow", "id": "example-path", "revision": 1}}
```

Use `workflow` or `group` and its positive numeric revision. Select the
exact initiating Agent, probe ID, origin and configuration digest. Choose
an application receiver check (HTTP, HTTPS, DNS or UDP echo) with the
matching path reference, origin and full native membership. Use separate
policies to measure each direction. Without `connection`, ordinary probe
policies keep their existing scope. An edited selection needs a new
policy revision. No policy is enabled by creating a connection.

Each sampled evaluation checks the current path in the same snapshot as
the private evidence. It uses the connection view's current dependency,
operation and freshness checks, including the three-interval stale rule.
A missing path, superseded revision, retired member set, observer problem
or stale sample cannot confirm either failure or recovery. An open incident
can become unresolved. Inspect its recorded revision before reconfiguring
a policy. A public success or failure has no vote in the decision. A 503
reports an unexpected application response. It does not prove loss of
tunnel transport. Even a confirmed no-reply condition, when selected,
does not establish which component failed.

Browse **Monitoring → Incidents** or use the `incidents` operation. Use
`incident_transitions` with a `query` string containing `policy`, `revision`,
`domain` and optionally `limit` and `after_sequence` to read the same
timeline via API or MCP. Each path event retains its selected scope.
Confirmation evidence includes the last measured time, method, outcome,
HTTP status when applicable and sample count. The policy identifies the
initiator and probe. Evaluation time is recorded separately. An unresolved
transition does not invent a new measurement.

Route `open` and `resolved` to the intended Telegram channel as below.
Telegram messages identify the connection revision, observer, probe,
event, time and incident. Ready rows from the same snapshot, channel,
activation and recipient can share a send when event, severity, method
and result agree and they refer to the same declared service revision
or the same path measurement. A service reference is correlated by
digest. Each affected path retains its own attempt and status. The
shared message makes no root-cause claim. Staggered confirmations,
already claimed rows, delayed eligibility or message size can require
separate sends. Very long labels in a Telegram message can be shortened.
Use the exact delivery or incident ID for lookup. Check each receipt before retrying an uncertain group.
No raw URL, probe configuration or provider response body is included.

### Optional alerting and delivery operations

You can configure `probe_health_policies` and `alerting` locally
on the Controller. Use `alert-configuration`, `alert-test` and
`alert-deliveries` on the owner socket as shown below. An explicit test attempts
real delivery to the selected destination, even if paused.

Open **Settings → Alerts and notifications** in the
owner panel. Choose an existing reported check, review an incident rule
and add a Telegram or SMTP channel. New
rules and channels start paused. Connect a rule to a channel for opening
and recovery events. Use an explicit test to verify delivery even while
paused. Enable only the selected rules, channels and automatic notifications
when ready. Inspect each delivery and its attempts. Acceptance by a relay
does not establish inbox delivery. Existing custom routes remain available
in local configuration. Scoped clients read `incidents` and `alert_deliveries`.

For guided channels, provision credentials locally next to the Controller
configuration, in `alert-credentials/` (service-owned directory 0700,
files 0600). Name a Telegram bot token `telegram-<bot_id>.token` or an
authenticated SMTP password `smtp-<host>:<port>.password` matching the
selected server. Use TLS or STARTTLS with authentication. The panel takes
no token, password, custom endpoint for Telegram or arbitrary file path.

Alerting is separate from acquisition and incident evaluation. The
optional Controller `alerting` section is disabled unless explicitly
enabled. The following is a **configuration template**, not a live
destination or required default. Credentials remain independently
provisioned local files readable by the Controller service; protect
them with the deployment's filesystem ownership/permissions. Their
contents are not copied into the notification ledger, API, logs or
Controller configuration backup. The configured paths are deployment
configuration and are not included in the safe configuration report.

```json
{
  "alerting": {
    "enabled": false,
    "activation": "operator-selected-generation",
    "channels": [
      {
        "id": "telegram-ops",
        "interval": "5s",
        "retry_initial": "10s",
        "retry_maximum": "10m",
        "telegram": {
          "bot_id": 123456,
          "token_file": "/etc/nodrix/credentials/telegram-token",
          "chat_id": "-1001234567890"
        }
      },
      {
        "id": "mail-ops",
        "interval": "5s",
        "retry_initial": "10s",
        "retry_maximum": "10m",
        "smtp": {
          "address": "smtp.example.test:587",
          "tls_mode": "starttls",
          "from": "nodrix@example.test",
          "to": "operator@example.test",
          "username": "nodrix@example.test",
          "password_file": "/etc/nodrix/credentials/smtp-password"
        }
      }
    ],
    "routes": [
      {
        "channel": "telegram-ops",
        "match": {
          "policy": "endpoint-check",
          "revision": "v1",
          "severity": "warning",
          "events": ["open", "resolved"]
        }
      },
      {
        "channel": "mail-ops",
        "match": {
          "severity": "critical",
          "events": ["open", "unresolved", "reconfirmed", "resolved"]
        }
      }
    ],
    "silences": []
  }
}
```

Select actual current policies, routes, credentials and recipients
independently. Route match fields (`policy`, `revision`, `node`,
`resource`, `severity`) are optional exact selectors; routes explicitly
select the event types. Multiple matching routes for the same named
channel and exact event/recipient produce one obligation. Incident ID
and sequence preserve correlation across open/reconfirmation/unknown/
recovery events; each obligation remains independently recorded even in a shared Telegram message.
Separately configured channel identities are independent. No implicit
severity threshold or delivery fanout is selected.

Maintenance/silence entries contain optional `channel`, optional
`match` with the same selectors, inclusive `from` and exclusive
`until` (RFC3339), and explicit `mode` of `suppress` or `defer`.
For example:

```json
{"channel":"telegram-ops","match":{"node":"node-a"},"from":"2027-01-01T00:00:00Z","until":"2027-01-01T01:00:00Z","mode":"defer"}
```

Suppressed obligations are retained with status and not automatically
replayed. Deferred obligations wait until the applicable window ends;
overlapping suppression takes precedence and the latest active
deferral end is used. Dispatch rechecks current routing and windows at
the actual invocation boundary using the database clock, after acquiring
the invocation connection, recipient lock and committed evidence. If a
window starts after durable claim but before invocation, the attempt
records `not_started` and the obligation is suppressed or deferred
accordingly, without an external call.
A channel's `paused` flag stops automatic sending without dropping
new selected obligations; disabling the section stops new admissions
and automatic delivery. Removing a matching route holds affected
pending obligations. An explicit retry can re-evaluate a changed
maintenance window or held route; provider-requested delay remains
honored. Select an activation ID deliberately: retaining the same ID
and exact destination identity resumes eligible pending obligations;
a new ID or changed destination does not silently claim old obligations.

Only the configured sampled-policy worker can atomically admit a new
effect with the incident transaction. The prior committed event
sequence is recorded as the admission watermark. No existing
historical interval or sampled decision is scanned for replay, and
manual `probe-health-evaluate` never queues a notification. This
is scoped probe response evidence, not a global target-down verdict.
Notification invocation capacity is derived from the actual Controller
connection pool: provider IO retains a fenced transaction, while at
least one shared connection remains available to management. A
single-connection management pool uses a separate lazy delivery
connection; inability to acquire delivery capacity leaves obligations
unclaimed. Busy recipients do not hold connections waiting for another
provider invocation. Reconciliation uses nonblocking acquisition of the
exact delivery row: a busy attempt returns an explicit retryable conflict
(HTTP 409), without taking the reserved management connection hostage.
Inspect the current attempt before retrying reconciliation; a completed
provider result remains authoritative. These are runtime resource budgets,
not limits on configured channels, recipients or delivery history.

The independent outbox and per-attempt ledger are necessary external
effect records; they do not duplicate raw measurements. Full and
compact native backups retain them. Restore staging clears archived
alerting configuration; destination credentials and activation must
be selected independently, and prior-writer obligations cannot be
claimed by a different writer. Reopening a Store preserves the ledger,
not external authority.

The Telegram adapter uses the existing Bot API base and redirect
handling, `sendMessage`, optional `base_url`, `message_thread_id` and
`direct_messages_topic_id`. A token file must identify the selected
bot. Numeric chat or username response and any returned topic must not
contradict the selection. SMTP supports explicit `starttls`, implicit
`tls`, or an explicitly selected trusted `plain` relay. Optional
`server_name`, `ca_file` and `hello_name` support existing trusted
infrastructure. TLS validates the certificate; SMTP PLAIN
authentication uses the standard library's transport checks. Each
SMTP channel selects one envelope recipient; configure other channels
for independent recipients. Relay acceptance is not mailbox delivery.
Messages include stable correlation identifiers and SMTP Message-ID;
neither provider guarantees exactly-once external delivery.

Use the existing owner socket:

```sh
nodrix ops -socket /run/nodrix-controller/api.sock alert-configuration
nodrix ops -socket /run/nodrix-controller/api.sock alert-test < test-selection.json
nodrix ops -socket /run/nodrix-controller/api.sock -channel telegram-ops alert-deliveries
nodrix ops -socket /run/nodrix-controller/api.sock -incident INCIDENT_ID alert-deliveries
nodrix ops -socket /run/nodrix-controller/api.sock -id DELIVERY_ID alert-delivery
nodrix ops -socket /run/nodrix-controller/api.sock -id DELIVERY_ID alert-resolve < resolution.json
```

The test selection contains `id` (stable request identity),
`activation`, `channel` and the exact `destination_key` returned by
configuration discovery. It is an explicit selected send; it can test
a disabled/paused configuration without dispatching unrelated queued
messages. Reusing the same test ID/activation/destination returns the
existing record; it does not create another accepted send. Choose a
new test ID only for a deliberately new test. No external credentials
or recipient can be supplied in the test request.

API paths are under `/v1/monitoring/`: GET `alert-configuration`,
POST `alert-test`, GET `alert-deliveries` and
`alert-deliveries/{id}`, POST `alert-deliveries/{id}/resolve`.
Listing supports channel/policy/revision/incident/state and keyset
cursor; attempt detail supports `limit`, `after_attempt` and
`NextAfterAttempt`. The returned current-writer observation is not
proof that a channel is still configured.

An attempt intent is durably recorded before the provider call.
The exact row/attempt token, current-writer fence and recipient
serialization protect competing workers. Explicit transient
rejections use configured exponential retry, with a destination
gate respecting provider RetryAfter. Missing or contradictory
acknowledgements are `outcome_unknown`; an unfinished `sending`
record may be active or may survive an interruption. Neither is
automatically retried. Inspect the provider and attempt history
first. An explicit resolution uses `action` (`retry` or `dismiss`),
`expected_attempt` and `reason`; a deliberate retry of uncertainty
also requires `acknowledge_possible_duplicate: true`. Dismissal
does not fabricate delivery. Already accepted results are not
automatically sent again. Attempt records contain safe stage,
provider code, delay and receipt ID, not raw provider descriptions,
credential contents or credential-bearing URLs.

A local test does not qualify external recipients or fleet-scale performance.
Cross-incident aggregation remains a separate delivery decision.

### Recovery-bound native plans (internal development contract)

The recovery consumer uses the existing route preparation/switch jobs and independent path workloads. It retains the selected policy/evidence and preparation digest atomically with the plan admission, requires negotiated native attachment provenance, and commits a new active selection only after fresh post-effect receiver evidence. It is not a live automatic-policy configuration or a new operator command. A pending/uncertain plan must be reconciled through the existing exact native effect receipts; cancellation remains intent rather than proof of no effect. The manual route plan workflow above is unchanged.

### Structured STL native plain configuration

The structured resource interface supports GRE (native, FOU, GUE), IPIP
(native, FOU, GUE), and L2TPv3. Use backend names `gre`, `gre-fou`,
`gre-gue`, `ipip`, `ipip-fou`, `ipip-gue`, and `l2tpv3`.
For GRE, `link.key` preserves an explicitly enabled zero key;
`link.native.gre` carries TTL, TOS, DisablePMTUD, checksum and sequence.
GRE UDP encapsulation uses the selected nonzero `link.udp_port`.
IPIP UDP encapsulation uses the selected port when nonzero, or STL's
native deterministic Link-ID port when omitted. Native IPIP and L2TPv3
do not use GRE options.

For creation, `link.native.mtu` selects `manual` with `bytes`,
`auto`, or `unmanaged`. Omitting the policy leaves existing local
provider tuning to STL. Native configuration and activation remain separate;
these fields are not an implicit live edit of existing managed intent.
The adapter discovers the actual provider Ensure schema (1, 2, or 7),
uses the provider's conditional saved-revision boundary, and consumes
the correlated native status. Do not duplicate provider protocol or
kernel configuration validation; effective MTU and counter observations
are optional diagnostic evidence. Historical providers lacking saved
intent retain the alias-selected kernel/public configuration match;
optional telemetry correlation is not an ownership prerequisite. Actual
NODRIX route effects still require the selected attachment and
dependent-route checks.

The extended shape uses command v6 and negotiated
`stl_native_plain_v1` (plus any applicable lifecycle feature).
The complete current schemas preserve unbound/bound retained history. Do not reset persisted schema markers. Legacy structured resources
retain their previous wire representation. Use the guided Web or terminal forms for plain links and Connections for protected pairing. An advertised mode alone is not a qualified installed tunnel.

### Selected STL native live tuning

The structured command action `stl_tune` changes one endpoint setting
through STL's native guarded `set-mtu` or `set-tx-queue` transaction.
It applies to managed plain STL, WireGuard, typed IPsec, WSS, QUIC and MASQUE resources when the installed
provider advertises the corresponding mode and operation. Installed IPsec
ESP/NAT-T lifecycle and selected native tuning evidence is recorded in the
R1 work item; broader positive native reconciliation and extended operator
qualification are deferred unless they block ordinary supported use. First inspect the
exact managed resource with `instance_lifecycle` selection. Build the next
command using `protocol.STLTuningFromInspection` and a fresh operation ID,
or the equivalent structured JSON. The command retains the original resource
and `stl_tuning` contains `selection` (revision, native identity, native
revision and native state from the receipt), `activation` (the retained
desired lifecycle), and exactly one of:
- `"mtu":{"mode":"manual","bytes":1280}`, `{"mode":"auto"}`, or
  `{"mode":"unmanaged"}`.
- `"tx_queue":{"managed":true,"packets":0}` (zero is intentional), or
  `{"managed":false,"packets":0}` to leave the effective setting unmanaged.

Submit through the existing structured operation interface, not an
implicit edit of an Ensure request. Create a native link first, then tune
its queue; the native creation schema does not carry queue policy.
Each operation retains the existing provider incarnation, claims,
unrelated configuration and desired active/stopped lifecycle. An absent
paused interface has a saved policy, not a live measurement; resume
and readback consume the provider's committed policy and status.
Effective values are reported when available, not an additional gate. Automatic MTU selection belongs
to STL and is not a claim of measured path MTU. Unmanaged policy does not
request a reset. The provider controls dependency impact; where explicitly
authorized, `allow_dependent` and sorted `expected_dependents` select the
exact dependent link IDs. The provider's saved revision and dependent set
are checked atomically. An uncertain receipt is reconciled by exact
readback of the original or target configuration; the journal does not
repeat a write or guess rollback values. A further change is a fresh
selected operation.

Commands with tuning and retained queue/WireGuard tuning configuration
use v7 and negotiated `stl_native_tuning_v1`; retained plain MTU-only
configuration keeps its v6 shape. The current schemas include retained tuning history for both ordinary and bound writers.

### Reviewed native Backhaul/FRP configuration edits

For a managed Backhaul or FRP member, inspect the exact current instance
lifecycle, then select Edit native configuration on the inspection detail
or Edit in the existing interactive instance workflow. Review the
retained and proposed settings before submitting the exact operation.
The same typed resource forms retain native omission, zero, explicit
false, credentials, role and current activation. Web and TUI cover
configuration changes for the selected existing instance; role, material
and file-layout transitions that require a different native workflow
are not yet implemented by this editor. They are not a permanent
provider policy or a change to the ordinary creation/native workflows.

The owner-local structured CLI accepts `configuration-preview` with
`inspection_id`, `operation_id` and the full typed public `target`
resource, then the ordinary `submit` of the returned prepared command.
The shared API/MCP preview and submission accept the versioned
`configuration_apply` command: its source is the retained resource and
`configuration_application` carries `target`, exact lifecycle
`selection` and `activation`. This uses command v10 and negotiated
`native_configuration_apply_v1` with the applicable underlying resource
capabilities. An incompatible Agent defers the operation without
reinterpreting it as Ensure. The feature uses the current R1
versioned-history reader markers (Controller 17/18, Agent 22/23).
No new grant model or execution path is introduced.

Admission and preparation recheck current authority, fence, ownership,
source revision, dependencies and prospective claims. The native
snapshot transaction uses the existing protected material and verified
configuration; it may interrupt the selected active instance, but a
stopped instance stays stopped. The old and target claims remain reserved
until the exact terminal outcome is reconciled. Ordinary reconcile is
readback-only. An explicitly authorized resume or rollback of an
uncertain application uses a `reconcile` command with
`configuration_recovery` naming the original `operation_id`, `source`,
`fingerprint`, `direction` (`resume` or `rollback`) and exact
`target`. Recovery retains the existing local or remote authority and
requires the original configuration-application effect permission.
Do not construct a replacement instance or regenerate material to
recover a lost result. After verified retirement of the inactive
snapshot, a further change (including reversing the typed settings)
is a fresh reviewed operation, not replay of the old recovery. Exact
native configuration and activation receipts are not peer traffic
measurements. Installed process and bilateral payload qualification are
separate acceptance evidence.

### Protected native STL IPsec

The structured public link backends are `ipsec-esp` and `ipsec-nat-t`.
Both use the native provider's concrete IPv4 underlay and matched IPv4
/31 overlay contract. `link.ipsec.provider_incarnation` is the exact
committed provider lifetime; it is not an authentication token. No PSK
is accepted by this public resource or stored in Controller/Agent
operation history. The native profile uses peer host traffic selectors,
not arbitrary routed prefixes.

The structured local pairing workflow reuses the selected verified STL binary,
native create schema 1/2, private Quick Link v2 handoff and reviewed
confirmation. Creation uses the native locked staging/publication;
import passes the same private file descriptor and exact reviewed
confirmation to STL. Legacy offers without an import confirmation remain
previewable only, matching STL's own contract. The original private
handoff belongs to the local operator/provider, not the Controller.
Creation/import local configuration is separate from IKE initiation.
A verified XFRM attachment and configured connection are not proof of
an established SA or peer traffic. The typed IPsec observation reports
the latter SA observation separately. Connect is explicit, never an
automatic retry or general remote action.

Native lifecycle, repair, removal and tuning reuse the guarded
provider operations when supported. Ordinary ensure cannot create a
protected resource from public fields alone. Native specialized staged
activation, reconciliation, connect and credential retirement do not
advertise the same conditional mutation contract in STL v0.1.41.
Preserve the original handoff and inspect native intent/status before
explicit provider-local recovery. Do not automatically retire credentials
on generic removal or invent a new PSK. Specialized staged activation,
transaction reconciliation and receipt-bound credential retirement remain
provider-local operations, not new Controller mutations.

#### Local protected pairing

The existing WireGuard local workflow's file selection, owner socket,
fence, receipt validation and authority operations are shared by
`nodrix ipsec-local`. Select the native IPsec mode on the sender
with a public JSON request (addresses are illustrative):

```json
{
  "link_id": "lnk_11111111111111111111111111111111",
  "encapsulation": "esp",
  "underlay_local": "192.0.2.1",
  "underlay_peer": "192.0.2.2",
  "local": "10.31.0.0/31",
  "peer": "10.31.0.1/31"
}
```

`encapsulation` can be `esp` or `nat-t`. An optional `mtu` policy uses
the native creator's advertised schema. No PSK input is accepted in this
public request. As with WireGuard, retain the original private handoff,
use operator-selected protected directories and avoid overwriting earlier
results (`umask 077`, `set -C`).

```sh
nodrix ipsec-local -config /etc/nodrix/agent.json -action create -request /private/creator.json -handoff /private/link.offer > /private/sender-public.json
# On the recipient, after independently authorized private transfer:
nodrix ipsec-local -config /etc/nodrix/agent.json -action preview -handoff /private/link.offer > /private/recipient-review.json
# Review the recipient-oriented public selection and confirmation first:
nodrix ipsec-local -config /etc/nodrix/agent.json -action import -handoff /private/link.offer -review /private/recipient-review.json > /private/recipient-public.json
```

Use `-action observe -link LINK_ID` for an exact committed public resource.
The same `takeover`, `adopt`, and `release` operations as WireGuard above
use each endpoint's retained public resource, explicit operation ID and
current fence. The shared owner-socket client selects the command's
applicable wire version, including IPsec v8. A local provider create or
import is not itself Journal adoption or permission to change central
authority.

After both endpoints are configured, the authorized local provider
operator can explicitly initiate IKE:

```sh
nodrix ipsec-local -config /etc/nodrix/agent.json -action connect -resource /private/sender-public.json
nodrix ipsec-local -config /etc/nodrix/agent.json -action status -resource /private/sender-public.json
```

Connect compares the selected saved public identity before invoking the
native locked command. Native Connect owns the current activation and
matching-SA/idempotence checks. Its accepted initiation receipt is not
an established SA, a payload proof, or a revision-bound Controller
receipt. v0.1.41 does not support atomically binding this invocation to
the previously selected provider revision; keep this local explicit
workflow separate from remote managed mutations. Status reports verified
local configuration and SA presence when the provider supplies that
observation; absence of the SA field means unknown, not false.
No implicit retry, additional health gate, or automatic IKE is introduced.
If effects are interrupted, preserve the original handoff and use the
provider's documented exact staged activation/reconciliation and
receipt-bound retirement instead of regenerating a secret.

Command v8 negotiates `stl_native_protected_v1` plus applicable operation
features. Current schemas preserve unbound/bound retained history; peers missing required capabilities defer rather than downgrade or overtake protected work. PostgreSQL/SQLite/mTLS and full/compact
bound recovery are exercised with synthetic native effects. The actual
release Preview fixture verifies both ESP and NAT-T with canonical
upstream-generated private offers, changed confirmation rejection and
legacy preview-only handling. Build the optional fixture generator
`validation/stage-b/stl-ipsec-preview-fixture.go` in a disposable copy
of the exact selected upstream source (not its working repository);
run `TestReleasedSTLIPsecPreview` with
`NODRIX_TEST_IPSEC_PREVIEW_DIR`, `NODRIX_TEST_STL_BINARY`, and
`NODRIX_TEST_STL_DIGEST` in the authorized lab with a trusted binary.
Retire the private generated offer files after the run.

The earlier release Preview and synthetic journal evidence is retained.
The local structured pairing and explicit Connect/Status entrypoints,
installed protected creation/import/adoption, repair, tuning, stop/start,
bidirectional TCP/UDP and exact retirement are qualified for both
[ESP](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7504571592)
and [NAT-T](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7505496450)
on the dedicated two-VM lab. [Protected crash-handoff file/State recovery](https://github.com/AChWorks/nodrix/issues/69#issuecomment-7505288745)
has its own narrower acceptance. These results do not qualify automatic
protected two-node creation, every native reconciliation transition,
guided operator workflows, arbitrary NAT topologies or field operation.
Reuse STL's existing native qualification; do not repeat standalone
IKE/SA/XFRM or exhaustive ESP/NAT-T transport tests. The selected lab
provider prerequisites have been installed and verified at the recorded
scope. For other targets use actual native prerequisite discovery; do
not replace unrelated service ownership. A provider-contract gap is an
integration dependency, not a reason to reimplement its engine.

### Local protected WSS, QUIC and MASQUE workflows

The structured `nodrix carrier-local -mode wss|quic|masque` command
shares the existing protected local file/selection and verified binary
execution boundary. Create reads the selected native public JSON creator
document and streams it unchanged to the provider's `create-wss`,
`create-quic` or `create-masque` command. Select a schema and options
supported by the installed provider; the provider validates them,
including role, topology and TLS. Do not recreate native defaulting or
copy private offer contents into a public resource. An explicit native
Link ID is bound to the returned receipt; omission permits the provider
to allocate it. The receipt reports native completion and the original
private handoff path, not a central ownership or peer-traffic result.

Use a protected directory and preserve the original output on a lost or
uncertain reply. As with protected WireGuard/IPsec, use a new destination,
`umask 077`, and `set -C` for operator-created result files.

```sh
nodrix carrier-local -mode quic -config /etc/nodrix/agent.json -action create -request /private/native-creator.json -handoff /private/link.offer > /private/create-receipt.json
# On the intended receiver, after authorized private transfer:
nodrix carrier-local -mode quic -config /etc/nodrix/agent.json -action preview -handoff /private/link.offer > /private/review.json
# Review the actual native public selection and retain the original file:
nodrix carrier-local -mode quic -config /etc/nodrix/agent.json -action import -handoff /private/link.offer -review /private/review.json
```

Select the corresponding mode on both endpoints. The same opened
private file is previewed and passed to native import with the exact
reviewed confirmation; do not parse or reserialize the secret offer.
For interrupted sender creation, explicitly select `resume` and the
original handoff/review on the original sender. This invokes native
sender resume, not receiver import or new credential generation.
A changed review/file or mode is not accepted as the selected operation.
For MASQUE create/import, the optional local `-certificate-file`,
`-private-key-file` and `-web-origin` options are passed to the native
provider, which decides whether they apply; resume retains the original
material instead. No extra certificate or origin requirements are
introduced. Native WSS preview currently supplies fewer public fields
than QUIC/MASQUE; do not infer absent peer/port/TLS facts from the
private handoff. Validation, unsupported and conflict diagnostics
preserve safe native machine categories, not raw error text or an
assertion of no effect.

Use `-action observe -link LINK_ID` to read the native saved public
intent, including pending/removal/recovery evidence. `-action status
-link LINK_ID` correlates the native public observation to the exact
saved provider identity and exposes the actual consistency basis,
interface verification, optional activation and connectivity. For QUIC
the selected release reports `same_saved_record_at_boundaries`;
do not claim a canonical observation lease. Managed QUIC uses the exact
provider revision correlated by this mode-specific observation; each
mutation still needs its native precondition. Spoof uses its own protected Setup Code through the paired workflow.
For local inspection, `-mode spoof` exposes saved intent,
status, public resource selection, explicit ownership operations and
receipt-bound retirement. Native diagnostics preserve optional helper, guard,
interface, handshake, queue, runtime and private-L3 evidence as supplied
by the provider. Spoof status also preserves the provider's helper
executable generation, adaptive MTU, selected-path quality, recovery stage
and observation times when present. These are native local/selected-path
observations, not NODRIX application measurements. Source candidate
identities and raw diagnostic error text are not retained. Missing values
and unobserved zero timestamps remain unknown; foreign nested observations
are not attributed to the selected Link. No peer application-success claim
is derived from local readiness or an authenticated underlay.
### Managed carriers through the shared API and CLI

After native pairing, select the exact committed public resource with
`carrier-local -action resource -link LINK_ID`. It includes the provider
incarnation, observed private interface, public endpoint/role configuration
and saved tuning policies; no protected handoff or credentials. A resource
projection is neither adoption nor permission to mutate. Use the existing
selected Agent ownership workflow (`takeover`, `adopt`, `release` with
the retained resource document, exact operation ID and current fence).
For stopped instances, use the shared lifecycle inspection and adoption
selection rather than an active-only adoption shortcut.

The same typed resource can be sent to the existing Controller operations
API and `nodrix ops` commands. For node-bound local automation, use
`nodrix ops -socket SOCKET local-operation-selected < command.json`;
the existing selected endpoint verifies the command's node and epoch.
The carrier codec is negotiated as `stl_native_carrier_v1`, using the
unpublished protected wire/storage family (v8) and requiring the relevant
lifecycle/tuning features. Unsupported carrier commands remain queued
without letting later commands for that resource overtake them. Explicit
adoption, removal, repair, lifecycle and tuning reuse the Journal and
native guarded operations. Protected creation stays local; ordinary
Ensure cannot create a missing protected carrier. Peer traffic is not
inferred from local activation.

Cross-engine claims describe only the committed local socket bindings:
WireGuard wildcard UDP, carrier listen sockets or local dial forwarding
UDP, and MASQUE listener TCP/UDP. The provider owns its own additional
native resource claims. Route attachments follow the provider-selected
interface and index, with native peer destination semantics. The exact
MASQUE-owned private peer route is not a foreign dependency; unrelated
routes still require reconciliation before removal.

### Explicit native protected continuation

Use the selected local provider, never a Controller recovery job, for the
native journal and credential transitions below. The caller retains a
public saved-intent review, not private credential data.

```sh
umask 077
set -C
# Read the exact native Link (including pending/removed identity):
nodrix ipsec-local -config /etc/nodrix/agent.json -action intent -link LINK_ID > /private/ipsec-intent.json
# For a carrier instead:
nodrix carrier-local -mode masque -config /etc/nodrix/agent.json -action observe -link LINK_ID > /private/masque-intent.json
# Example only, when the selected original MASQUE journal requires recovery:
nodrix carrier-local -mode masque -config /etc/nodrix/agent.json -action reconcile -link LINK_ID -review /private/masque-intent.json
```

| Mode | Explicit continuation actions |
| --- | --- |
| IPsec | `activate-staged`, `reconcile`, `reconcile-xfrm`, `retire` |
| WSS | `reconcile-original`, `reconcile-vacant`, `reconcile-repair-vacant`, `reconcile-removed`, `arm-cold-boot`, `reconcile-cold-boot`, `retire` |
| QUIC | `reconcile-original`, `reconcile-cold-boot`, `retire` |
| MASQUE | `reconcile`, `retire` |
| Spoof | `retire` |

Each requires `-link` and the exact retained `-review`. Select the action
from native diagnostics and the original journal/receipt, not just a
generic failed status. The CLI checks that the relevant native journal or
receipt family exists and the public review has not changed, then invokes
the corresponding native operation once. These specialized native
commands do not expose an atomic caller-selected revision guard: the
public review comparison is NOT one. The provider must perform the
authoritative ownership, locking, vacancy, recovery and retirement checks.
No automatic retry, replacement, reboot, recovery selection or
central credential mutation is performed.

`arm-cold-boot` is a native checkpoint operation, not a reboot. Use it
only as part of an approved host-specific recovery plan. A native receipt
may confirm scoped compensation while explicitly retaining its journal.
Do not treat that result as completed recovery. A saved removal or
abandonment receipt is not proof that protected credentials have retired.
When native removal commits but cleanup fails, the manager may reconcile
resource absence and release its own claims; both durable operation
receipts retain the narrower scope of that observation. Perform native
retirement explicitly against its original receipt when required.
After a lost or partial reply, inspect the original native intent before
selecting a continuation. Preserve the original private handoff and any
native journals; do not repeat Remove or erase them to simulate success.

The isolated installed-provider acceptance uses native-generated synthetic
original journals, the released STL executable and real host inventory,
with a private mount namespace containing only test State. MASQUE initial,
repair, pause, remove and post-commit credential-retirement continuation
are qualified at this boundary. WSS unarmed and same-boot rejection,
native checkpoint arming, retained journal and exact arm replay are also
qualified. These results do not claim actual process-crash injection,
recovery of a live tunnel after a crash, original kernel extinction or
post-reboot recovery. See the dedicated validation scripts and exact
evidence recorded in R1 #69.

### Explicit native WSS replacement

For a WSS original, inspect its native persisted-authority assessment:

```sh
nodrix carrier-local -mode wss -config /etc/nodrix/agent.json -action replacement-plan -link OLD_LINK_ID > /private/replacement-review.json
```

The typed result preserves the committed/pending/reserved/quarantined
facts. It proves neither live vacancy nor original deletion. If the
original cannot be recovered, create/import a separate new pair with
disjoint native resources and verify actual bilateral private traffic
before switching workloads. Coordinate NODRIX management and dependent
attachments separately; logical supersession is not a Controller job,
manager detach, route switch or grant to release claims. Then, on each
intended endpoint, explicitly select the retained original assessment
and replacement identity:

```sh
nodrix carrier-local -mode wss -config /etc/nodrix/agent.json -action supersede -link OLD_LINK_ID -replacement NEW_LINK_ID -review /private/replacement-review.json
```

The local read comparison is not an atomic provider guard. STL owns the
locked two-identity transition. The native receipt verifies only the
original's logical quarantine/restore block; original resources,
credentials and any recovery journal remain reserved. It does not
terminate a kernel object or attest replacement traffic. Inspect the
native replacement plan and original identity again after uncertain
outcomes. Reconcile and retire only through the native exact original
recovery contract. No implicit reboot, original credential deletion or
automatic migration of NODRIX-managed resources.

Exact installed carrier lifecycle and retirement evidence is recorded in
[R1 #69](https://github.com/AChWorks/nodrix/issues/69); do not extend that
evidence to distinct protected crash/replacement or recovery workflows.
### Spoof Direct TUN ownership

Keep the existing management address independent of the data plane.
Source files stay local to STL. The local bind can differ from the public
endpoint under NAT. Keep the original confidential Setup Code outside
resource documents, jobs, audit records and command arguments.

For a Link already provisioned by STL, use `carrier-local -mode spoof`
with `-action resource` and the exact Link ID on each endpoint. Review
the public resource and follow the ownership procedure above. The Agent
requires `stl_native_spoof_v1` in addition to the protected carrier
contract. Verify the selected incarnation, saved revision and canonical
local activation again before a change. Use the normal instance controls
for stop, start, restart or removal. A stopped TUN can be absent from the
kernel while its configuration and reservations remain owned. The native
private MTU is observed separately from editable TX queue settings.
Only the private peer host is an eligible new route destination. Check
actual application traffic following a restart even if the TUN is up.

For a new connection select **Spoof Direct TUN** in the existing panel or
guided CLI. Use the real node addresses for management and monitoring.
STL manages Source locally on each endpoint. Choose the creator, real
IPv4 endpoints, two private /32s, receive ports and optional advertised
alternates. The API uses `quick_pairings[].handoff.mode` of `spoof` and
`carrier.spoof` with `listen_port`, `peer_port`, optional `outer_protocol`
(native auto by default), `local_alternates` and `peer_alternates` as
comma-separated endpoint lists, relative to the creator. Use the ordinary
review and confirm steps. The provider owns the data plane.

Both Agents need `stl_spoof_setup_v2` and the selected provider must
advertise [Setup Code review v2](https://github.com/ach1992/simple-tun-link/blob/v0.1.47/docs/CLI.md).
Only a verified creator result can publish the original for the selected
recipient. A preview or transfer alone proves neither ownership nor
reachability. Keep the exact private original through uncertain results.
Reconcile the admitted operation with the same identity. A matching pending
setup may continue only on explicit reconciliation. A retry cannot issue
another create. Missing or conflicting evidence requires local investigation.

Before a deliberate upgrade retain the matching old binary and a consistent
private state backup. Once STL writes State v15, an older binary cannot
read that state. Restore the matching pre-upgrade pair together if a
rollback is needed. Never restore across unrelated node identities.

For regression of shared STL management, the existing isolated
`validation/stage-b/stl-native-plain.sh` defaults to one GRE/FOU manager
workflow with create/replay, selected repair, lifecycle, one receiver
smoke check and scoped removal. Select an affected mode explicitly with
`NODRIX_TEST_STL_PLAIN_MODE`; opt in to tuning with
`NODRIX_TEST_STL_TUNING=1` (also enables the protected WireGuard
fixture). The optional full matrix requires `NODRIX_TEST_STL_FULL_MATRIX=1`
and is not a routine release criterion. Public configuration/receipt
mapping for individual modes remains covered by inexpensive contract
tests. The actual composed STL + Backhaul application workflow remains
a NODRIX acceptance requirement.
