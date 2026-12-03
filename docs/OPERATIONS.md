# Native operational management

The optional live Controller panel starts at Overview. Use Nodes to register
already provisioned identities, inspect enrollment and last contact, and
navigate to node-scoped Connectivity, Monitoring and Operations. Connectivity
groups STL links, Backhaul forwarding, logical addresses and route bindings
without inventing separate resource ownership. Historical desired and returned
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

Monitoring currently displays retained node resource gauges and typed history,
with sample scope/timestamps and stream collection coverage. Memory unavailable
is Total minus MemAvailable, not process/cgroup consumption. Filesystem gauges
are scoped to each observation path, not aggregated devices. Unknown/partial
states and historical evidence are not live reachability, a traffic-rate
measurement, or a claim of complete native adapter capability. Dashboard counts
are retained inventory and job states, not a live network-health score.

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

CLI failures retain a safe JSON error response on stdout when available,
and report structured diagnostics on stderr with a nonzero exit status.
The diagnostic distinguishes request rejection, read/request failure and
unknown submission outcome, with HTTP status and request ID when available.
For an unknown submission outcome reconcile the original operation ID; do
not infer that the request was never admitted from a transport failure.

The Controller's local API adds GET /v1/overview, /v1/nodes,
/v1/resources, /v1/jobs, /v1/nodes/{node}/telemetry/capacity; and
POST /v1/operations/preview, /v1/operations/submit,
/v1/resources/inspect. All use existing Unix peer authorization. No new
remote listener or Agent protocol extension is needed. Existing inventory,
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

## Actual coverage boundary

| Surface | Native implemented scope | Not implied |
| --- | --- | --- |
| Controller / Agent | Typed STL GRE/IPIP, Backhaul TCP forwarding, logical IPv4, route bindings, enrollment, operation receipts, local grants, retained evidence | Full composed-service orchestration, arbitrary engine lifecycle, native capability publication, general provider management |
| Web | Overview, node registration/details/revoke, scoped native resource/operation workflows, retained monitoring, existing recovery/storage/settings | End-to-end enrollment credential provisioning, live topology/health, high-level services/public endpoints, path optimization, charts/alert policies, DNS/CDN or delegated access management |
| Structured CLI / local API | Native owner reads, typed preview/queue, exact record inspect, existing local Agent operations | General remote API/MCP or independent interactive TUI |

The approved product direction and unresolved acceptance remain in
[PROJECT-SPEC.md](PROJECT-SPEC.md), [ARCHITECTURE.md](ARCHITECTURE.md) and the
authoritative development issue. The above describes implemented capabilities,
not final product completion or distribution readiness.
