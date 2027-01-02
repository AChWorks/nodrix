# R1 panel comparison

Use the [approved private HTML](../../docs/PROJECT-SPEC.md#approved-panel-reference)
with `view-coverage-browser.mjs` and the synthetic SSR cases served by
`TestPanelPresentationBrowserFixture`. The comparison checks the exact digest,
the reference navigation catalog and the available fixture names. It loads
each case in English and Persian at 1440 and 390 px, checks the route and
direction, and records visible headings, controls and layout. Browser access
is confined to the local HTML and GET requests to the chosen loopback fixture.
No native forms are submitted.

## Mapping and evidence

The hash opens a view in the private reference. The next column identifies
the closest product task and named fixture variants. All 41 destinations have a case. Synthetic cases alone do not qualify installed operations. Several tasks share a native page. Preserve real scoped workflows
and script-free paths even when a sample omits them.

### Panel destinations and sign-in

| Reference hash and key | Native task and SSR cases | Check separately |
| --- | --- | --- |
| `#overview` · overview | /overview · `overview`, `overview_empty` | Verify urgent findings, traffic units, management, readiness, delivery, Check-Host, time coverage and the last valid result in each direction. Distinguish node Ping from service ingress on the same address, including Ping for UDP ingress. Empty results must stay distinguishable from zero. |
| `#nodes` · nodes | /nodes · `nodes` | Owner and scoped inventory share server filters, capacity, authorized interval estimates and expandable evidence. Check retained per-address Ping observations, region-specific sorting and filtering before paging, and observer links as Owner. Verify their absence in restricted views and check live role/group combinations separately. |
| `#nodes/1` · nodePaths | /nodes?view=paths · `inventory_paths`, `node_management` | Verify preferred and observed routes per node, ordered alternatives and the age of authenticated contact. |
| `#nodes/2` · add | /node-onboarding · `node_add` | Verify keyboard selection, preflight and the installed outcome for each supported method. |
| `#nodes/3` · enrollmentHistory | /node-onboarding/bundles · `inventory_history` | Filter by enrollment method and check pending, unclaimed, expired and revoked states against retained evidence. |
| `#tunnels` · connections | /connectivity/connections · `connections_populated`, `connections` | Check per-member evidence, filters, scoped reads, lifecycle actions and the empty result without a table. |
| `#tunnels/1` · engines | /connectivity · `connectivity` | Native rows combine authorized role, local evidence and exact associations. Discovery is separately paginated. Verify scope, freshness, per-node actions and actual engine versions independently. |
| `#tunnels/2` · doctor | /monitoring?view=connections · `monitoring_connections`, `diagnosis_selected`, `diagnosis` | Selected revision, scoped findings and linked attempts, evidence age, declared impact and guarded review. Missing selection is distinct from a healthy result. Fleet observations link to the selected diagnosis. No automatic action. |
| `#tunnels/3` · discovery | /connectivity?view=discovery · `inventory_discovery`, `capabilities` | Local capabilities require per-node inspection. |
| `#services` · services | /connectivity/services · `services` | Endpoint roles, destination, protocol and retained resources require independent detail access. A catalog record cannot establish current health. Exercise filters, permissions and saves separately. |
| `#services/1` · bindings | Service paths · `monitoring_services` | Check dependent bindings separately from delivery. |
| `#services/2` · endpoints | /connectivity/services?view=endpoints · `inventory_endpoints` | Verify destination address and port roles in the service editor. |
| `#monitoring` · monitoring | /monitoring · `monitoring_fleet`, `monitoring` | Verify resource histories, units, scopes and explicit gaps in source samples. Check read-only reports without changing filters. |
| `#monitoring/1` · incidents | Incidents · `monitoring_incidents` | Check affected resources, timestamps, current findings and recovery evidence. |
| `#monitoring/2` · probes | /monitoring/reachability/definitions · `probe_definitions` | Definitions are separate from reachability history and editing. Check the source, outcome, freshness windows and editor preview separately. Preserve custom durations and the script-free exact input. |
| `#monitoring/3` · collection | /monitoring?view=collection · `report_collection`, `monitoring_collection` | Verify sampling and collection changes, retained data and per-node permissions. |
| `#monitoring/4` · engineHealth | Engine monitoring · `monitoring_engines` | Distinguish installed, active, ready, unknown and stale. Inspect member-specific evidence. |
| `#monitoring/5` · traffic | /monitoring?view=traffic · `report_traffic`, `monitoring_link_rates`, `monitoring_rates` | A link series is separate from node CPU and network intervals. Compare interfaces, interval and direction. Verify gaps and prevent double counting. |
| `#tests` · tests | /connectivity/path-qualification · `path_runs_populated`, `path_runs` | Directional rows require correlated captures. Sender TCP RTT and receiver goodput, loss and jitter have separate sources. Check workload grouping, gaps, controls and schedule transitions with native runs. |
| `#tests/1` · observers | /monitoring?view=observers · `report_observers` | Check-Host observers in Iran and elsewhere must use the same test and target for a valid comparison. Inspect pending, stale and incomplete results. |
| `#tests/2` · targets | /monitoring?view=targets · `report_targets` | Separate public node Ping and ingress TCP targets. Verify eligible addresses, port, scope and freshness. |
| `#tests/3` · testSchedules | /connectivity/path-qualification?tab=schedules · `report_schedules` | Verify source identity, interval, pause and resume, and distinguish internal tests from external requests. |
| `#quality` · quality | /monitoring?view=quality · `report_stability`, `monitoring_quality` | Check measured directions, units, date, sample count and comparability. Keep resource load separate. |
| `#quality/1` · comparison | /monitoring?view=quality&tab=comparison · `report_comparison` | Compare eligible paths with like workloads and endpoints. Explain exclusions and avoid automatic ranking. |
| `#quality/2` · measurements | /monitoring?view=quality&tab=measurements · `report_measurements` | Check correlated directional receipts. Missing, stale or partial samples cannot establish delivery. |
| `#operations` · operations | /operations · `operations`, `operations_empty` | Current-page counts, node, creation window, state and ID/resource filters, scoped links and retained outcomes. Check rejected and uncertain together, next action and date preservation. Check cursor and empty results. |
| `#operations/1` · nativeActions | /operations/new · `native_actions` | Check instance scope, local status, search, inspection links and the new operation picker separately from the typed draft and prepared review in `operation_new`. |
| `#operations/2` · followUp | /operations?state=follow_up · `operations_follow`, `operations_empty` | Check real pending and failed outcomes, last receipts and safe follow-up. The empty fixture covers only absence. |
| `#backups` · backups | /backups · `backups` | Check catalog, observed size bars, verified import time, filtering and independent delivery receipts. Verify Full and Compact ZIPs separately. |
| `#backups/1` · schedules | /schedules · `schedules` | Named schedule and destination profiles, UTC slots or custom delay, pause and stale edits. Delivery requires separate evidence. |
| `#backups/2` · restore | /restore · `restore` | The fixture shows the catalog fallback and upload. Test a selectable archive, device and manual ZIP sets, verification failures and offline recovery separately. |
| `#backups/3` · destinations | /schedules#destinations · `backup_destinations` | Delivery requires separate receipt evidence. |
| `#storage` · storage | /storage · `storage`, `storage_empty`, `storage_zero`, `storage_comparison` | Separate database and configured file readings. Compare equal-scale bars, exact bytes and coverage. Verify per-catalog preview by age or count, no matches, remaining count, language switch, changed selection rejection, confirmed deletion and history. Review active and paused recurring policies separately. No historical trend or host capacity inferred. |
| `#storage/1` · retention | /monitoring/retention · `monitoring_retention` | Verify the policy scope and dates. Keep removal previews and recorded outcomes separate. |
| `#settings` · settings | /settings · `settings` | Check the read-only browser endpoint, local theme, session lifetime and custom input correction. New sign-ins use the saved lifetime. Verify offline recovery separately. Collection and retention stay in their owning views. |
| `#settings/1` · updates | /settings/updates · `settings_updates` | Check Controller review, Agent selection and search using the two-Agent fixture. Verify activation, authenticated reconnection and recovery separately against the [installed outcomes in #139](https://github.com/AChWorks/nodrix/issues/139). |
| `#settings/2` · alerts | /settings/alerts · `settings_alerts` | Check both rules already saved and the add action. Check saved rules, paused channels, routes and explicit test delivery separately. Check stale and tampered requests, provider failures and recipient privacy. |
| `#settings/3` · management | /settings/management · `settings_management`, `node_management` | Compare the last qualified route, reported primary, ordered alternatives and HTTPS authority with node detail. Missing or stale evidence stays unknown. Route strings alone cannot establish relay ownership, live status or certificate renewal. |
| `#settings/4` · users | /settings/users · `account_inventory`, `owner_users` | The grant table cannot establish account inventory. Verify list access and user review. In both grant editors, choose from the rendered lists by pointer and keyboard, verify the exact submitted fields and test manual entry with unavailable inventory. Check row-local Native action choices, including actionless operations, exact values, dependencies, wildcard reset and unchanged row alignment. Node and resource suggestions are advisory. A wildcard must be explicit. Test invalid creation with no password echo, revisions, channel grants and restricted sessions in the native human fixture. |
| `#settings/5` · access | /settings/access · `settings_access` | Check listener configuration separately from availability. Verify scoped client search, grant drafts and one-time credential display. Test issue, rotation, stale changes and revocation in the isolated operational fixture. |
| `#login` · login | /login · `login` | Test labels when empty, focused, filled, autofilled and invalid. Check keyboard, real authentication, session handling and CSRF separately. |

### Nested states

Each key opens a dialog from its parent hash in the offline sample. The script defines the exact action sequence.

| Reference hash and key | Native task and SSR cases | Check separately |
| --- | --- | --- |
| `#nodes` · node | /nodes/:node · `node` | Navigation projects real selected node and route evidence. Verify a single card per connection, scoped peer links and service details, count vs preview and the mount labels for single and multiple filesystems. Check resource cards, address families, disclosure freshness, scoped histories and metadata row alignment separately from the reference comparison. |
| `#nodes/2` · enroll | /node-onboarding/command · `onboarding_command_form` | Compares the actual command form's node field, not bundle-identity creation. Artifact/route/expiry behavior and command output remain unverified. SSH, existing-Agent and offline forms have separate fixtures. |
| `#tunnels` · newConnection | /connectivity/connections/new · `connection_new` | Verify searchable endpoints and explicit intent, separate connectivity and transfer fields, blocked conflicting edits, revert, keyboard access and review. |
| `#tunnels` · reviewConnection | Connection review · `connection_initial_review`, `connection_review` | Initial fixture's planned GRE and Backhaul effects come from its draft. The synthetic correction fixture has the remaining Backhaul stage, one verified retained member and one corrected tunnel. It has neither original draft nor new-journey steps. These fixtures do not prove signed submission or actual retry behavior. |
| `#tunnels` · connection | Connection detail · `connection_detail` | Check the route diagram and per-member contact separately from runtime, peer and payload evidence. Reference values are illustrative. Other tabs, actions, cleanup, permissions and recovery remain unverified here. |
| `#tunnels/1` · tunnel | Native inspection · `operation_tuning` | Check the local lifecycle reading separately from job metadata. Verify both ends, dependencies and payload separately. |
| `#tunnels/1` · editTunnel | Native configuration · `native_edit` | Verify engine-specific edit eligibility, retained values, validation, Back, confirmation and actual readback. |
| `#services` · serviceEdit | Service editor · `service_edit` | The role summary and exact binding associations describe a logical draft only. Exercise role readback, stale revisions, script-free editing and absence of provider effects separately. |
| `#tests` · newTest | Path editor · `path_new` | Open Advanced settings to compare endpoint controls. Check both directions, actual source and destination, signed review and repeated drafts. |
| `#tests` · testDetail | Path result · `path_detail_retained`, `path_detail` | The retained fixture has two unmeasured directions. The absent run has no direction cards. Verify repeat separately. Use correlated Agent receipts for qualification. |
| `#operations` · job | /operations/:id · `job` | Show persisted request, pending dispatch or receipt evidence and scoped trace. Never infer execution from submission. Path children open their run. Only eligible measurements expose cancellation here. |
| `#operations` · newOperation | /operations/new · `operation_stl` | The advanced draft and prepared review are separate from the installed target picker. GET selects records or opens a typed draft. A requested start, stop or restart only preselects a supported action. Inspect submits a read-only request. Lifecycle changes use the verified inspection and signed confirmation. |
| `#backups` · backupDetail | /backups/:id · `backup` | Local archive and delivery evidence are separate. Check download and local import revalidation. |
| `#backups/2` · restorePlan | Restore review · `plan` | Review destination, identity, conflicts, dependencies and writer status. Apply, reconcile and handover require independent recovery targets. |

## Interpreting results

`present-on-both` records visible presence only. Inspect the selectors and both
snapshots before judging a difference. A closed disclosure, an empty fixture
or a different permission may legitimately hide a control. The JSON records
raw and effective control types, heading sequences, navigation count and
active section, overflow and selected layout relationships. A missing facet
on both sides remains `both-unrepresented`. A null native selector explicitly
marks an unmapped control. Update the mapping and tests as real controls land.

Do not infer authorization, task completion or measured results from a
diagram or control. Check tablet widths, both themes, keyboard and touch,
empty and error states, localization, stale data and installed outcomes
separately. The approved shell checks also measure the available workspace
on wide screens at 1920 and 2560 px with expanded and compact navigation.
CLI and TUI need executable evidence. The browser report may
contain a private file path. Keep raw output private.

## Running the comparison

From the repository root, run the unit tests with Node.js. Start the existing
loopback fixture in a separate terminal. It expires after eight minutes.

```sh
node --test validation/stage-b/view-coverage-browser.test.mjs
NODRIX_UI_AUDIT=1 go test ./cmd/nodrix -run '^TestPanelPresentationBrowserFixture$' -count=1 -v
```

Use the origin from `PANEL_PRESENTATION_READY url=...` in place of the example
below. Point `PANEL_REFERENCE` at the verified file outside the checkout. If
needed, set `NODRIX_PLAYWRIGHT_MODULE` to the installed Playwright package
directory and `PLAYWRIGHT_BROWSERS_PATH` to its browser cache.

```sh
export PANEL_REFERENCE='/absolute/private/path/Nodrix-Panel(1).html'
export PANEL_URL='http://127.0.0.1:PORT'
node --test validation/stage-b/view-coverage-browser.test.mjs
node validation/stage-b/view-coverage-browser.mjs "$PANEL_URL" "$PANEL_REFERENCE"
```

The test suite skips browser checks when the corresponding inputs are absent.
The separate report exits 1 for differences, documented gaps, blocked requests
or browser errors and 2 when it cannot complete. Inspect the categories before
recording evidence. Do not create the fixture completion marker used by the
[other browser checks](README.md).
