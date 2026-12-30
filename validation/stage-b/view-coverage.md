# R1 design-view comparison

`view-coverage-browser.mjs` renders the local Owner design aid and the actual
embedded SSR templates served by `TestPanelPresentationBrowserFixture`. The
data on both sides is synthetic. The native cases below are the closest
available fixture, **not** proof that the complete native workflow matches the
prototype. `present-on-both` means only that the named visible facet exists.
Unrepresented facets, differing choice counts and layout differences are
reported, not silently passed.

The JSON includes visible headings, control labels, named facet selectors and
geometry, locale, overflow, authenticated navigation count and current section, plus direct desktop/mobile relationship comparisons
for overview, onboarding choices and restore options. It does not compare fake
measurements or field values. The approved 35-view reference starts in Persian.
The comparison selects English through the language button and verifies the
requested route, language and direction. The reference is a local file.
browser requests are blocked except GETs to the selected loopback fixture.
Forms are never submitted.

## Mapping and evidence

The script attempts each listed case at 1440 and 390 px in EN and FA/RTL,
unless marked unrepresented. Evidence is the named SSR case and its reported facets; it is
not evidence of authorization or operation success. `P` = existing
`presentation-browser.mjs`; `N` = existing `navigation-browser.mjs`. These
are complementary checks, not claims that they have run.

| Reference key | Native workflow / SSR case | Adaptation and remaining gap |
| --- | --- | --- |
| overview | `/overview` / `overview`, `overview_empty` | Check findings before path rows, delivery separate from engine state, chronological attempt strips and dated speeds per direction. The traffic card and actual plot are separate facets; the empty fixture has no plot or capacity table. The reference tiles show node status. Compare the management contact and recorded connection tiles separately from capacity and traffic. A receipt is not a live health verdict. Real selected traffic and reporting coverage are not sample fleet totals; exception-list and empty-state action parity need separate review. |
| nodes | `/nodes` / `nodes` | Owner and scoped inventory share server filters, capacity, authorized interval estimates and expandable evidence. Verify live role/group combinations separately. |
| node | `/nodes/:node` / `node` | Navigation projects real selected node and route evidence. Verify a single card per connection, scoped peer links and service details, count vs preview and the mount labels for single and multiple filesystems. Check resource cards, address families, disclosure freshness, scoped histories and metadata row alignment separately from the reference comparison. |
| add | `/node-onboarding` / `node_add` | Four method choices and responsive relationship compared; no installation or outcome exercised. |
| enroll | `/node-onboarding/command` / `onboarding_command_form` | Compares the actual command form's node field, not bundle-identity creation. Artifact/route/expiry behavior and command output remain unverified; SSH, existing-Agent and offline forms have separate fixtures. |
| connections | `/connectivity/connections` / `connections_populated`, `connections` | Populated table and empty state are separate; the latter legitimately has no table. Search uses the native search control. Native evidence is per member, not a fabricated aggregate. Lifecycle, filters and scoped reads are not exercised. |
| newConnection | `/connectivity/connections/new` / `connection_new` | The reference uses `#linkname`, explicit intent buttons and searchable endpoints. Native connectivity and transfer are distinct fields. The intent test checks blocked conflicting edits, explicit change or revert and unselected forwarding engines. Other options, suggestions, values and effects need draft/keyboard interaction evidence. |
| reviewConnection | connection review / `connection_initial_review`, `connection_review` | Initial fixture's planned GRE and Backhaul effects come from its draft. The synthetic correction fixture has the remaining Backhaul stage, one verified retained member and one corrected tunnel; it has neither original draft nor new-journey steps. These fixtures do not prove signed submission or actual retry behavior. |
| connection | connection detail / `connection_detail` | Native distinguishes configured members, runtime, peer and payload evidence; reference values are illustrative. Other tabs, actions, cleanup, permissions and recovery remain unverified here. |
| engines | `/connectivity` / `connectivity` | Native rows combine authorized role, local evidence and exact associations. Discovery is separately paginated. Verify scope, freshness, per-node actions and actual engine versions independently. |
| tunnel | inspected STL job / `operation_tuning` | A retained member is the closest SSR evidence. Verify both ends, dependencies and payload separately. |
| editTunnel | inspected Backhaul server / `native_edit` | Render the eligible native editor through the existing configuration projection. Verify the inspected node, retained and proposed values, validation, Back and confirmed readback separately. The reference's generic port, MTU and rollback controls do not establish engine support. |
| services | `/connectivity/services` / `services` | Endpoint roles, destination, protocol and retained resources require independent detail access. A catalog record cannot establish current health. Exercise filters, permissions and saves separately. |
| serviceEdit | service editor / `service_edit` | The role summary and exact binding associations describe a logical draft only. Exercise role readback, stale revisions, script-free editing and absence of provider effects separately. |
| tests | path history / `path_runs_populated`, `path_runs` | Directional rows require correlated captures. Sender TCP RTT and receiver goodput, loss and jitter have separate sources. Check workload grouping, gaps, controls and schedule transitions with native runs. |
| newTest | path editor / `path_new` | Paginated node search and exact-ID fallback. Each direction has independent endpoints and traffic settings. Check the signed review before any submission, including repeated drafts. |
| testDetail | path result / `path_detail_retained`, `path_detail` | Independent direction cards and repeat action. The retained fixture is unmeasured. Use correlated Agent receipts for qualification. |
| monitoring | `/monitoring` / `monitoring_fleet`, `monitoring` | Check active incidents, recent path evidence and the read-only Quality landing report before changing any filters. Confirm the absence of automatic ranking, and check both directions and missing measurements separately. Fleet table is selected instead of an unrelated single-node fixture; the scope disclosure links only to permitted nodes on the current page and keeps search separate. The chart and three means use visible page data. Coverage and weighted memory use all matching registered nodes. Check gaps, contributor counts, keyboard navigation, exact scope and row disclosures separately. On node detail check sample timestamps, missing vs zero values, root mount selection, expandable sample and raw history tables, precise time filters and independent newest-first paging, including receipt ties and cross-page rate evidence. Exercise the engine inventory, connection check timestamps, service bindings, path comparison scope and incident timelines independently of the fleet totals. |
| doctor | diagnosis / `diagnosis_selected`, `diagnosis` | Selected revision, scoped findings and linked attempts, evidence age, declared impact and guarded review. Missing selection is distinct from a healthy result. No fleet-wide diagnosis or automatic action. |
| probes | definitions / `probe_definitions` | Definitions are separate from reachability history and editing. Check the source, outcome, freshness windows and editor preview separately. Preserve custom durations and the script-free exact input. |
| operations | `/operations` / `operations`, `operations_empty` | Current-page counts, node, creation window, state and ID/resource filters, scoped links and retained outcomes. Check rejected and uncertain together, next action and date preservation. Check cursor and empty results. |
| job | `/operations/:id` / `job` | Show persisted request, pending dispatch or receipt evidence and scoped trace. Never infer execution from submission. Path children open their run. Only eligible measurements expose cancellation here. |
| newOperation | `/operations/new` / `operation_stl` | The advanced draft and prepared review are separate from the installed target picker. GET selects records or opens a typed draft. A requested start, stop or restart only preselects a supported action. Inspect submits a read-only request. Lifecycle changes use the verified inspection and signed confirmation. |
| backups | `/backups` / `backups` | Check catalog, observed size bars, verified import time, filtering and independent delivery receipts. Verify Full and Compact ZIPs separately. |
| backupDetail | `/backups/:id` / `backup` | Local archive and delivery evidence are separate. Check download and local import revalidation. |
| schedules | `/schedules` / `schedules` | Named schedule and destination profiles, UTC slots or custom delay, pause and stale edits. Delivery requires separate evidence. |
| restore | `/restore` / `restore` | Local selection, device and manual ZIP sets, verification failures and offline recovery are separate cases. |
| restorePlan | restore plan / `plan` | Review destination, identity, conflicts, dependencies and writer status. Apply, reconcile and handover require independent recovery targets. |
| storage | `/storage` / `storage`, `storage_empty`, `storage_zero`, `storage_comparison` | Separate database and configured file readings. Compare equal-scale bars, exact bytes and coverage. Verify per-catalog preview by age or count, no matches, remaining count, language switch, changed selection rejection, confirmed deletion and history. Review active and paused recurring policies separately. No historical trend or host capacity inferred. |
| settings | `/settings` / `settings` | Check the read-only browser endpoint, local theme, session lifetime and custom input correction. New sign-ins use the saved lifetime. Verify offline recovery separately. Collection and retention stay in their owning views. |
| updates | `/settings/updates` / `settings_updates` | Verify the Controller identity, Agent search, signed review, scope, exact operation lookup and reconnect evidence. Local instructions run no commands. |
| alerts | `/settings/alerts` / `settings_alerts` | Review sampled rules, paused channels, routes and explicit test delivery using private fixtures. Check stale and tampered requests, provider failures and recipient privacy. |
| management | `/settings/management`, `/nodes/:node/management` / `settings_management`, `node_management` | Compare the last qualified route, reported primary, ordered alternatives and HTTPS authority with node detail. Missing or stale evidence stays unknown. Route strings alone cannot establish relay ownership, live status or certificate renewal. |
| users | `/settings/users` / `owner_users` | Check inventory, scoped grant rows and user review. In both grant editors, choose from the rendered lists by pointer and keyboard, verify the exact submitted fields and test manual entry with unavailable inventory. Check row-local Native action choices, including actionless operations, exact values, dependencies, wildcard reset and unchanged row alignment. Node and resource suggestions are advisory. A wildcard must be explicit. Test invalid creation with no password echo, revisions, channel grants and restricted sessions in the native human fixture. |
| access | `/settings/access` / `settings_access` | Check listener configuration separately from availability. Verify scoped client search, grant drafts and one-time credential display. Test issue, rotation, stale changes and revocation in the isolated operational fixture. |
| login | `/login` / `login` | The sample uses read-only fields and the actual login accepts credentials. Implicit and explicit text input types are the same browser control; authentication, errors, session and CSRF are not exercised. |
| terminal | `nodrix` CLI/TUI / **none** | Unrepresented: no terminal SSR fixture; guided setup and role-aware menus need executable evidence. |

`present-on-both` remains presence only:
matching control types or heading sequences do not establish equivalence.
Raw input `type` attributes and browser-effective types are both retained;
implicit text inputs no longer generate a spurious semantic difference. If
both selectors are absent the report says `both-unrepresented`. Visible
heading-sequence differences are preserved.

All rows additionally leave unlisted prototype and native states, partial/stale
and error variants, theme changes, localization completeness, actual
accessibility, real sessions, CSRF, server grants and native effects to other
tests. Follow the approved interaction direction. Simulation values and effects do not grant new functionality. A missing
facet can mean fixture/state mismatch or a closed disclosure rather than a product defect; inspect
the named selectors and both snapshots before deciding.

## Master invocation

Retrieve the exact private [approved design](../../docs/PROJECT-SPEC.md#approved-panel-reference)
outside the checkout. The comparison verifies its bytes before loading.
Set `PANEL_REFERENCE` in the browser terminal. From the repository root, start the existing fixture in a separate terminal
(it expires after eight minutes):

```sh
NODRIX_UI_AUDIT=1 go test ./cmd/nodrix -run '^TestPanelPresentationBrowserFixture$' -count=1 -v
```

Use the printed `PANEL_PRESENTATION_READY url=...`; set the module variable to
the already installed Playwright package directory if it is not resolvable
from the checkout. In another terminal:

```sh
node --test validation/stage-b/view-coverage-browser.test.mjs
export PANEL_REFERENCE=/absolute/private/path/NODRIX-Panel-Sidebar.html
PANEL_URL=http://127.0.0.1:PORT
PANEL_URL="$PANEL_URL" NODRIX_PLAYWRIGHT_MODULE=/absolute/path/to/installed/playwright node --test validation/stage-b/view-coverage-browser.test.mjs
NODRIX_PLAYWRIGHT_MODULE=/absolute/path/to/installed/playwright node validation/stage-b/view-coverage-browser.mjs "$PANEL_URL" "$PANEL_REFERENCE"
```

Replace `PORT` and the installed module path with the actual values. Exit 1
means deviations, explicit gaps, blocked requests or browser errors; exit 2
means the comparison could not complete. The intentionally unrepresented
terminal and other stated gaps mean this report is not an all-green gate.
The existing fixture marker belongs to the separate P and N checks documented
in `validation/stage-b/README.md`; this comparison must not create it.
