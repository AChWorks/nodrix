# NODRIX — Architecture

**Decision:** Owner accepted the architecture direction on 2026-11-29, including future workload management, authorized-operator flexibility and reuse of compatible installed prerequisites. This is the canonical design and implementation sequence, not an implementation or support claim. [PROJECT-SPEC](PROJECT-SPEC.md) owns product requirements and non-goals; this document owns the design that satisfies them. Exact choices marked validation-dependent must be resolved with evidence before coupling the affected implementation. New material policy/contract changes require Owner approval.

Research and rationale: [four reference projects, internal reuse, engine/provider inventory and alternatives](https://github.com/AChWorks/nodrix/issues/1#issuecomment-7257865948), [final consolidation](https://github.com/AChWorks/nodrix/issues/1#issuecomment-7258354641). Later Owner clarifications: [future workloads](https://github.com/AChWorks/nodrix/issues/1#issuecomment-7258413216) and [operator capability/adaptability](https://github.com/AChWorks/nodrix/issues/1#issuecomment-7258500045). The accepted specification and this design supersede conflicting preliminary suggestions; those records remain evidence, not parallel implementation instructions.

## 1. Architecture and scope

NODRIX is an independent, self-hosted orchestrator. The first release manages Linux nodes, tunnels/links, service paths, health, recovery and DNS/CDN integrations. It does not replace the transport implementations or their upstream maintainers. The controller is outside the traffic path. A small installation should not require distributed infrastructure; a larger one should not need a redesign of its domain contracts.

```mermaid
flowchart TD
    UI[Web / CLI / API / MCP] --> C
    subgraph C[Controller - modular monolith]
      A[Identity / grants / application operations]
      G[Inventory / graph / plans / jobs / policy]
      E[Evidence / audit / providers]
      D[(Controller store)]
      A --> G
      G --> D
      E --> D
    end
    G -->|Authenticated management route| N1
    G -->|Direct / outbound / relay| N2
    G -->|Direct / outbound / relay| N3
    E --> P[DNS / CDN provider APIs]
    L[Local CLI / TUI] --> N1
    subgraph N1[Node A]
      R1[Local executor / claims / journal] --> T1[Independent engines / Linux]
    end
    subgraph N2[Node B]
      R2[Local executor / claims / journal] --> T2[Independent engines / Linux]
    end
    subgraph N3[Node C]
      R3[Local executor / claims / journal] --> T3[Independent engines / Linux]
    end
    T1 <-->|Service / link traffic| T2
    T2 <-->|Service / link traffic| T3
    T1 <-->|Alternative / shared link| T3
    M[Official artifacts / mirror / offline bundle] -.-> N1
    M -.-> N2
    M -.-> N3
    M -.-> C
```

| Component | Owns | Does not own |
| --- | --- | --- |
| Controller | Fleet desired state, application grants, graph, planner, policy, durable coordination and external provider records | Direct host effects, engine internals, mandatory packet relay |
| Node runtime (Agent) | Local operations and authorization, actual inventory/claims, durable local receipts, adapter execution, permitted recovery | Fleet-wide authority while partitioned, controller database, application-specific semantics of unrelated workloads |
| Engine/workload adapter | Qualified capabilities, config/validation/inspection and lifecycle of its managed instance; upstream-specific recovery contract | Global path policy, other instances, ownership of all host resources |
| Independently supervised engine/native resources | Actual forwarding/link/service behavior and local boot/restart | Controller or Agent uptime dependency |
| Provider adapter | Scoped external resource observation and effects, compatibility and reconciliation | General traffic compatibility or instant propagation |
| Artifact acquisition | Verified component/prerequisite acquisition and local install/recovery material | Node authorization, data-plane traffic, mandatory management route |

Three independent connectivity domains: management (direct, outbound/reverse or authorized relay), service/data, artifact acquisition (official, mirror or offline). Model reachability, trust and dependencies separately even if one server has multiple roles. A relay does not grant authority. Check circular dependencies and loss of independent management/recovery access before changes. No central routing, mirror or AI dependency for an already installed working service.

### Technology decisions

- **Go** for Controller, node runtime and CLI, ordinary versioned module composition in one product repository. Controller modular monolith; split processes at host, privilege and independent lifecycle boundaries, not per feature. Go fits host integration, portable deployment and internal reuse; no claim it makes upstream engines faster. Keep existing Go/Rust/etc. engines independent.
- **HTTPS** as the initial shared authenticated management transport, node-initiated request/reply/long-poll preferred for NAT/intermittent reachability. Direct and relay are alternative connection modes preserving end-to-end identity; streaming may be added if measured need warrants it. Exact message schema/transport mechanics require a small compatibility spike. Scoped SSH/native console for bootstrap, adoption and recovery; no competing normal execution path. No mandatory external gateway.
- **Storage:** choose one controller store after the decision spike. PostgreSQL where AChrix persisted modules or observed concurrency/operations justify it; SQLite WAL is a credible small single-writer alternative. No dual-dialect abstraction for hypothetical users. Durable node-local transactional journal (SQLite candidate), not central DB access; test crash durability and disk-full behavior. Use bounded SQL evidence/rollups, optional OpenMetrics/Prometheus export; no mandatory external TSDB, Redis, Kafka, graph DB, Kubernetes or HA cluster.
- **Web/API/CLI/MCP:** shared typed application operations with a versioned API, embedded/static web assets where practical, native CLI/TUI and structured output. Frontend/toolkit selection follows Owner-approved UX and evidence. MCP exposes authorized application methods, not a separate AI privileged system. Authenticated human and machine access are first-class; AI is not part of deterministic recovery.
- **Deployment:** Linux with systemd is the reference execution/independent supervision approach; start validation on Debian 13 amd64, broaden to Ubuntu/LTS, arm64 and other compatible hosts by evidence. Reference proof is not a distro/version allowlist. Discover actual init/kernel/network/tool capabilities. No forced dependency upgrades or assumed support for an untested host.
- **Reuse:** AChrix Core and selected Identity/Audit/Admin/Installation/Bridge modules are candidates, not mandatory; prove fit via public versioned contracts, authorization, footprint, installation, restore and upgrades. AChrix is pre-v1; its current minimum Go/toolchain and Postgres profile are constraints of that dependency, not arbitrary NODRIX runtime constraints. Do not ship its OAuth preview as production issuer. If reuse fails, implement the necessary product-local contracts, not a fork or a new Foundation. Node runtime needs no web Foundation. STL machine interfaces remain authoritative for its own link effects. ACh EZTunnel fork, MCP Gateway and Server Connect remain optional, independent; do not duplicate or silently own their routes/state. Related repositories are read-only.

Keep reusable node capabilities separate from tunnel-specific types. Future PasarGuard Panel/Node and other workload adapters can reuse the local operation, claims, artifacts, health, access and lifecycle contracts. A physical Node is distinct from an application's logical member; application credentials, cluster membership, storage and upgrade semantics stay in that module. Do not prebuild a universal workload/extension framework or add future integration work to first-release acceptance.

## 2. Domain, composition and resource ownership

Use stable identities independent of current addresses, file names, host names or country. Persist relations and claims in the selected store; a graph is a domain model, not a requirement for a graph database.

| Concept | Semantics |
| --- | --- |
| Node + enrollment/incarnation | Logical managed host, current trusted identity, attachments, capabilities, addresses, observations; replacement is explicit |
| Attachment / routing domain | Local network namespace, address/interface, routing context; addresses can overlap in separate domains |
| Link / link ends | L3 adjacency or adopted connectivity, independent peer/end identities, resource owner and shared dependents |
| Engine artifact/version + instance | Installed executable identity, configuration, roles/peer endpoints, lifecycle, capabilities and health |
| Transport | Qualified carrier or engine-specific option; not necessarily a Link |
| Path | Directed ordered compatible edges and required dependencies; graph may cycle, selected forwarding path/dependency evaluation must terminate |
| Service / endpoint / binding | Stable service identity, logical address/port/protocol, backend, intended and observed eligible route/bindings |
| Provider record | Provider/account/zone and resource identity, ownership and observed fingerprint; external truth distinct from intended configuration |
| Resource claim | Exclusive mutation owner or shared reference, actual resource identity and overlap/conflict semantics |
| Policy / evidence | Constraints, objectives, allowed recovery and selection scope; observations with context, freshness and confidence |
| Operation / receipt | Stable intent, fingerprint, scope, preconditions, result classification and verified effects |

Many-to-many, mixed roles, fan-in/fan-out, parallel same-peer instances and shared links are normal. Dial/listen direction does not determine application traffic direction. Do not couple service identity to a specific process or engine. Do not assume a unique NodeID establishes uniqueness of IP/route allocations; partitioned allocation requires nonoverlapping delegated space in the relevant domain or explicit peer coordination.

Claims are based on actual overlaps: address pool, namespace/family/protocol/local bind (wildcards and IPv6 dual-stack), interface, route/prefix/table/rule, firewall/NAT mark/chain, unit/process/config/storage, shared packages and host-wide settings. Inventory and reserve/recheck under the actual conflict scope at the effect boundary. Concurrent disjoint work can progress; shared/exclusive changes coordinate only affected dependencies. Controller DB reservation alone is not proof the host resource is free. Prefer independent supervised instances and native scoped resources; VRF or network namespace where real conflicts/isolation needs justify the overhead and compatibility is proven. No global firewall flush, blanket restart, unrelated tuning or cleanup by name.

Distinguish discovered/foreign, adopted/managed and created resources. Adoption is explicit, with ownership/baseline and conflict inspection. Detach from management without deleting existing workload where requested; removal of a managed resource checks live dependents and affects only its authorized ownership scope. Preserve shared dependencies until their own lifecycle action is justified. Host failure and shared resource contention remain real failure domains; report them instead of promising absolute isolation.

## 3. Adapter and installed-environment contract

A compiled, versioned adapter registry exposes typed common operations plus validated engine-specific options. Discovery reports installed executable/service identity, actual version and capabilities/prerequisites/constraints; capability states distinguish supported, unsupported, unknown and needs validation. Adapter contract includes inspect, plan/preview, validate/render, apply/reconcile, start/stop/reload, install/upgrade, remove, health/diagnose/measure, and recovery where the upstream mode supports it. Each operation states the owned effects and evidence/uncertainty; do not flatten different modes or use menu scraping. Never directly modify an engine's internal state behind its own machine contract. No need for a plugin marketplace or a universal opaque shell API. Genuinely new semantics may require code; ordinary configuration/policy changes must not.

### Reuse first; no forced upgrades

| Observed situation | Decision |
| --- | --- |
| Compatible dependency/core already installed and healthy | Reuse the existing instance/path/version if authorized and suitable; no redundant install, restart or upgrade |
| Version outside tested reference matrix | Check actual machine contract/features/compatibility; report unvalidated support and allow scoped qualification, not automatic denial just for version |
| Missing prerequisite/capability | Explain exact requirement and proposed install; obtain appropriate authority, use configured package/artifact source |
| Demonstrably incompatible or affected version | Explain concrete incompatibility/security evidence and alternatives; use compatible configuration, isolated side-by-side binary/instance, or explicit authorized targeted change |
| Shared dependency or foreign instance | Inspect affected consumers and provenance; never silently replace, remove or downgrade; explicit adopt/detach/manage ownership and rollback |
| Offline source unavailable | Reuse compatible installed resources or verified local artifacts; if truly missing, report dependency precisely and preserve existing services |

Detect through actual package/service/binary identity and supported checks, not a guessed distro version or fixed installation path. Distinguish required vs optional features/prerequisites. Allow supported operator-selected paths/versions and artifact sources, including pre-existing distributions. Build/CI dependency pins and new download digests are for reproducibility and trust; they do not force every running host to use the same version. A real protocol/API/schema compatibility requirement or concrete security defect affecting the operation is not an arbitrary restriction; explain evidence, offer safe alternatives and allow an authorized operator to accept discretionary risk where the operation remains valid. A newer release or advisory alone does not mandate an upgrade. Do not promise untested support or bypass mandatory integrity/authentication. Existing externally installed binary provenance can be unknown: record that explicitly, inspect and adopt under authorized trust policy, never call it NODRIX-verified distribution.

Keep per-instance config and binary/version references independent. Track package/service ownership and actual running binary identity separately from the binary now present on disk. Reinspect material capability/ownership/version facts at apply; if an external update or change invalidates a pending plan, replan only the affected scope. Do not silently revert administrator changes or claim a restarted process is running the old version. Existing compatible databases/runtimes may be used; when a chosen dependency truly requires an incompatible major/version, evaluate a separate compatible instance or simpler product-local composition rather than replacing the host's shared service. Stage version changes, verify the selected instance/service and use compatible rollback; don't overwrite a shared binary used by other instances or restart all engines on panel upgrade. No unnecessary runtime compiler or development toolchain for a released binary. Installer preflight must be read-only until a plan is admitted; avoid global package updates, repository changes, host reboot or unrelated services without explicit need and authority.

### Portfolio and ownership

The complete target portfolio in [PROJECT-SPEC](PROJECT-SPEC.md#tunnel-link-and-service-composition) is retained: STL, Backhaul, Rathole, Chisel, Paqet, GOST, EZTunnel, BackPack, FRP, WSTunnel, native Linux and future engines. Confirm the informal Go tunnel name before treating it as distinct from GOST. This is not a promise of simultaneous implementation or identical capability sets.

Initial real slice: STL versioned machine CLI/receipts + independent Backhaul configuration/runtime + native Linux alternatives. EZTunnel/BackPack use their independent runtime modes, not their managers. Use qualified upstream release/API/config interfaces and inspect actual version-specific constraints; preserve native lifecycle and native failover where it fits. Reference research owns source pins, engine specifics and limitations; confirm current evidence when integrating. Do not copy restricted panel code, redistribute engines without rights, or create a new transport merely to manage existing ones.

## 4. Authority, local execution and durable coordination

Separate node identity, actor authorization, capability and operator policy. Owner has all supported administrative capabilities; delegated grants are scoped to actions and resources. Equal effective authority across Web, API/MCP, CLI/TUI and Agent, including authorized local operations without central login. No unsupported global caps, fixed operator-variable allowlists, or source edits for ordinary policy. Prefer safe defaults and configurable paths/ports/versions/retry/budget/retention/recovery, clear previews and meaningful warnings. Only actual authorization, correctness, resource conflicts, justified policy and real upstream constraints restrict valid effects. No unauthenticated access or permissions inferred from untrusted text.

Controller/node coordinator unprivileged where feasible; narrowly scoped privileged execution of typed operations, verified artifact/config paths and native OS authority. Separate per-instance credentials and capability boundaries; least privilege for actual delegated scope. Owner native SSH/console administration remains available, with explicit discovery/adoption/reconciliation after out-of-band changes. A possible general privileged command/extension facility is a separately assessed future capability, not an implicit unrestricted remote path or a first-release requirement. Protect secret stores, configurations, backups and logs; actionable evidence must not be lost through blanket redaction. Local access cannot depend on online central login.

Enrollment uses authenticated controller identity, scoped one-use join and distinct node credential/incarnation; authenticate and attribute each operation, support revoke/rotation/expiry and offline recovery. Controller credential/generation and node trust state are distinct from endpoint address. A compromised trusted controller/root may have real power; isolate grants/hosts and support local disabling/revocation, not claim immunity from that compromise. Threat review includes replay, cloned identities, forged health, injected logs, unauthorized endpoint/egress, artifact/key compromise and privilege escalation.

### Actual effect and local authority

```mermaid
flowchart LR
  I[Intent + fingerprint] --> P[Plan / preflight / claims]
  P --> V[Authorized stage/apply]
  V --> W[Read back / service verify]
  W -->|Verified| C[Commit binding / drain / retire]
  V -->|Lost ack / crash| U[Unknown or partial]
  W -->|Incomplete evidence| U
  U --> R[Reconcile actual effects]
  R -->|Known safe| W
  R -->|Needs decision| H[Actionable recovery]
```

Controller owns fleet desired revisions and durable coordination; node owns actual host facts, local claims, local receipts and local execution. Normal remote dispatch and local CLI share the same local execution/locking/journal contract (local authenticated socket candidate). Local standalone recovery if needed must use the same ownership/journal mechanism and exclusive executor, not a second uncontrolled writer.

For effects whose duplicate or lost outcome matters, durably record operation ID, request fingerprint, actor/grant, target incarnation, controller generation, relevant resource fence/revision, plan preconditions and claim before crossing the boundary. Check authorization and current local claims at effect time; do not hold DB transactions across external I/O. Local preflight/stage/verify precede multi-node activation; verify actual app traffic, then commit verified binding, drain/retire owned predecessor. Use bounded reconciliation/compensation for exact known effects. Distinguish requested, staged, applied, verified, partial, uncertain, rejected and cancelled; cancellation is not guaranteed undo. On crash/lost acknowledgment inspect actual engine/host/provider and stored receipt, do not blindly repeat. Idempotent intent is not an exactly-once distributed transaction. Follow [Koinon external-effect safety](https://github.com/AChWorks/koinon/blob/main/docs/contracts/external-effect-safety.md) proportionately, not a mandatory saga framework for harmless reads.

### Disconnected operation and recovery

- Management loss must not stop independently supervised services. Node reboot without Controller/artifact origin should restart verified local service state where its own dependencies permit. Distinguish management reachability from traffic health.
- Owner or authorized local operator can perform local operations, not merely inspect. Explicit takeover/maintenance advances a durable fence for affected claims/dependencies before mutation. Stale conflicting remote commands rejected even if queued earlier; nonconflicting operations remain eligible. Preserve local actor/evidence and reconcile/adopt or plan an explicit change before returning that resource to central authority. Unknown peer effects remain pending/partial; protected handoff/pairing, explicit peer acceptance and compatible receipts for offline setup. No imaginary success on an unreachable host.
- Local preauthorized recovery may act only within an admitted staged policy whose effects can be verified and whose ownership does not require an unobservable peer change. No cross-node exclusive ingress promotion merely because a heartbeat is absent; require independently enforced ownership or coordinated confirmation. Central revocation is not instantaneous during total partition; stop new remote effects according to current authenticated grants/generation, preserve native local authority and established data plane. Clock/expiry checks must not make old commands valid after reboot or skew.
- Sync receipts by durable sequence, use snapshot/reconcile after gaps; unknown or conflicting state visible. Critical unacknowledged effect/ownership evidence cannot silently vanish under quota or retention. Disk full/journal corruption stops unsafe new changes in the affected scope, not data-plane services; enable diagnosis and explicit recovery. Recover ownership from verified actual resources, not names or stale cache.
- Controller backup includes protected trust/keys, config, provider associations, desired state, operation receipts/audit; tested restore and schema compatibility required. Restoring old DB cannot reset node fence or make stale writes valid: establish a trusted new controller generation, revoke/fence old writer where possible and reconcile each node before affected mutations. Unreachable nodes remain unknown; do not claim globally fenced from a DB change. Detect duplicate/cloned enrollment identity; quarantine ambiguous mutations, re-enroll/rotate and explicitly adopt on host replacement. Provide tested offline recovery trust material so a lost controller is not permanent loss of management. Export/restore and deliberate detach/remove must remain possible.

## 5. Data paths, endpoint continuity and failure handling

Required real workflow (logical shape, not proven configuration):

```text
Client -> stable public entry endpoint
       -> independent Backhaul listener/server
       -> private STL connectivity between authorized peers
       -> Backhaul peer -> application backend
```

Direct Backhaul over already reachable connectivity and native STL + forwarding without an extra proxy are alternatives. Compose only compatible edges; validate peer roles/binds, return direction, IPv4/IPv6, MTU, security/auth, routing/mark/NAT/conntrack, available resources and engine-specific features. Prefer native forwarding when sufficient. For eligible same-end-host alternative links, test stable logical /32 or /128 peer addresses and separate link routes, not duplicated addresses on independent interfaces. Add dedicated L4 listener/proxy only if verified native options cannot meet the endpoint requirement and its overhead is justified.

Separate service identity/public endpoint from transport and internal path. Keep client config unchanged where possible, including cold/warm standby, per-flow steering/drain and compatible load balancing. Established-session survival requires real transport/socket/peer state and bidirectional reachability; a dead engine/process/node does not automatically migrate sessions. DNS/LB and movable public address require actual provider capability; caches/TTL and reconnect remain separate from route switch. Do not claim instant DNS or general TCP/UDP CDN support.

One decision owner per selection scope: native inner reconnect/failover groups stay engine-owned; NODRIX observes and escalates cross-link/engine/node/service decisions without competing repair loops. Manual and assisted default; explicit bounded automatic policies configurable by authorized operators with pin/maintenance, evidence freshness, hysteresis/cooldown/backoff, verification/failback and drain. No automatic unapproved topology/credential changes. All eligible paths fail: retain last safe state where appropriate, report actual degraded/down/unknown cause and actionable recovery rather than insecure silent fallback or endless restart. Separate node/control, engine, link/carrier, destination, ingress and provider faults and common failure domains.

## 6. Evidence, discovery and policy

Generate eligible candidates lazily from topology and actual capabilities; prune by policy, authorized scope, direction, protocol/family/security compatibility, resource availability and dependencies before testing. No indiscriminate scan, hardcoded hop count, arbitrary weights or global fleet cap. Use time/traffic/bandwidth/concurrency budgets, fair scheduling and cancellation for authorized probes, unique temporary claims and verified cleanup. Heavy load tests must be explicit, isolated from unrelated production traffic; cheap passive/active health is separate.

Measure actual application reachability, receiver-verified directional goodput, RTT/jitter/loss, resource use/cost and stability, not process or ping alone. Store context (path/version/direction/MTU/workload/sample/time), freshness/confidence and comparison baseline; distinguish unknown/untested/stale from failed. Prefer comparable repeat measurements, alternating order where meaningful. Configurable constrained objectives (balanced, throughput, stability, latency, efficiency, custom), prioritize feasible alternatives and independent failure domains, explain tradeoffs and confidence. Ranking is not activation; automatic selection stays deterministic within admitted policy, not AI dependent.

Use structured diagnostics and operation correlation IDs, useful errors/actions, deduplicated alerts, maintenance and bounded history/rollups. Separate operational metrics from durable audit/receipts; detect telemetry gaps and clock skew (record observation and receipt times separately), configurable retention and cardinality controls, protect secrets, preserve essential outstanding evidence. Web, CLI and MCP return the same meaningful results with filter/pagination/progress; no large log scraping requirement.

## 7. Installation, version negotiation and supply chain

Follow the reuse rules in §3. Separately version Controller, Agent, CLI, engines and data schemas. Negotiate actual protocol and feature support, pin exact tested/downloaded identities and expose incompatible capability clearly; no mandatory lockstep update. Validate upgrade/downgrade/migration compatibility and state backups, canary independently, verify running identity/behavior and safe rollback/roll-forward. Do not rely on inverse database migration being possible; retain a compatible restore path and required receipts. Installed service operation cannot depend on update source.

Reference stable trust: signed/attested exact NODRIX artifacts (Koinon S3; exact implementation and operational trust policy validated before distribution), authenticated trust enrollment, verified version/OS/arch/component manifests and digests before privileged execution. Explicit Stable/Preview channels; never silently use mutable latest. Official, configured trusted mirror and complete offline package acquisition are equivalent ways to obtain verified bytes, not equivalent authority. Mirror has no private signing key. Upstream artifacts verified independently using available authenticated release evidence and explicit trust policy; integrity alone does not prove publisher identity, and not every upstream signs. Respect licenses, notices and distribution rights, prefer qualified official acquisition if redistribution rights unclear. Formal license/notice publication remains separately gated.

Offline bundle must include needed dependencies (or verified offline source), component-specific manifests, trust roots, known-good rollback artifacts and compatible state/recovery path. Retain required rollback artifacts independently of source availability; distinguish deliberate authorized known-good rollback from malicious downgrade. Validate anti-rollback/mix-and-match/freeze and key rotation using standard signing/update mechanisms rather than inventing crypto; exact mechanism, key custody/expiration and offline recovery policy require proof and applicable Owner decision. A totally offline node cannot know new releases or revocations; keep trust and stale-metadata uncertainty explicit, not a silent bypass of verification. Protect staging/cache/backup, reject modified packages and avoid unrequested dependency changes.

## 8. Provider and interface boundaries

Cloudflare and ArvanCloud adapters are optional. Start with DNS-only record lifecycle; qualify provider-specific CDN/proxy/LB, TLS, ports/protocols, plan and credentials against current official APIs and authorized entitlement. An HTTP proxy's supported port is not a general L4 forwarding promise. Preserve provider resource identity, scoped grants, rate/retry budgets and compare/readback/reconciliation after uncertain effects or external edits. Verify authoritative DNS and actual service independently; caches and public sessions may outlive record changes. No live account mutation without scoped approval.

User-facing direction: service-centered Quick Setup with helpful defaults, capability-aware Advanced/Expert choices, clear preview/progress/failure/recovery, accessible responsive UI, EN/FA and RTL/LTR; local CLI/TUI and structured API/MCP have equivalent authorized operations. Detailed visual design, wording and interactions still require Owner approval before implementation. No generic VPN user/billing/shop or workload/panel installation in initial scope.

## 9. Execution and validation sequence

Use minimum meaningful vertical slices. Validate dependencies and critical assumptions before large implementation; record exact source, host, configuration, artifact identity, evidence, and unmet acceptance in the active Issue/PR. Do not create a backlog for every subsystem or repeat the reference investigation unless new evidence changes a decision. Use isolated authorized non-production resources, synthetic application traffic, known baselines, independent console/recovery and scoped cleanup. Any provisioning, privileged networking tests, provider changes or other consequential effects require their applicable scoped authority. No production action follows from architecture approval.

| Stage | Deliverable and acceptance | Change/stop condition |
| --- | --- | --- |
| A — decision validation | Small Go proving consumer and local runtime: compare pinned compatible AChrix + PostgreSQL versus product-local composition/SQLite when credible; measure install/upgrade/restore, auth denial and authorized parity, overhead and deployment cost. Prove shared HTTPS management, reconnect, durable local ownership and independent engine supervision. Test existing compatible prerequisites, missing dependency, unsupported feature and genuinely incompatible version, no unsolicited upgrade/restart. Select one controller store, local journal and wire contract based on results; verify toolchain without upgrading unrelated host. | Simplify or omit Foundation/dependency if unsupported, too costly or unsafe. If a material contract changes, get Owner decision before coupling implementation. No mandatory broad stack provisioning. |
| B — mandatory real slice | Actual two authorized nodes, STL private link + independent Backhaul, stable entry endpoint to synthetic backend; compare direct Backhaul and native forwarding. Establish claims, typed authorized operations and receipts; demonstrate install/adopt/reapply/inspect/remove, actual payload both directions TCP and qualified UDP/families, controller/agent loss/reboot, preserved unrelated services. Add second compatible independent path, test logical peer hypothesis and real interruption/sessions. | If stable private endpoint hypothesis fails, choose measured drain/reconnect or justified listener, not an unproven promise or unnecessary engine rewrite. |
| C — resilience and scale | Direct management loss -> alternate relay -> total partition -> local create/change/remove -> reconnect conflicting queued command and lost ack. Test relay also data node failure, controller old backup/old writer, duplicate node identity, credential rotation offline, skew/reboot, corrupt/full journal, partial peer operation and incompatible versions. Five-peer fan-in/fan-out (representative test, not cap), same-peer parallel instances, mixed roles/engines, overlapping vs disjoint claims, actual sibling traffic and shared dependency removal/failure, contention, MTU/IP families and scoped cleanup. Verify restore, local recovery, offline install/update/rollback without origin or mirror, tampering/stale/mixed packages. | No false success, stale unauthorized effect, duplicate effect, lost critical receipt, unintended host mutation, accidental management lockout, or data-plane teardown merely due to control loss. Report real shared failures and unresolved evidence. |
| D — product expansion | Incremental qualified adapters across target portfolio, authorized DNS/provider test zones, path ranking/diagnostics, consistent interfaces, packaging. Validate engine and provider actual capabilities; UX approval before user-visible implementation. | Unsupported mode explicitly explained; no forced upstream dependency upgrades, no generic CDN/L4 promise, no arbitrary platform restriction. |
| E — release readiness | Independent review of code/behavior and current required checks, verified installation on supported environments, license/notices/SBOM/distribution rights, backup/restore/recovery, staged upgrade/rollback, actual operator acceptance, release/production approval. | No release or deployment claim before gates and installed-host evidence. |

Measure scenario-specific budgets before tests. Proposed lab references (not product caps or proven SLA): at least three comparable directional receiver-verified runs against the identical engine/config baseline; median goodput overhead target <=5% subject to measured variation; eligible warm switch p95 interruption target <=10 s, repeated transitions (e.g. 20). Report detection, switch, verification, reconnect and surviving TCP/UDP behavior separately; cold standby and DNS/entry-node recovery have separate budgets. Measure actual app payload, latency/jitter/loss, CPU/RAM/FD and traffic cost. Record before/after claims, resource snapshots and receipts, preserve protected evidence. No invented universal throughput guarantee. Capacity test small fleet and scale synthetic scheduling/history before considering HA or distributed infrastructure; physical host/shared dependency contention is not absolute isolation failure.

## 10. Remaining implementation decisions and evidence

Direction is settled; do not restart ideation. Exact AChrix modules/controller store, local journal and wire/profile versions, signing/update mechanism, supported hosts and frontend are validation-dependent. Preserve Owner-approved operational flexibility, local authority and requirements throughout. The informal Go tunnel identity, formal AGPL version grant/third-party distribution details, material update trust/recovery policy and specific UX decisions remain to resolve when relevant. Reference source gaps (Paqet Panel unavailable application source), provider live entitlement/behavior, real network/session/throughput/partition/restore/offline installation and Foundation fitness are not established by research. Validate instead of claiming them; address the actual dependency or ask for the material Owner choice at its gate. Future PasarGuard/workload management remains deferred. No implementation, production access or release approval is implied.
