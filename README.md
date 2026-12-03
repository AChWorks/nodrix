# NODRIX

**Unified Network Orchestration** — an AChWorks project.

NODRIX is intended to unify Linux node, tunnel, private link, service, path selection, monitoring, recovery and DNS/CDN management for human and AI operators. Independent engines carry traffic; a coherent management layer coordinates them.

The architecture design is accepted and closed; bounded Stage A proving consumers inform the initial implementation baseline. Stage B has an experimental Controller and node-local Agent implementation under scoped validation; acceptance remains incomplete and no supported production runtime or release is claimed. Exact implementation dependencies and support profiles remain evidence-led. The Owner selected GNU AGPL v3.0 for NODRIX; formal license publication and third-party distribution compliance remain to be finalized before software distribution.

## Project map

- [Project specification](docs/PROJECT-SPEC.md) — canonical product intent, requirements and acceptance.
- [Architecture](docs/ARCHITECTURE.md) — accepted component boundaries, design contracts and execution/validation sequence.
- [Stage A validation](validation/stage-a/README.md) — reproducible decision experiments, not product runtime.
- [Operational management](docs/OPERATIONS.md) — native Web/CLI/API workflow and actual capability boundaries.
- [Local recovery and migration](docs/RECOVERY.md) — experimental operator workflow and recovery boundaries.
- [Stage B validation](validation/stage-b/README.md) — reproducible runtime checks, evidence and unresolved acceptance.
- [Issues](https://github.com/AChWorks/nodrix/issues) — current work, evidence, architecture decisions and acceptance.
- [AChWorks descriptor](achworks.yaml) — discovery metadata.
- [Koinon](https://github.com/AChWorks/koinon) — relevant ecosystem engineering contracts and project intake.

Start with the specification, architecture and active Issue. Follow the recorded authorization and validation sequence; architecture acceptance does not itself authorize production effects or implementation outside the approved scope. Keep code/behavior changes subject to independent review, respect repository mutation scope and obtain Owner approval for user-visible UX and consequential decisions. Related repositories are read-only unless expressly authorized.

Installation instructions will follow a validated implementation. No production deployment or release exists yet.
