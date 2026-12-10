# NODRIX

**Unified Network Orchestration** — an AChWorks project.

NODRIX is intended to unify Linux node, tunnel, private link, service, path selection, monitoring, recovery and DNS/CDN management for human and AI operators. Independent engines carry traffic; a coherent management layer coordinates them.

The architecture baseline is accepted and implementation is under scoped qualification. The [five-release roadmap](docs/ROADMAP.md) defines cumulative stable operator outcomes; the current target is R1 Network Manager, not the entire future portfolio. Existing Controller/Agent, native engine, monitoring and recovery slices remain experimental until their applicable installed/release gates pass. No supported production runtime or Stable release is claimed. The [public Preview releases](https://github.com/AChWorks/nodrix/releases) are experimental and intended for isolated evaluation.

## Project map

- [Project specification](docs/PROJECT-SPEC.md) — canonical product intent, requirements and acceptance.
- [Stable release roadmap](docs/ROADMAP.md) — five cumulative releases, scope, dependencies and stable acceptance.
- [Architecture](docs/ARCHITECTURE.md) — accepted component boundaries, extensibility and validation contracts.
- [Stage A validation](validation/stage-a/README.md) — reproducible decision experiments, not product runtime.
- [Operational management](docs/OPERATIONS.md) — native Web/CLI/API workflow and actual capability boundaries.
- [Local recovery and migration](docs/RECOVERY.md) — experimental operator workflow and recovery boundaries.
- [Stage B validation](validation/stage-b/README.md) — reproducible runtime checks, evidence and unresolved acceptance.
- [Program #1](https://github.com/AChWorks/nodrix/issues/1) and [milestones](https://github.com/AChWorks/nodrix/milestones) — program scope; [R1 #69](https://github.com/AChWorks/nodrix/issues/69) — live delivery checklist and candidate; [Recovery #28](https://github.com/AChWorks/nodrix/issues/28) — recovery-specific acceptance. PRs and checks own exact implementation and validation evidence.
- [AChWorks descriptor](achworks.yaml) — discovery metadata.
- [Koinon](https://github.com/AChWorks/koinon) — relevant ecosystem engineering contracts and project intake.

Start with the roadmap, specification, architecture and active release work from Program #1. Follow the recorded authorization and validation gates; architecture acceptance does not itself authorize production effects or implementation outside the approved scope. Keep code/behavior changes subject to independent review, respect repository mutation scope and obtain Owner approval for user-visible UX and consequential decisions. Related repositories are read-only unless expressly authorized.

The local console is available as `nodrix tui` or `nodrix install` ([scope and usage](docs/OPERATIONS.md#local-interactive-console)). For an isolated evaluation of the fresh Controller, use the [local host setup command](docs/OPERATIONS.md#fresh-controller-host-setup), or follow the [installation walkthrough](docs/OPERATIONS.md#private-evaluation-installation-walkthrough) and [local installation/activation contracts](docs/OPERATIONS.md#local-deployment-preparation-and-activation-r1-development-contract), then the [Add node workflow](docs/OPERATIONS.md#controller-panel-add-node) or [manual enrollment](docs/OPERATIONS.md#manual-enrollment-of-a-new-or-existing-local-only-agent). The [release-bound local setup launchers](docs/OPERATIONS.md#release-bound-controller-launcher) use the selected exact verified executable from an adjacent file, an explicitly selected local file or an accepted HTTPS source. Native host setup owns PostgreSQL, service account, identity, panel preparation and activation. The [local Agent host installation](docs/OPERATIONS.md#local-agent-host-installation) composes the same native installation and activation for an already prepared Agent configuration. The independent short Agent install/join workflow and ordinary managed-engine onboarding remain R1 implementation work. Preview evaluation uses the documented prepared-configuration path and does not establish Stable readiness. See [active R1 acceptance](https://github.com/AChWorks/nodrix/issues/69) for installation/onboarding completion and verified operator scope. Use the [native operational log guidance](docs/OPERATIONS.md#operational-logs-and-native-retention) for diagnosis. Review the [actual coverage boundary](docs/OPERATIONS.md#actual-coverage-boundary) and active R1 acceptance before evaluation. Use a selected Preview release and its matching source, checksums and notices; do not treat it as a production distribution.

## License

NODRIX-owned software is licensed under the [GNU Affero General Public License, version 3 only](LICENSE) (SPDX: `AGPL-3.0-only`). Third-party components retain their respective licenses. Distribution notices, corresponding-source obligations and independently acquired engine distribution rights remain part of the release gate in the [roadmap](docs/ROADMAP.md#7-common-stable-release-gate-every-release).
