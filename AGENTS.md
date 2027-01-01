# NODRIX development entrypoint

- [README](README.md): user-facing setup, supported Preview and navigation.
- [Project specification](docs/PROJECT-SPEC.md): approved durable requirements.
- [Architecture](docs/ARCHITECTURE.md): domain, ownership and implementation contracts.
- [Approved panel reference](docs/PROJECT-SPEC.md#approved-panel-reference) and
  [view mapping](validation/stage-b/view-coverage.md) for interface work.
  Verify the private file digest before comparison. Keep it outside Git.
  Follow the [R1 delivery order](docs/ROADMAP.md#r1-delivery-order--finish-operator-outcomes).
- [Roadmap](docs/ROADMAP.md): release scope and order.
- [Program #1](https://github.com/AChWorks/nodrix/issues/1) and
  [R1 #69](https://github.com/AChWorks/nodrix/issues/69): live execution,
  decisions and qualification. Git/PRs, checks and releases own exact evidence.
- [Operations](docs/OPERATIONS.md) and [Recovery](docs/RECOVERY.md): runbooks,
  implemented coverage and failure/recovery contracts.
- [Validation](validation/README.md): change-impact commands and opt-in fixtures.

Start with the affected owning package and current work item, not the
entire documentation corpus. Runtime code lives in `cmd/nodrix` and
`internal`; native service templates and release tooling in `packaging`;
test fixtures in `validation`. Use the root Go module and existing Python
standard-library tooling; avoid unrelated environment or dependency setup.
The selector plans ordinary local checks, not installed acceptance.

Follow the Owner gates and review rules in the specification/roadmap.
Do not alter upstream engine implementations, expand product restrictions
or change user-visible behavior without the applicable Owner decision.
Keep test resources isolated; preserve unique evidence and required data,
and clean only disposable task-owned resources. Record current work at
its natural GitHub owner rather than in this file.
