# Development validation

Use Go as specified by the root `go.mod` and the existing Python 3 standard
library. Run from a clean or intentionally edited checkout of this repository.
Use an unprivileged, isolated development workspace; real native, browser and
database qualification uses the separately documented test environments.

## Select affected checks

```sh
# Compare the current checkout (including tracked edits and untracked files)
# with its integration base. Fetch the target first when freshness matters.
base=$(git merge-base HEAD origin/main)
python3 -B validation/check.py --base "$base"
python3 -B validation/check.py --base "$base" --run
```

For an integrated commit, specify the intended prior revision explicitly.
The first command only plans checks. The second runs them and performs
basic diff, simple local Markdown inline-link/heading and Python/shell syntax checks; JavaScript syntax uses Node when
available. Read any manual items: the selector does not certify an
installed feature or authorize native effects. It never runs a real-host
qualification suite automatically.

| Actual change | Appropriate ordinary validation |
| --- | --- |
| Documentation or project metadata | Diff and affected links/schema; no Go discovery, build or functional tests |
| Go implementation or embedded runtime input | Affected package and reverse transitive import consumers, including test imports |
| Go test-only input | Its owning package |
| Root module dependencies or unknown configuration | Conservative full root regression and packaging tests; inspect actual consumers |
| Release Python tooling | Packaging unit tests; exact source/distribution verification when affected |
| Validation fixture | Fixture-specific local tests when available; relevant documented opt-in checks only |
| Validation selector | Its own selection tests |

The standard-library Go comparator proves ordinary comment/format-only
changes by comparing parsed source tokens. For the known bilingual panel
catalogs it can also prove edits to existing literal display values,
without masking keys, types or other expressions. Such catalog edits run
focused presentation/catalog tests. New/deleted sources, compiler/build
directives, non-prose comments, unexpected structures and unclassified
template/label edits keep ordinary validation. Mixed changes combine the
affected checks; the classifier is not a proof of arbitrary behavior.
Changes to the selector/comparator itself retain ordinary checks for any
accompanying source changes rather than using new logic to narrow them.
The planner never runs the Go comparator for documentation-only work.
No hosted workflow currently auto-runs these checks.

Run the full race regression once where warranted; explicit `go vet` is
followed by `go test -race -vet=off -count=1` rather than repeating vet
and a second non-race test pass. Verify module contents for changed
dependency inputs or release qualification. Reuse exact unaffected
evidence; do not treat skips as passes.

## Managed native directory access

On the isolated AI Test Server (Linux with running systemd and existing
non-root daemon, www-data and nobody accounts), build the candidate test
binary as the development user, then execute this specific opt-in test
with authorized root access:

```sh
go test -c ./cmd/nodrix -o /absolute/isolated/nodrix-access.test
NODRIX_TEST_MANAGED_ENGINE_ACCESS=1 /absolute/isolated/nodrix-access.test \
  -test.run '^TestManagedNativeAccessSystemd$' -test.v -test.count=1
```

The test uses unique temporary directories under /opt and transient units
with non-root identities. It exercises fresh, legacy and reused directory
access, separate service groups, preserved configuration and private
credentials. It does not qualify actual engine traffic or an installed
Agent upgrade. Do not run it on production nodes.

## Further qualification

- [Stage B](stage-b/README.md): opt-in component, PostgreSQL, browser,
  installed-runtime and native fixture procedures. Select actual consumers
  and distinguish local test evidence from real installed acceptance.
- [Stage A](stage-a/README.md): historical reproduction, not an ongoing gate.
- [R1 #69](https://github.com/AChWorks/nodrix/issues/69): current delivery
  requirements and evidence. [Roadmap](../docs/ROADMAP.md) owns release scope.
