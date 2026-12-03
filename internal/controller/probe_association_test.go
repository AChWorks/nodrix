package controller

import (
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestProbeCompositionContracts(t *testing.T) {
	d := protocol.ProbeDependency{Node: "a", Epoch: "epoch", Resource: "route:forward", Fence: 2, SpecSHA256: protocol.Digest([]byte("f"))}
	e := d
	e.Node = "b"
	e.Resource = "route:reverse"
	spec := protocol.NativeProbeSpec{ID: "p", Kind: "tcp", Layer: "endpoint", Address: "192.0.2.10", Port: 443, Dependency: &d, Dependencies: []protocol.ProbeDependency{e}}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	cloned := spec.Clone()
	cloned.Dependencies[0].Fence++
	if spec.Dependencies[0] != e || cloned.Revision() == spec.Revision() {
		t.Fatal("alias or unchanged revision")
	}
	cloned = spec.Clone()
	cloned.Dependencies = append(cloned.Dependencies, d)
	if cloned.Validate() == nil {
		t.Fatal("duplicate component accepted")
	}
	scope := ProbeAssociationScope{Dependencies: []protocol.ProbeDependency{d, e}}
	if m := scope.Match(spec); m.State != "declared_exact" || m.Matched != 2 {
		t.Fatal(m)
	}
	scope.Path = &protocol.ProbeObjectRef{ID: "path", Revision: "1"}
	if m := scope.Match(spec); m.State != "declared_partial" || m.PathMatch != "not_declared" {
		t.Fatal(m)
	}
	spec.PathRef = &protocol.ProbeObjectRef{ID: "path", Revision: "2"}
	if m := scope.Match(spec); m.State != "declared_partial" || m.PathMatch != "different_revision" {
		t.Fatal(m)
	}
}
func TestProbeRecordSelectionAfterReturn(t *testing.T) {
	d := protocol.ProbeDefinition{Spec: protocol.NativeProbeSpec{ID: "p", Kind: "tcp", Layer: "endpoint", Address: "192.0.2.10", Port: 443}, Interval: "1m"}
	c := d.Clone()
	c.Interval = "2m"
	row := ProbeDefinitionRow{Fence: 2, Returned: &ProbeIntent{Definition: d, Revision: "returned", Fence: 2, Present: true}, Desired: &ProbeIntent{Definition: c, Revision: "central", Fence: 2, Present: true}}
	if row.SelectedRevision() != "central" || row.SelectedDefinition().Interval != "2m" || row.PreviousRevision() != "central" {
		t.Fatal("stale return won over current central revision")
	}
	row.Desired.Present = false
	if row.SelectedDefinition() != nil || row.SelectedRevision() != "" || row.PreviousRevision() != "central" {
		t.Fatal("retired central record resurrected")
	}
	row.Desired.Fence = 1
	if row.SelectedRevision() != "returned" {
		t.Fatal("old central record won over current return")
	}
	row.LocalAuthority = true
	if row.SelectedDefinition() != nil || row.PreviousRevision() != "" {
		t.Fatal("stale management state promoted during local authority")
	}
}
