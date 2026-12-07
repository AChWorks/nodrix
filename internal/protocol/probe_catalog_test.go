package protocol

import "testing"

func TestProbeCatalogFRPCodecCoverage(t *testing.T) {
	legacy := &ProbeDefinition{Spec: NativeProbeSpec{Dependency: &ProbeDependency{Resource: "backhaul:legacy"}}}
	for _, additional := range []bool{false, true} {
		for _, projection := range []string{"managed", "local", "effective"} {
			t.Run(projection+map[bool]string{false: "-singular", true: "-additional"}[additional], func(t *testing.T) {
				d := legacy.Clone()
				dep := ProbeDependency{Resource: "frp:example"}
				if additional {
					d.Spec.Dependencies = []ProbeDependency{dep}
				} else {
					d.Spec.Dependency = &dep
				}
				c := ProbeCatalog{Definitions: []ProbeConfiguration{{Managed: legacy, Local: legacy, Effective: legacy}}}
				if c.UsesFRPDependencies() {
					t.Fatal("legacy dependency requires FRP codec")
				}
				switch projection {
				case "managed":
					c.Definitions[0].Managed = &d
				case "local":
					c.Definitions[0].Local = &d
				case "effective":
					c.Definitions[0].Effective = &d
				}
				before := c.Digest()
				if !c.UsesFRPDependencies() || c.Digest() != before {
					t.Fatal("missing capability or mutated exact catalog")
				}
			})
		}
	}
	if (ProbeCatalog{Definitions: []ProbeConfiguration{{}}}).UsesFRPDependencies() {
		t.Fatal("empty projections require FRP codec")
	}
}
