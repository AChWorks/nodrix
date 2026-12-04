package engine

import (
	"testing"
)

func TestBackhaulRepairCondition(t *testing.T) {
	pid := 0
	owned := Observation{Present: true, Owned: true}
	stopped := BackhaulRuntimeReading{ConfigurationState: "verified", UnitActiveState: "inactive", MainPID: &pid, ProcessState: "no_main_pid"}
	for _, tc := range []struct {
		name   string
		change func(*Observation, *BackhaulRuntimeReading)
		allow  bool
	}{
		{"owned stopped", func(*Observation, *BackhaulRuntimeReading) {}, true},
		{"owned failed", func(_ *Observation, r *BackhaulRuntimeReading) { r.UnitActiveState = "failed" }, true},
		{"already exact", func(o *Observation, r *BackhaulRuntimeReading) { o.Exact = true; r.UnitActiveState = "active" }, true},
		{"absent", func(o *Observation, _ *BackhaulRuntimeReading) { o.Present = false }, false},
		{"foreign", func(o *Observation, _ *BackhaulRuntimeReading) { o.Owned = false }, false},
		{"config missing", func(_ *Observation, r *BackhaulRuntimeReading) { r.ConfigurationState = "absent" }, false},
		{"removing", func(_ *Observation, r *BackhaulRuntimeReading) { r.ConfigurationState = "removing" }, false},
		{"transitional", func(_ *Observation, r *BackhaulRuntimeReading) { r.UnitActiveState = "activating" }, false},
		{"active partial", func(_ *Observation, r *BackhaulRuntimeReading) { r.UnitActiveState = "active" }, false},
		{"unknown pid", func(_ *Observation, r *BackhaulRuntimeReading) { r.MainPID = nil }, false},
		{"other process", func(_ *Observation, r *BackhaulRuntimeReading) { p := 123; r.MainPID = &p }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, r := owned, stopped
			tc.change(&o, &r)
			if err := backhaulRepairCondition(o, r); (err == nil) != tc.allow {
				t.Fatal(o, r, err)
			}
		})
	}
}
