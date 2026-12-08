package controller

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestHistoricalCreationCorrection(t *testing.T) {
	oldWriter := protocol.Digest([]byte("old writer"))
	newWriter := protocol.Digest([]byte("new writer"))
	command := func(id string) protocol.Command {
		return protocol.Command{Version: protocol.Version, ID: id, Node: "node-a", Epoch: "epoch", WriterGeneration: oldWriter,
			Actor: "api-client:client", Action: "ensure", Fence: 2,
			Resource: protocol.Resource{Engine: "address", Instance: id, Address: &protocol.LogicalAddress{IP: "192.0.2.10"}}}
	}
	sel := func(c protocol.Command) InspectSelection {
		return InspectSelection{Node: c.Node, Resource: c.Resource.Key(), Source: "central", OperationID: c.ID, Fence: c.Fence,
			Epoch: c.Epoch, WriterGeneration: c.WriterGeneration}
	}
	first, second, third := command("one"), command("two"), command("three")
	oldDependency := sel(first)
	newDependency := oldDependency
	newDependency.WriterGeneration = newWriter
	v := CreationPlanView{
		Plan: CreationPlanRecord{WorkflowID: "workflow", Revision: 1, Epoch: first.Epoch, WriterGeneration: oldWriter, Stages: []CreationPlannedStage{
			{ID: "first", Commands: []protocol.Command{first}},
			{ID: "second", Commands: []protocol.Command{second}, Dependencies: []InspectSelection{oldDependency}},
			{ID: "third", Commands: []protocol.Command{third}, Dependencies: []InspectSelection{sel(second)}},
		}},
		History: CreationWorkflowView{ID: "workflow", Revision: 1, Stages: []CreationStageView{
			{EffectState: "verified", WriterState: "historical", Children: []CreationStageChild{
				{Reference: CreationOperationRef{first.ID, first.Fingerprint()}, Job: &Job{State: "verified", Command: first}},
			}},
		}},
		Progress: CreationPlanProgress{State: "historical"},
	}
	d := CreationCorrectionDraft{WorkflowID: "workflow", ExpectedPlanRevision: 1, ExpectedStageRevision: 1,
		Dependencies: []CreationDependencyChange{{StageID: "second", Before: oldDependency, After: newDependency}}}
	before, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	got, err := compileCreationCorrection(v, d)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Stages) != 2 || got.Stages[0].Commands[0].ID != second.ID || got.Stages[1].Commands[0].ID != third.ID ||
		got.Stages[0].Dependencies[0] != newDependency {
		t.Fatal("historical recovery changed stage membership or explicit dependency")
	}
	planned := sel(second)
	planned.Fence, planned.Epoch, planned.WriterGeneration = 0, "", ""
	if got.Stages[1].Dependencies[0] != planned {
		t.Fatal("unadmitted planned reference not prepared for re-review")
	}
	// No implicit conversion of an admitted resource's old selection.
	d.Dependencies = nil
	unchanged, err := compileCreationCorrection(v, d)
	if err != nil || unchanged.Stages[0].Dependencies[0] != oldDependency {
		t.Fatal("admitted dependency silently rebound", err)
	}
	after, err := json.Marshal(v)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("retained selection changed", err)
	}
	// No replacement of an already verified child.
	d.Operations = []CreationOperationChange{{OperationID: first.ID}}
	if _, err := compileCreationCorrection(v, d); err == nil {
		t.Fatal("verified operation selected for retry")
	}
	d.Operations = nil
	for _, state := range []string{"pending", "uncertain", "history_missing", "partial", "rejected"} {
		t.Run(state, func(t *testing.T) {
			unresolved := v
			unresolved.History.Stages = append([]CreationStageView{}, v.History.Stages...)
			unresolved.History.Stages[0].EffectState = state
			if _, err := compileCreationCorrection(unresolved, d); err == nil {
				t.Fatal("unsettled historical frontier admitted")
			}
		})
	}
	complete := v
	complete.Plan.Stages = complete.Plan.Stages[:1]
	if _, err := compileCreationCorrection(complete, d); err == nil {
		t.Fatal("completed historical plan recreated")
	}
}
