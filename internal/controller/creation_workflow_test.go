package controller

import (
	"encoding/json"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestCreationStageRecordAndEffectProjection(t *testing.T) {
	c := protocol.Command{Version: protocol.Version, ID: "operation-one", Node: "node-one", Epoch: "epoch", Actor: "owner", Action: "ensure",
		Resource: protocol.Resource{Engine: "address", Instance: "local", Address: &protocol.LogicalAddress{IP: "192.0.2.10"}}}
	s := &Store{epoch: "epoch"}
	p := CreationStageSubmission{WorkflowID: "workflow", StageID: "connectivity", Commands: []protocol.Command{c, c}}
	r, commands, err := s.prepareCreationStage(p, "owner")
	if err != nil || len(commands) != 1 || len(r.Operations) != 1 {
		t.Fatal("exact duplicate membership", err)
	}
	raw, fp, err := r.encoded()
	if err != nil {
		t.Fatal(err)
	}
	// Native PostgreSQL jsonb can reorder object keys. The digest binds
	// the typed canonical record, not the database's whitespace/order.
	var doc map[string]any
	if err = json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	reordered, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = decodeCreationStage(reordered, fp, r.WorkflowID, r.Revision); err != nil {
		t.Fatal(err)
	}
	if _, err = decodeCreationStage(raw, protocol.Digest([]byte("other")), r.WorkflowID, r.Revision); err == nil {
		t.Fatal("changed membership fingerprint accepted")
	}
	if _, err = decodeCreationStage(raw, fp, r.WorkflowID, r.Revision+1); err == nil {
		t.Fatal("changed revision accepted")
	}
	p.Commands[1].Action = "inspect"
	if _, _, err = s.prepareCreationStage(p, "owner"); err == nil {
		t.Fatal("conflicting duplicate job accepted")
	}
	for _, tc := range []struct {
		states []string
		want   string
	}{
		{[]string{"verified", "verified"}, "verified"},
		{[]string{"verified", "rejected"}, "partial"},
		{[]string{"verified", "uncertain"}, "uncertain"},
		{[]string{"verified", "queued"}, "pending"},
		{[]string{"verified", "missing"}, "history_missing"},
		{[]string{"rejected", "rejected"}, "rejected"},
	} {
		var children []CreationStageChild
		for _, state := range tc.states {
			var child CreationStageChild
			if state != "missing" {
				child.Job = &Job{State: state}
			}
			children = append(children, child)
		}
		if got := creationEffectState(children); got != tc.want {
			t.Fatalf("%v: got %s want %s", tc.states, got, tc.want)
		}
	}
}
