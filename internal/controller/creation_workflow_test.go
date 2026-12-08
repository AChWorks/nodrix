package controller

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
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

// Optional readback of the actual native PostgreSQL archive restored into
// a distinct private DB after the prepared_creation_batch integration.
func TestNativeCreationWorkflowRestore(t *testing.T) {
	source, dest := os.Getenv("NODRIX_TEST_PG_DSN"), os.Getenv("NODRIX_TEST_CREATION_RESTORE_DSN")
	if dest == "" {
		t.Skip("requires private creation-workflow native dump/restore")
	}
	a, err := pgx.ParseConfig(source)
	if err != nil || !strings.HasPrefix(a.Database, "nodrix_stage_b_test") || !filepath.IsAbs(a.Host) || a.Password != "" {
		t.Fatal("select private source fixture")
	}
	b, err := pgx.ParseConfig(dest)
	if err != nil || b.Database != "nodrix_stage_b_test_creation_restore" || a.Database == b.Database ||
		b.Host != a.Host || b.Port != a.Port || b.User != a.User || b.Password != "" {
		t.Fatal("select distinct private restore fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	original, err := Open(ctx, source, "epoch-a")
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	restored, err := Open(ctx, dest, "epoch-a")
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	for _, tc := range []struct {
		id     string
		states []string
	}{
		{"prepared-durable-direct", []string{"verified"}},
		{"prepared-durable-creation", []string{"verified", "verified"}},
		{"prepared-durable-shared", []string{"verified"}},
		{"prepared-durable-corrected", []string{"partial", "verified"}},
		{"prepared-durable-history-loss", []string{"history_missing"}},
	} {
		want, err := original.ReadCreationWorkflow(ctx, tc.id)
		if err != nil {
			t.Fatal(err)
		}
		got, err := restored.ReadCreationWorkflow(ctx, tc.id)
		if err != nil || !reflect.DeepEqual(want, got) || got.Revision != int64(len(tc.states)) {
			t.Fatalf("restore differs for %s: %v", tc.id, err)
		}
		for i, state := range tc.states {
			if got.Stages[i].EffectState != state {
				t.Fatalf("restore %s stage %d", tc.id, i)
			}
		}
	}
	for _, tc := range []struct {
		id          string
		state       string
		plan, stage int64
	}{
		{"reviewed-creation-direct", "complete", 1, 1},
		{"reviewed-creation-composed", "complete", 1, 2},
		{"reviewed-creation-shared", "complete", 1, 1},
		{"reviewed-creation-stale", "complete", 2, 2},
		{"reviewed-creation-corrected", "complete", 2, 3},
		{"reviewed-creation-missing-job", "history_missing", 1, 1},
		{"owner-direct", "complete", 1, 1},
		{"owner-composed", "complete", 1, 2},
		{"owner-shared", "complete", 1, 1},
		{"owner-blocked", "complete", 2, 2},
		{"owner-independent", "complete", 1, 2},
		{"owner-unproven", "ready", 1, 1},
	} {
		want, err := original.ReadCreationPlan(ctx, tc.id)
		if err != nil {
			t.Fatal("source reviewed plan readback", tc.id, err)
		}
		got, err := restored.ReadCreationPlan(ctx, tc.id)
		if err != nil || !reflect.DeepEqual(want, got) || got.Progress.State != tc.state ||
			got.Progress.PlanRevision != tc.plan || got.Progress.StageRevision != tc.stage {
			t.Fatal("restored plan, revision, or receipt differs", tc.id, err)
		}
	}
	usage, err := restored.InspectStorage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, r := range usage.Relations {
		if (r.Table == "creation_workflow_stages" || r.Table == "creation_workflow_plans") && r.Category == storageOperational && r.TotalBytes != nil && *r.TotalBytes > 0 {
			found[r.Table] = true
		}
	}
	if len(found) != 2 {
		t.Fatal("workflow storage attribution missing")
	}
	t.Log("CREATION_WORKFLOW_NATIVE_DUMP_RESTORE_PASS")
	t.Log("REVIEWED_CREATION_PLAN_NATIVE_DUMP_RESTORE_PASS")
	t.Log("OWNER_CREATION_RUNTIME_NATIVE_DUMP_RESTORE_PASS")
}
