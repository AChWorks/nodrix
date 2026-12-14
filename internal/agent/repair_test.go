package agent

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Deliberate fault injection in the native adapter boundary; not a
// claim of installed process or data-plane recovery.
type repairFixture struct {
	exists, running, foreign, failAfter bool
	ensures, starts                     int
}

// Only expose the fixture's implemented capabilities. Embedding the native
// adapter would also expose native creation methods with no configured runtime.
func (a *repairFixture) Claims(v protocol.Resource) []string {
	return (engine.Backhaul{}).Claims(v)
}

func (a *repairFixture) Inspect(context.Context, protocol.Resource) (engine.Observation, error) {
	return engine.Observation{Present: a.exists, Exact: !a.exists || a.running && !a.foreign, Owned: a.exists && !a.foreign, Detail: "repair fixture"}, nil
}
func (a *repairFixture) Ensure(context.Context, protocol.Resource) error {
	a.ensures++
	a.exists, a.running = true, true
	return nil
}
func (a *repairFixture) Remove(context.Context, protocol.Resource) error {
	a.exists, a.running = false, false
	return nil
}
func (a *repairFixture) Repair(context.Context, protocol.Resource) error {
	if !a.exists || a.foreign {
		return engine.NoEffect(engine.ErrForeign)
	}
	if a.running {
		return nil
	}
	a.running = true
	a.starts++
	if a.failAfter {
		return errors.New("repair effect acknowledgment lost")
	}
	return nil
}
func (a *repairFixture) ObserveBackhaulRuntime(context.Context, protocol.Resource) (engine.BackhaulRuntimeReading, error) {
	pid := 0
	r := engine.BackhaulRuntimeReading{Role: protocol.BackhaulClient, ConfigurationState: "verified", UnitActiveState: "inactive", UnitFileState: "enabled", ProcessState: "no_main_pid", MainPID: &pid}
	if !a.exists {
		r.ConfigurationState = "absent"
	}
	if a.running {
		pid = 123
		r.UnitActiveState = "active"
		r.ProcessState = "verified"
	}
	return r, nil
}
func repairSpec() protocol.Resource {
	return protocol.Resource{Engine: "backhaul", Instance: "owned-repair", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: "127.0.0.1:19001", Credential: "fixture"}}
}
func repairToken(t *testing.T, ctx context.Context, j *Journal, v protocol.Resource) string {
	t.Helper()
	status, err := j.Status(ctx, v.Key())
	token, _ := status["repair_revision"].(string)
	if err != nil || !protocol.ValidDigest(token) {
		t.Fatal("missing managed repair token", status, err)
	}
	return token
}
func TestRepairJournalExactOwnershipLifecycle(t *testing.T) {
	ctx := context.Background()
	a := &repairFixture{}
	v := repairSpec()
	path := filepath.Join(t.TempDir(), "journal.db")
	open := func() *Journal {
		t.Helper()
		j, err := Open(ctx, path, "node-a", "epoch-a", engine.Registry{"backhaul": a})
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	j := open()
	defer func() { j.Close() }()
	repair := func(id, revision string, fence int64) protocol.Command {
		c := cmd(id, "repair", v, fence)
		c.RepairRevision = revision
		return c
	}
	execute(t, j, repair("unowned", protocol.Digest([]byte("unknown")), 0), "remote", "rejected")
	execute(t, j, cmd("create", "ensure", v, 0), "remote", "verified")
	rev := repairToken(t, ctx, j, v)
	a.running = false
	o, err := j.ObserveManagedBackhaul(ctx, v)
	if err != nil || o.RepairRevision != rev {
		t.Fatal("observation token", o, err)
	}
	execute(t, j, repair("wrong-revision", protocol.Digest([]byte("wrong")), 0), "remote", "rejected")
	a.foreign = true
	execute(t, j, repair("foreign", rev, 0), "remote", "rejected")
	a.foreign = false
	a.exists = false
	execute(t, j, repair("native-absent", rev, 0), "remote", "rejected")
	a.exists = true
	first := repair("first", rev, 0)
	r := execute(t, j, first, "remote", "verified")
	if r.Observed != "present" || a.starts != 1 || a.ensures != 1 {
		t.Fatal("repair did not reuse existing configuration", r, a.starts, a.ensures)
	}
	if again := execute(t, j, first, "remote", "verified"); !again.Equal(r) || a.starts != 1 {
		t.Fatal("repair repeated effect")
	}
	execute(t, j, repair("already-ready", rev, 0), "remote", "verified")
	if a.starts != 1 || repairToken(t, ctx, j, v) != rev {
		t.Fatal("healthy service restarted or intent changed")
	}
	execute(t, j, cmd("remove", "remove", v, 0), "remote", "verified")
	execute(t, j, repair("after-remove", rev, 0), "remote", "rejected")
	execute(t, j, cmd("recreate", "ensure", v, 0), "remote", "verified")
	newRev := repairToken(t, ctx, j, v)
	if rev == newRev {
		t.Fatal("same-spec recreated resource reused revision")
	}
	a.running = false
	execute(t, j, repair("after-recreate", rev, 0), "remote", "rejected")
	if a.starts != 1 {
		t.Fatal("stale repair invoked adapter")
	}
	a.failAfter = true
	lost := repair("lost", newRev, 0)
	execute(t, j, lost, "remote", "uncertain")
	execute(t, j, repair("pending", newRev, 0), "remote", "rejected")
	j.Close()
	j = open()
	execute(t, j, lost, "remote", "uncertain")
	if a.starts != 2 {
		t.Fatal("uncertain repair replayed")
	}
	execute(t, j, cmd("reconcile-repair", "reconcile", v, 0), "local", "verified")
	execute(t, j, lost, "remote", "verified")
	if a.starts != 2 {
		t.Fatal("reconciliation executed repair")
	}
	old := repairToken(t, ctx, j, v)
	execute(t, j, cmd("local-take", "takeover", v, 0), "local", "verified")
	a.running = false
	if r := execute(t, j, repair("local-stale", old, 1), "local", "rejected"); !strings.Contains(r.Detail, "revision") {
		t.Fatal(r)
	}
	newLocal := repairToken(t, ctx, j, v)
	a.failAfter = false
	execute(t, j, repair("local-repair", newLocal, 1), "local", "verified")
	if a.starts != 3 {
		t.Fatal("local repair not executed")
	}
	t.Log("REPAIR_JOURNAL_LIFECYCLE_PASS exact ownership, same-spec recreation, replay, uncertain readback and local authority")
}

// Exercise the exact production lookup on a previously populated journal
// that has not yet acquired the additive index. No timing threshold is a
// product limit; check the actual SQLite access path, not wall-clock noise.
func TestRepairRevisionIndexedExistingJournal(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "journal.db")
	a := &repairFixture{}
	open := func() *Journal {
		t.Helper()
		j, err := Open(ctx, path, "node-a", "epoch-a", engine.Registry{"backhaul": a})
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	j := open()
	defer func() { j.Close() }()
	v := repairSpec()
	execute(t, j, cmd("create", "ensure", v, 0), "remote", "verified")
	revision := repairToken(t, ctx, j, v)
	// Simulate an earlier compatible journal, preserving the actual
	// ownership row and history while removing only the new index.
	if _, err := j.db.ExecContext(ctx, "DROP INDEX operations_ownership_revision_v6"); err != nil {
		t.Fatal(err)
	}
	other := v
	other.Instance = "other-resource"
	c := cmd("other-history", "ensure", other, 0)
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	// Restore the predecessor's actual index predicate to exercise replacement.
	if _, err := j.db.ExecContext(ctx, `CREATE INDEX operations_ownership_revision_v5 ON operations(
 (json_extract(CAST(command AS TEXT),'$.resource.engine') || ':' || json_extract(CAST(command AS TEXT),'$.resource.instance')), seq DESC)
 WHERE state='verified' AND json_valid(CAST(command AS TEXT))
 AND json_extract(CAST(command AS TEXT),'$.action') IN ('ensure','adopt','remove','takeover','release','reconcile','route_switch','engine_migrate','certificate_apply','stl_tune','start','stop','restart','detach')`); err != nil {
		t.Fatal(err)
	}
	// Synthetic unrelated history for query-planner coverage, not
	// executed native effects or a fleet capacity claim.
	if _, err = j.db.ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<4096)
 INSERT INTO operations(id,source,fingerprint,command,state,sent)
 SELECT 'remote:other-'||i,'remote',?,json_set(CAST(? AS TEXT),'$.id','other-'||i),'verified',1 FROM n`, c.Fingerprint(), raw); err != nil {
		t.Fatal(err)
	}
	j.Close()
	j = open()
	if got := repairToken(t, ctx, j, v); got != revision {
		t.Fatal("index upgrade changed existing incarnation", got, revision)
	}
	rows, err := j.db.QueryContext(ctx, "EXPLAIN QUERY PLAN "+repairRevisionSQL, v.Key())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err = rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(plan, "; ")
	if !strings.Contains(joined, "SEARCH operations USING INDEX operations_ownership_revision_v6") || strings.Contains(joined, "USE TEMP B-TREE") {
		t.Fatal("repair lookup no longer uses scoped index", joined)
	}
	t.Logf("REPAIR_INDEX_EXISTING_JOURNAL_PASS unrelated_rows=4096 plan=%s", joined)
}
