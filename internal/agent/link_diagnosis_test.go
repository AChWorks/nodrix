package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type diagnosisEngine struct {
	*fakeEngine
	calls   int
	started chan struct{}
	resume  chan struct{}
}

func (a *diagnosisEngine) DiagnoseLink(ctx context.Context, v protocol.Resource) (*protocol.NativeLinkDiagnosis, error) {
	a.calls++
	if a.started != nil {
		close(a.started)
		select {
		case <-a.resume:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	var quality protocol.LinkQualityDiagnosis
	_ = json.Unmarshal([]byte(`{"status":"measured","probe_calls":5,"packets_sent":5,"packets_received":5,"packet_loss_pct":0,"reachable":true}`), &quality)
	return &protocol.NativeLinkDiagnosis{Source: "stl_link_diagnose_v1", LinkID: v.Instance, Backend: v.Link.Backend, Interface: "fixture", IfIndex: 1, ArtifactSHA256: protocol.Digest([]byte("artifact")), ReportSHA256: protocol.Digest([]byte("report")), Quality: &quality}, nil
}

func TestLinkDiagnosisJournalLifecycle(t *testing.T) {
	a := &diagnosisEngine{fakeEngine: &fakeEngine{state: map[string]bool{}}}
	path := filepath.Join(t.TempDir(), "journal.db")
	j := open(t, path, a)
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	execute(t, j, cmd("unmanaged", "measure", v, 0), "remote", "rejected")
	execute(t, j, cmd("ensure", "ensure", v, 0), "remote", "verified")
	c := cmd("measure", "measure", v, 0)
	r := execute(t, j, c, "remote", "verified")
	if r.LinkDiagnosis == nil || r.LinkDiagnosis.Outcome != "partial" || r.Observed != "" || a.calls != 1 || a.count != 1 {
		t.Fatalf("unexpected receipt %+v", r)
	}
	if got := execute(t, j, c, "remote", "verified"); !got.Equal(r) || a.calls != 1 {
		t.Fatal("replayed native diagnosis")
	}
	bad := r
	bad.LinkDiagnosis = nil
	if bad.ValidateFor(c, "remote") == nil {
		t.Fatal("missing typed result accepted")
	}
	bad = r
	copyAttempt := *r.LinkDiagnosis
	copyAttempt.SpecSHA256 = protocol.Digest([]byte("different"))
	bad.LinkDiagnosis = &copyAttempt
	if bad.ValidateFor(c, "remote") == nil || bad.Equal(r) {
		t.Fatal("different revision accepted")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := j.Execute(canceled, cmd("cancel-before", "measure", v, 0), "remote", nil)
	if err != nil || got.State != "rejected" || a.calls != 1 {
		t.Fatalf("canceled admission: %+v %v", got, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	a.started = make(chan struct{})
	a.resume = make(chan struct{})
	done := make(chan protocol.Receipt, 1)
	go func() { r, _ := j.Execute(ctx, cmd("inflight", "measure", v, 0), "remote", nil); done <- r }()
	select {
	case <-a.started:
	case <-ctx.Done():
		t.Fatal("native diagnosis not started")
	}
	execute(t, j, cmd("remove", "remove", v, 0), "remote", "verified")
	close(a.resume)
	select {
	case got := <-done:
		if got.LinkDiagnosis == nil || got.LinkDiagnosis.Outcome != "unavailable" || got.LinkDiagnosis.Reading != nil {
			t.Fatalf("stale acquisition %+v", got)
		}
	case <-ctx.Done():
		t.Fatal("native acquisition blocked")
	}
	a.started = nil
	execute(t, j, cmd("restore", "ensure", v, 0), "remote", "verified")
	a.started = make(chan struct{})
	a.resume = make(chan struct{})
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	go func() { r, _ := j.Execute(ctx2, cmd("cancel-during", "measure", v, 0), "remote", nil); done <- r }()
	select {
	case <-a.started:
	case <-ctx.Done():
		t.Fatal("native diagnosis not started")
	}
	cancel2()
	select {
	case got := <-done:
		if got.LinkDiagnosis == nil || got.LinkDiagnosis.Outcome != "canceled" {
			t.Fatalf("cancel outcome %+v", got)
		}
	case <-ctx.Done():
		t.Fatal("cancel blocked")
	}
	a.started = nil
	interrupted := cmd("interrupted", "measure", v, 0)
	_, target, err := j.admitMeasurement(context.Background(), interrupted, "remote", nil, false)
	if err != nil || target == nil {
		t.Fatalf("admission %v", err)
	}
	j.Close()
	j = open(t, path, a)
	defer j.Close()
	if got := execute(t, j, c, "remote", "verified"); !got.Equal(r) {
		t.Fatal("reopen altered completed receipt")
	}
	if got := execute(t, j, interrupted, "remote", "uncertain"); got.LinkDiagnosis != nil {
		t.Fatal("invented interrupted reading")
	}
	execute(t, j, cmd("stale", "measure", v, 1), "remote", "rejected")
}

func TestNativeLinkDiagnosisDurable(t *testing.T) {
	if os.Getenv("NODRIX_TEST_NATIVE_LINK_DIAGNOSIS") != "1" {
		t.Skip("requires existing authorized native links")
	}
	marker, err := os.ReadFile("/root/nodrix-lab/SCOPE")
	if err != nil || string(marker) != "AChWorks/nodrix#1 dedicated lab\n" {
		t.Fatalf("unqualified lab marker: %v", err)
	}
	var specs []protocol.Resource
	if err := json.Unmarshal([]byte(os.Getenv("NODRIX_TEST_NATIVE_EVIDENCE_SPECS")), &specs); err != nil || len(specs) == 0 {
		t.Fatal("exact private link specs required")
	}
	a := engine.STL{Binary: os.Getenv("NODRIX_TEST_STL_BINARY"), IP: os.Getenv("NODRIX_TEST_STL_IP"), Digest: os.Getenv("NODRIX_TEST_STL_DIGEST")}
	j := open(t, filepath.Join(t.TempDir(), "journal.db"), a)
	defer j.Close()
	for _, v := range specs {
		if v.Engine != "stl" || v.Validate() != nil {
			t.Fatal("invalid spec")
		}
		// Seed only the isolated journal; never ensure/adopt/remove a live link.
		raw, _ := json.Marshal(v)
		if _, err := j.db.Exec("INSERT INTO resources(key,managed,spec) VALUES(?,1,?)", v.Key(), raw); err != nil {
			t.Fatal(err)
		}
		c := cmd("diagnose-"+v.Instance, "measure", v, 0)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		r, err := j.Execute(ctx, c, "remote", nil)
		cancel()
		if err != nil || r.State != "verified" || r.LinkDiagnosis == nil || r.LinkDiagnosis.Outcome != "observed" {
			t.Fatalf("native outcome %+v %v", r, err)
		}
		m := r.LinkDiagnosis.Reading
		if m.MTU == nil || m.Quality == nil || m.Quality.LossPct == nil {
			t.Fatal("native evidence incomplete")
		}
		b, _ := json.Marshal(r.LinkDiagnosis)
		t.Log(string(b))
		if got := execute(t, j, c, "remote", "verified"); !got.Equal(r) {
			t.Fatal("native replay changed")
		}
	}
}
