package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func updateSelection(id, node string) protocol.AgentUpdateSelection {
	return protocol.AgentUpdateSelection{ID: id, Node: node, Release: "fixture-v2", OS: "linux", Arch: "amd64", Artifact: artifact.Identity{Bytes: 123, SHA256: protocol.Digest([]byte("fixture-v2"))}, Source: "fixture"}
}

func TestRemoteUpdateAdmissionRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "journal.db")
	reopen := func() *Journal {
		j, err := Open(ctx, path, "node-a", "epoch-a", nil)
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	req := protocol.AgentUpdateRequest{AgentUpdateSelection: updateSelection("update-a", "node-a"), Version: protocol.Version, Epoch: "epoch-a", Actor: "fixture"}
	store := filepath.Join(dir, "original")
	digest := protocol.Digest([]byte("plan"))
	j := reopen()
	first, err := j.AdmitUpdate(ctx, req, store, digest)
	if err != nil || !first {
		t.Fatal(first, err)
	}
	rejected := req
	rejected.ID = "rejected"
	if err = j.RejectUpdate(ctx, rejected, "source_unavailable"); err != nil {
		t.Fatal(err)
	}
	j.Close()
	j = reopen()
	defer j.Close()
	if first, err = j.AdmitUpdate(ctx, req, store, digest); err != nil || first {
		t.Fatal(first, err)
	}
	if a, found, err := j.UpdateAdmission(ctx, req); err != nil || !found || a.Store != store || a.PlanSHA256 != digest {
		t.Fatal(a, found, err)
	}
	if _, err = j.AdmitUpdate(ctx, req, filepath.Join(dir, "other"), digest); err == nil {
		t.Fatal("changed store accepted")
	}
	changed := req
	changed.Source = "other"
	if _, _, err = j.UpdateAdmission(ctx, changed); err == nil {
		t.Fatal("changed request accepted")
	}
	changed = req
	changed.Epoch = "other"
	if _, err = j.AdmitUpdate(ctx, changed, store, digest); err == nil {
		t.Fatal("foreign epoch accepted")
	}
	if a, found, err := j.UpdateAdmission(ctx, rejected); err != nil || !found || a.Failure != "source_unavailable" {
		t.Fatal(a, found, err)
	}
	if _, err = j.AdmitUpdate(ctx, rejected, store, digest); err == nil {
		t.Fatal("rejected request became executable")
	}
}

func testRemoteUpdatePostgresTLS(t *testing.T, ctx context.Context, s *controller.Store, url string, pool *x509.CertPool, certA, certB tls.Certificate) {
	journalPaths := map[string]string{}
	newNode := func(node string, cert tls.Certificate) *Syncer {
		dir := t.TempDir()
		join := "nodrix-remote-update-integration-fixture-" + node
		reg := protocol.NodeRegistration{Node: node, CertificateSHA256: protocol.Digest(cert.Certificate[0]), JoinSHA256: protocol.Digest([]byte(join)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}
		if err := s.Register(ctx, reg); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, "join")
		if err := os.WriteFile(file, []byte(join), 0600); err != nil {
			t.Fatal(err)
		}
		journalPaths[node] = filepath.Join(dir, "journal.db")
		j, err := Open(ctx, journalPaths[node], node, "epoch-a", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(j.Close)
		c, err := NewSyncer(j, SyncConfig{URL: url, JoinFile: file, RequestTimeout: 5 * time.Second, PollInterval: time.Millisecond, EffectTimeout: 5 * time.Second, Parallelism: 1, TLS: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, Certificates: []tls.Certificate{cert}}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.client.CloseIdleConnections)
		if err = c.session(ctx); err != nil {
			t.Fatal(err)
		}
		return c
	}
	a, b := newNode("update-a", certA), newNode("update-b", certB)
	sel := updateSelection("remote-update-first", a.j.node)
	st, err := s.EnqueueAgentUpdate(ctx, sel, "fixture")
	if err != nil || st.State != "queued" || st.NativeOperation != st.Request.NativeOperation() {
		t.Fatal(st, err)
	}
	req := st.Request
	if replay, e := s.EnqueueAgentUpdate(ctx, sel, "fixture"); e != nil || replay.Request != req {
		t.Fatal(replay, e)
	}
	changed := sel
	changed.Source = "other"
	if _, e := s.EnqueueAgentUpdate(ctx, changed, "fixture"); !errors.Is(e, controller.ErrConflict) {
		t.Fatal(e)
	}
	second := sel
	second.ID = "remote-update-second"
	if _, err = s.EnqueueAgentUpdate(ctx, second, "fixture"); err != nil {
		t.Fatal(err)
	}
	other := updateSelection("remote-update-other", b.j.node)
	if _, err = s.EnqueueAgentUpdate(ctx, other, "fixture"); err != nil {
		t.Fatal(err)
	}
	poll := func(c *Syncer, capable bool) *protocol.AgentUpdateRequest {
		t.Helper()
		var r protocol.PollResult
		if err := c.request(ctx, "POST", "/v1/poll", protocol.PollRequest{Version: protocol.Version, Node: c.j.node, Epoch: "epoch-a", ConfiguredAdapters: []string{}, AgentUpdate: capable}, &r); err != nil {
			t.Fatal(err)
		}
		return r.AgentUpdate
	}
	exchange := func(c *Syncer, report protocol.AgentUpdateReport, runtime *protocol.AgentRuntimeIdentity) error {
		return c.request(ctx, "POST", "/v1/agent-updates/exchange", protocol.AgentUpdateExchange{Version: protocol.Version, Node: c.j.node, Epoch: "epoch-a", Report: &report, Runtime: runtime}, nil)
	}
	report := protocol.AgentUpdateReport{Operation: sel.ID, Fingerprint: req.Fingerprint(), Phase: protocol.UpdateUnconfirmed}
	if err = exchange(a, report, nil); err == nil {
		t.Fatal("undispatched report accepted")
	}
	if got := poll(a, false); got != nil {
		t.Fatal("legacy poll got update", got)
	}
	if got := poll(a, true); got == nil || *got != req {
		t.Fatal(got)
	}
	if got := poll(a, true); got == nil || *got != req {
		t.Fatal("lost dispatch reply", got)
	}
	if got := poll(b, true); got == nil || got.ID != other.ID {
		t.Fatal("sibling blocked", got)
	}
	if err = exchange(b, report, nil); err == nil {
		t.Fatal("foreign node report accepted")
	}
	forged := report
	forged.Fingerprint = protocol.Digest([]byte("foreign"))
	if err = exchange(a, forged, nil); err == nil {
		t.Fatal("forged request accepted")
	}
	if err = exchange(a, report, nil); err != nil {
		t.Fatal(err)
	}
	if got := poll(a, true); got == nil || *got != req {
		t.Fatal("pending operation overtaken", got)
	}
	runtime := protocol.AgentRuntimeIdentity{Artifact: sel.Artifact, OS: sel.OS, Arch: sel.Arch, PID: 100, BootID: "fixture-boot", StartTicks: "123"}
	report.Phase = protocol.UpdateActivated
	report.Activated = &runtime
	wrong := runtime
	wrong.Artifact.SHA256 = protocol.Digest([]byte("different"))
	if err = exchange(a, report, &wrong); err != nil {
		t.Fatal(err)
	}
	status := func(id, state string) controller.AgentUpdateStatus {
		t.Helper()
		got, e := s.AgentUpdate(ctx, id)
		if e != nil || got.State != state {
			t.Fatal(got, e, "want", state)
		}
		return got
	}
	status(sel.ID, "activated_waiting_reconnect")
	next := runtime
	next.PID = 101
	next.StartTicks = "124"
	if err = exchange(a, report, &next); err != nil {
		t.Fatal(err)
	}
	done := status(sel.ID, "verified")
	if done.ReconnectKind != "subsequent_incarnation" || done.Reconnect == nil || *done.Reconnect != next {
		t.Fatal(done)
	}
	if err = exchange(a, report, &runtime); err != nil {
		t.Fatal("lost terminal reply", err)
	}
	if got := status(sel.ID, "verified"); got.ReconnectKind != done.ReconnectKind || *got.Reconnect != next {
		t.Fatal("terminal result rewritten", got)
	}
	secondReq := poll(a, true)
	if secondReq == nil || secondReq.ID != second.ID {
		t.Fatal("next request blocked", secondReq)
	}
	third := sel
	third.ID = "remote-update-third"
	thirdStatus, err := s.EnqueueAgentUpdate(ctx, third, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	secondReport := protocol.AgentUpdateReport{Operation: secondReq.ID, Fingerprint: secondReq.Fingerprint(), Phase: protocol.UpdateRestartRequested}
	if err = exchange(a, secondReport, &runtime); err != nil {
		t.Fatal(err)
	}
	resolve := func(c *Syncer, r protocol.AgentUpdateResolution) error {
		return c.request(ctx, "POST", "/v1/agent-updates/exchange", protocol.AgentUpdateExchange{Version: protocol.Version, Node: c.j.node, Epoch: c.j.epoch, Resolution: &r}, nil)
	}
	resolution := protocol.AgentUpdateResolution{Operation: secondReq.ID, Fingerprint: secondReq.Fingerprint(), Actor: "local-uid:994", ResolvedAt: time.Now().UTC(), Note: "fixture reconciliation"}
	forgedResolution := resolution
	forgedResolution.Operation = third.ID
	forgedResolution.Fingerprint = thirdStatus.Request.Fingerprint()
	if err = resolve(a, forgedResolution); err == nil {
		t.Fatal("undispatched closure accepted")
	}
	if err = resolve(b, resolution); err == nil {
		t.Fatal("foreign node closure accepted")
	}
	forgedResolution = resolution
	forgedResolution.Fingerprint = protocol.Digest([]byte("other"))
	if err = resolve(a, forgedResolution); err == nil {
		t.Fatal("foreign request closure accepted")
	}
	forgedResolution = resolution
	forgedResolution.Operation = req.ID
	forgedResolution.Fingerprint = req.Fingerprint()
	if err = resolve(a, forgedResolution); err == nil {
		t.Fatal("verified result rewritten by closure")
	}
	if err = resolve(a, resolution); err != nil {
		t.Fatal(err)
	}
	closed := status(second.ID, "resolved_locally_unverified")
	if closed.Resolution == nil || !closed.Resolution.Equal(resolution) || closed.Reconnect != nil ||
		closed.Report == nil || closed.Report.Phase != protocol.UpdateRestartRequested {
		t.Fatal(closed)
	}
	if err = resolve(a, resolution); err != nil {
		t.Fatal("closure ACK replay", err)
	}
	forgedResolution = resolution
	forgedResolution.Note = "changed"
	if err = resolve(a, forgedResolution); err == nil {
		t.Fatal("terminal closure rewritten")
	}
	late := secondReport
	late.Phase = protocol.UpdateActivated
	late.Activated = &runtime
	if err = exchange(a, late, &runtime); err == nil {
		t.Fatal("late activation replaced local resolution")
	}
	if got := poll(a, true); got == nil || got.ID != third.ID {
		t.Fatal("resolved head blocks successor", got)
	}
	status(second.ID, "resolved_locally_unverified")
	// Exercise actual negotiation, poll and exchange when runtime observation
	// is unavailable. A resolution-only opportunity must not invoke the
	// native handler for an unresolved request.
	calls := 0
	a.c.HandleUpdate = func(context.Context, protocol.AgentUpdateRequest, protocol.AgentRuntimeIdentity) (protocol.AgentUpdateReport, error) {
		calls++
		return protocol.AgentUpdateReport{}, errors.New("unexpected native handler invocation")
	}
	a.updateReady = make(chan agentUpdateTicket, 1)
	pendingTicket := func() agentUpdateTicket {
		t.Helper()
		if err := a.cycle(ctx); err != nil {
			t.Fatal(err)
		}
		select {
		case ticket := <-a.updateReady:
			if ticket.Request != thirdStatus.Request || ticket.Runtime != nil || !ticket.ResolutionSupported {
				t.Fatal(ticket)
			}
			return ticket
		default:
			t.Fatal("resolution-only poll did not offer pending operation")
			return agentUpdateTicket{}
		}
	}
	if err := a.syncAgentUpdate(ctx, pendingTicket()); err != nil || calls != 0 {
		t.Fatal("resolution-only poll admitted native effect", calls, err)
	}
	status(third.ID, "dispatched")
	node, epoch := a.j.node, a.j.epoch
	a.j.Close()
	recorded, err := ResolveOfflineUpdate(ctx, journalPaths[node], node, epoch, thirdStatus.Request, "fixture: no native admission")
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, journalPaths[node], node, epoch, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reopened.Close)
	a.j = reopened
	if err := a.syncAgentUpdate(ctx, pendingTicket()); err != nil || calls != 0 {
		t.Fatal("local resolution delivery failed without runtime", calls, err)
	}
	if got := status(third.ID, "resolved_locally_unverified"); got.Resolution == nil || !got.Resolution.Equal(recorded) || got.Report != nil || got.Reconnect != nil {
		t.Fatal(got)
	}
	t.Log("REMOTE_UPDATE_RUNTIME_UNAVAILABLE_RESOLUTION_PASS: actual negotiated poll/exchange without runtime; no native handler invocation")
	if err = s.Revoke(ctx, a.j.node); err != nil {
		t.Fatal(err)
	}
	if err = exchange(a, report, &runtime); err == nil {
		t.Fatal("revoked node report accepted")
	}
	if err = resolve(a, resolution); err == nil {
		t.Fatal("revoked node closure accepted")
	}
	t.Log("REMOTE_UPDATE_LOCAL_RESOLUTION_MTLS_PASS exact authenticated closure, prior report retained, terminal immutable, successor dispatched, revoked/foreign/undispatched rejected")
	t.Log("REMOTE_UPDATE_POSTGRES_MTLS_PASS: negotiated dispatch, exact replay/conflict, node isolation, pending ordering, activation and matching reconnect, immutable terminal evidence, revocation")
}

func TestGuidedAgentRuntimeNegotiation(t *testing.T) {
	identity := protocol.AgentRuntimeIdentity{OS: "linux", Arch: "amd64", BootID: "boot", StartTicks: "100", PID: 123, Artifact: updateSelection("op", "node").Artifact}
	polls := 0
	s := Syncer{j: &Journal{}, peerAgentRuntime: true, c: SyncConfig{
		ObserveRuntime: func(context.Context) (protocol.AgentRuntimeIdentity, error) { return identity, nil },
		ObserveUpdates: func() (string, string, []string) { polls++; return "fixture-v2", "gen", []string{"offline"} },
		HandleUpdate: func(context.Context, protocol.AgentUpdateRequest, protocol.AgentRuntimeIdentity) (protocol.AgentUpdateReport, error) {
			panic("runtime observation admitted an update")
		},
	}}
	if r := s.runtimeReport(t.Context()); r == nil || r.ReleaseGeneration != "" || r.ReleaseVersion != "" || r.UpdateSources != nil || polls != 0 {
		t.Fatal("legacy peer received guided fields", r)
	}
	s.peerGuidedUpdates = true
	if r := s.runtimeReport(t.Context()); r == nil || r.Validate() != nil || r.ReleaseGeneration != "gen" || r.ReleaseVersion != "fixture-v2" || len(r.UpdateSources) != 1 || r.UpdateSources[0] != "offline" || polls != 1 {
		t.Fatal("missing local capabilities", r)
	}
	r := s.runtimeReport(t.Context())
	if polls != 2 {
		t.Fatal("kept stale authority")
	}
	r.UpdateSources = []string{"https://invalid.example"}
	if r.Validate() == nil {
		t.Fatal("profile locator accepted as runtime label")
	}
}
