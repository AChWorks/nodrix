package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Production plan scheduler, PostgreSQL, mTLS, Journal, private source,
// HPKE and receipt replay. Native engine readback alone is synthetic.
func testQuickPairingPG(t *testing.T, ctx context.Context, s *controller.Store, base string, pool *x509.CertPool, issue func(*testing.T, int64, x509.ExtKeyUsage) tls.Certificate) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const owner = "quick-pair-fixture-owner"
	type endpoint struct {
		id, path string
		j        *Journal
		sync     *Syncer
		adapter  *quickPairFixture
	}
	newNode := func(id string, serial int64) *endpoint {
		t.Helper()
		cert := issue(t, serial, x509.ExtKeyUsageClientAuth)
		dir := t.TempDir()
		secret := "quick-pairing-fixture-" + id
		join := filepath.Join(dir, "join")
		must(os.WriteFile(join, []byte(secret), 0600))
		must(s.Register(ctx, protocol.NodeRegistration{Node: id, CertificateSHA256: protocol.Digest(cert.Certificate[0]), JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
		path := filepath.Join(dir, "journal.db")
		adapter := &quickPairFixture{native: map[string]protocol.Resource{}}
		j, err := Open(ctx, path, id, "epoch-a", engine.Registry{"stl": adapter})
		must(err)
		sync, err := NewSyncer(j, SyncConfig{URL: base, JoinFile: join, TLS: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, RequestTimeout: 3 * time.Second, EffectTimeout: 3 * time.Second, PollInterval: 30 * time.Millisecond, Parallelism: 1})
		must(err)
		must(sync.session(ctx))
		n := &endpoint{id, path, j, sync, adapter}
		t.Cleanup(func() { n.sync.client.CloseIdleConnections(); n.j.Close() })
		return n
	}
	a, b := newNode("quick-pair-a", 201), newNode("quick-pair-b", 202)
	for i, mode := range []string{"wireguard", "ipsec", "wss", "quic", "masque", "spoof"} {
		t.Run(mode, func(t *testing.T) {
			created, importedCount := a.adapter.creates, b.adapter.imports
			p := quickPairFixtureSelection(mode, []string{"lnk_1234567890abcdef1234567890abcde1", "lnk_1234567890abcdef1234567890abcde2", "lnk_1234567890abcdef1234567890abcde6", "lnk_1234567890abcdef1234567890abcde7", "lnk_1234567890abcdef1234567890abcde8", "lnk_1234567890abcdef1234567890abcde9"}[i])
			p.Handoff.Sender, p.Handoff.Recipient = a.id, b.id
			// Distinct local address and port for independent managed links.
			if p.IPsec != nil {
				p.IPsec.Local, p.IPsec.Peer = "10.2.0.1/30", "10.2.0.2/30"
			}
			if p.Carrier != nil {
				p.Carrier.Local = []string{"", "", "10.6.0.1/30", "10.7.0.1/30", "10.8.0.1/32", "10.9.0.1/32"}[i]
				p.Carrier.Peer = []string{"", "", "10.6.0.2/30", "10.7.0.2/30", "10.8.0.2/32", "10.9.0.2/32"}[i]
				if w := p.Carrier.WireGuard; w != nil {
					w.ListenPort, w.PeerPort = uint16(53000+i*10), uint16(53001+i*10)
				}
			}
			original := fixtureHandoff(t, mode, p.Handoff.LinkID)
			a.adapter.original, b.adapter.original = original, original
			draft := controller.PairCreationDraft{WorkflowID: "fixture-quick-" + mode, Pair: controller.CreationPair{NodeA: a.id, NodeB: b.id}, QuickPairings: []protocol.STLQuickPairing{p}}
			review, err := s.PreviewPanelCreationPair(ctx, draft, owner)
			must(err)
			if len(review.Plan.Stages) != 2 {
				t.Fatal("expected creator and import stages")
			}
			creator := review.Plan.Stages[0].Commands[0]
			importRef := review.Plan.Stages[1].Commands[0]
			if creator.Validate() != nil || importRef.Validate() == nil || importRef.ValidateReviewedPairing() != nil {
				t.Fatal("creator/reference codec")
			}
			if importRef.QuickPairing.SourceOperation != creator.ID {
				t.Fatal("review lacks exact source")
			}
			if _, err = s.Job(ctx, creator.ID); err == nil {
				t.Fatal("preview admitted effect")
			}
			confirmed, err := s.ConfirmPanelCreation(ctx, review, owner)
			must(err)
			if !reflect.DeepEqual(confirmed, review.Plan) {
				t.Fatal("review mutated at confirmation")
			}
			if _, err = s.ConfirmPanelCreation(ctx, review, owner); err != nil {
				t.Fatal("confirmation replay", err)
			}
			if _, err = s.Job(ctx, importRef.ID); err == nil {
				t.Fatal("recipient admitted before original")
			}
			// Legacy codec on the same enrolled node receives no incomplete
			// reservation as an ordinary native Ensure.
			legacy := protocol.PollRequest{Version: protocol.Version, Node: a.id, Epoch: "epoch-a", ConfiguredAdapters: []string{"stl"}}
			polled, err := s.Poll(ctx, a.id, legacy)
			must(err)
			if len(polled.Commands) != 0 {
				t.Fatal("unsupported pairing dispatched")
			}
			must(a.sync.cycle(ctx))
			source, err := s.Job(ctx, creator.ID)
			must(err)
			if source.State != "verified" || source.Receipt == nil || source.Receipt.QuickPairingResource == nil {
				t.Fatalf("creator not verified: %s", source.State)
			}
			sourceSpec := *source.Receipt.QuickPairingResource
			if !p.MatchesCommittedSender(sourceSpec) {
				t.Fatal("actual source result absent")
			}
			// Even a fully authorized consumer cannot admit before receipt.
			authorize := func(context.Context, controller.CreationPlannedStage) error { return nil }
			progress, err := s.AdvanceCreationPlan(ctx, draft.WorkflowID, review.Plan.Actor, authorize)
			must(err)
			if progress.State != "waiting_handoff" {
				t.Fatal("premature advance", progress)
			}
			if _, err = s.Job(ctx, importRef.ID); err == nil {
				t.Fatal("waiting created recipient job")
			}
			status, err := s.ReadPanelCreation(ctx, draft.WorkflowID, owner)
			must(err)
			if status.NextAdmission == nil || status.NextAdmission.State != "waiting_handoff" {
				t.Fatal("operator projection did not report original delivery wait", status.NextAdmission)
			}
			// Controller restart/re-open and sender/recipient journal reopen
			// preserve the verified result and the exact original selection.
			prepared := 0
			for _, n := range []*endpoint{a, b} {
				n.j.Close()
				registry := engine.Registry{"stl": n.adapter}
				if i == 0 && n == b {
					registry = nil
				}
				n.j, err = Open(ctx, n.path, n.id, "epoch-a", registry)
				must(err)
				n.sync.j = n.j
				if i == 0 && n == b {
					n.j.ConfigureHandoffPreview(n.adapter.ValidateProtectedHandoff)
					n.j.ConfigureEngineProvisioning(func(_ context.Context, req EngineRequirement) (engine.Registry, error) {
						if req.Component != "stl" || req.Mode != "wireguard" {
							return nil, errors.New("unexpected native requirement")
						}
						prepared++
						return engine.Registry{"stl": b.adapter}, nil
					})
					must(n.sync.cycle(ctx))
					if !n.sync.handoffPending || n.j.adapterRegistry()["stl"] != nil {
						t.Fatal("fresh receiver did not advertise read-only preview")
					}
				}
			}
			reopened, err := controller.Open(ctx, os.Getenv("NODRIX_TEST_PG_DSN"), "epoch-a")
			must(err)
			defer reopened.Close()
			// Same production mTLS handoff worker without concurrent test
			// scheduling: recipient advertises, source seals, recipient ACKs.
			ka, err := a.j.handoffKey(ctx)
			must(err)
			kb, err := b.j.handoffKey(ctx)
			must(err)
			cursor := ""
			must(b.sync.syncHandoff(ctx, b.sync.handoffOpportunity(), &cursor, kb))
			cursor = ""
			must(a.sync.syncHandoff(ctx, a.sync.handoffOpportunity(), &cursor, ka))
			cursor = ""
			must(b.sync.syncHandoff(ctx, b.sync.handoffOpportunity(), &cursor, kb))
			delivery, err := s.HandoffStatus(ctx, p.Handoff.ID)
			must(err)
			if delivery.State != "received" || delivery.Receipt == nil {
				t.Fatal("delivery did not settle", delivery.State)
			}
			if i == 0 && (prepared != 0 || b.j.adapterRegistry()["stl"] != nil || b.adapter.imports != 0) {
				t.Fatal("handoff delivery prepared or activated a native resource")
			}
			status, err = reopened.ReadPanelCreation(ctx, draft.WorkflowID, owner)
			must(err)
			if status.NextAdmission == nil || status.NextAdmission.State != "preview_current" {
				t.Fatal("operator projection did not resolve delivered original", status.NextAdmission)
			}
			// Current authority is still required; previously selected actor
			// alone cannot start the next effect.
			deny := func(context.Context, controller.CreationPlannedStage) error { return controller.ErrDenied }
			if _, err = reopened.AdvanceCreationPlan(ctx, draft.WorkflowID, review.Plan.Actor, deny); !errors.Is(err, controller.ErrDenied) {
				t.Fatal("authority recheck", err)
			}
			if _, err = s.Job(ctx, importRef.ID); err == nil {
				t.Fatal("denied next stage admitted")
			}
			run, cancel := context.WithCancel(ctx)
			done := make(chan struct{})
			go func() { defer close(done); reopened.RunCreationPlans(run, nil, owner, 3*time.Second) }()
			defer func() { cancel(); <-done }()
			deadline := time.Now().Add(8 * time.Second)
			for {
				j, e := s.Job(ctx, importRef.ID)
				if e == nil && j.State == "queued" {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("runtime did not admit import", e)
				}
				time.Sleep(25 * time.Millisecond)
			}
			must(b.sync.cycle(ctx))
			if i == 0 {
				b.sync.preparationWG.Wait()
				if prepared != 1 || b.adapter.imports != 0 || b.j.adapterRegistry()["stl"] == nil {
					t.Fatal("admitted preparation did not remain separate from import")
				}
				must(b.sync.cycle(ctx))
			}
			view, err := s.ReadCreationPlan(ctx, draft.WorkflowID)
			must(err)
			if view.Progress.State != "complete" || !reflect.DeepEqual(view.Plan, review.Plan) {
				t.Fatal("resolved history or immutable review", view.Progress)
			}
			imported, err := s.Job(ctx, importRef.ID)
			must(err)
			if imported.State != "verified" || imported.Receipt == nil || imported.Receipt.QuickPairingResource == nil ||
				imported.Command.QuickPairing.Delivery == nil || *imported.Command.QuickPairing.Delivery != *delivery.Receipt ||
				!p.MatchesPair(sourceSpec, *imported.Receipt.QuickPairingResource) {
				t.Fatal("actual import/readback/receipt mismatch")
			}
			if imported.Command.Fingerprint() == importRef.Fingerprint() {
				t.Fatal("resolved command not bound to actual source")
			}
			for _, job := range []controller.Job{source, imported} {
				authority, err := s.Authority(ctx, job.Command.Node, job.Command.Resource.Key())
				must(err)
				state, ok := authority["central_desired"].(map[string]any)
				if !ok || !reflect.DeepEqual(state["spec"], *job.Receipt.QuickPairingResource) {
					t.Fatal("desired record not actual resource")
				}
			}
			must(a.sync.cycle(ctx))
			must(b.sync.cycle(ctx))
			if a.adapter.creates != created+1 || b.adapter.imports != importedCount+1 {
				t.Fatal("native effect repeated")
			}
			raw, _ := json.Marshal(view)
			if bytes.Contains(raw, original) {
				t.Fatal("private original entered workflow history")
			}
			t.Log("QUICK_PAIRING_PG_MTLS_PASS", mode)
		})
	}
	t.Run("partial_correction", func(t *testing.T) {
		// Two opposite-direction pairs in one reviewed workflow: one
		// successful sibling and one rejected effect at each stage.
		pa := quickPairFixtureSelection("wireguard", "lnk_1234567890abcdef1234567890abcde3")
		pb := quickPairFixtureSelection("wireguard", "lnk_1234567890abcdef1234567890abcde4")
		pa.Handoff.Sender, pa.Handoff.Recipient = a.id, b.id
		pb.Handoff.Sender, pb.Handoff.Recipient = b.id, a.id
		pa.WireGuard.Local, pa.WireGuard.Peer = "10.3.0.1/30", "10.3.0.2/30"
		pb.WireGuard.Local, pb.WireGuard.Peer = "10.4.0.1/30", "10.4.0.2/30"
		pa.WireGuard.ListenPort, pa.WireGuard.PeerPort = 51830, 51831
		pb.WireGuard.ListenPort, pb.WireGuard.PeerPort = 51832, 51833
		oa, ob := fixtureHandoff(t, "wireguard", pa.Handoff.LinkID), fixtureHandoff(t, "wireguard", pb.Handoff.LinkID)
		a.adapter.original, b.adapter.original = oa, ob
		b.adapter.fault = "no-effect"
		ac, bc, ai, bi := a.adapter.creates, b.adapter.creates, a.adapter.imports, b.adapter.imports
		draft := controller.PairCreationDraft{WorkflowID: "fixture-quick-correction", Pair: controller.CreationPair{NodeA: a.id, NodeB: b.id}, QuickPairings: []protocol.STLQuickPairing{pa, pb}}
		review, err := s.PreviewPanelCreationPair(ctx, draft, owner)
		must(err)
		_, err = s.ConfirmPanelCreation(ctx, review, owner)
		must(err)
		get := func(id string, state string) controller.Job {
			t.Helper()
			j, e := s.Job(ctx, id)
			must(e)
			if j.State != state || j.Receipt == nil {
				t.Fatalf("job %s: got %s want %s", id, j.State, state)
			}
			return j
		}
		view := func(state string) controller.CreationPlanView {
			t.Helper()
			v, e := s.ReadCreationPlan(ctx, draft.WorkflowID)
			must(e)
			if v.Progress.State != state {
				t.Fatalf("workflow: got %s want %s", v.Progress.State, state)
			}
			return v
		}
		correct := func(v controller.CreationPlanView, id string) controller.CreationOwnerReview {
			t.Helper()
			r, e := s.PreviewPanelCreationCorrection(ctx, controller.CreationCorrectionDraft{WorkflowID: draft.WorkflowID, ExpectedPlanRevision: v.Plan.Revision, ExpectedStageRevision: v.History.Revision, Operations: []controller.CreationOperationChange{{OperationID: id}}}, owner)
			must(e)
			_, e = s.ConfirmPanelCreation(ctx, r, owner)
			must(e)
			return r
		}
		must(a.sync.cycle(ctx))
		must(b.sync.cycle(ctx))
		firstA, firstB := review.Plan.Stages[0].Commands[0], review.Plan.Stages[0].Commands[1]
		successA := get(firstA.ID, "verified")
		get(firstB.ID, "rejected")
		v := view("partial")
		retry := correct(v, firstB.ID)
		if retry.Plan.Stages[0].Commands[0].Fingerprint() != firstA.Fingerprint() {
			t.Fatal("creator sibling changed")
		}
		secondB := retry.Plan.Stages[0].Commands[1]
		if secondB.ID == firstB.ID || !secondB.QuickPairing.Selection.Equal(pb) || retry.Plan.Stages[1].Commands[1].QuickPairing.SourceOperation != secondB.ID {
			t.Fatal("retry did not retain selection and replace source reference")
		}
		b.adapter.fault = ""
		must(b.sync.cycle(ctx))
		get(secondB.ID, "verified")
		view("ready")
		ka, err := a.j.handoffKey(ctx)
		must(err)
		kb, err := b.j.handoffKey(ctx)
		must(err)
		ca, cb := "", ""
		for n := 0; n < 12; n++ {
			must(a.sync.syncHandoff(ctx, a.sync.handoffOpportunity(), &ca, ka))
			must(b.sync.syncHandoff(ctx, b.sync.handoffOpportunity(), &cb, kb))
			x, e := s.HandoffStatus(ctx, pa.Handoff.ID)
			must(e)
			y, e := s.HandoffStatus(ctx, pb.Handoff.ID)
			must(e)
			if x.State == "received" && y.State == "received" {
				break
			}
			if n == 11 {
				t.Fatalf("delivery incomplete: %s %s", x.State, y.State)
			}
		}
		authorize := func(context.Context, controller.CreationPlannedStage) error { return nil }
		progress, err := s.AdvanceCreationPlan(ctx, draft.WorkflowID, retry.Plan.Actor, authorize)
		must(err)
		if progress.State != "admitted" {
			t.Fatal("import not admitted", progress)
		}
		// The importer sees the opposite sender's original.
		a.adapter.original, b.adapter.original = ob, oa
		b.adapter.fault = "no-effect"
		must(a.sync.cycle(ctx))
		must(b.sync.cycle(ctx))
		importB, importA := retry.Plan.Stages[1].Commands[0], retry.Plan.Stages[1].Commands[1]
		successImport := get(importA.ID, "verified")
		failedImport := get(importB.ID, "rejected")
		v = view("partial")
		last := correct(v, importB.ID)
		kept := last.Plan.Stages[0].Commands[1]
		if kept.Fingerprint() != successImport.Command.Fingerprint() {
			t.Fatal("resolved successful import sibling was not preserved")
		}
		replacement := last.Plan.Stages[0].Commands[0]
		if replacement.ID == importB.ID || replacement.QuickPairing.SourceOperation != firstA.ID {
			t.Fatal("recipient retry changed original source")
		}
		b.adapter.fault = ""
		must(b.sync.cycle(ctx))
		done := view("complete")
		if done.Plan.Revision != 3 || done.History.Revision != 4 {
			t.Fatal("incorrect correction revisions", done.Progress)
		}
		final := get(replacement.ID, "verified")
		if !reflect.DeepEqual(final.Command.QuickPairing.Delivery, failedImport.Command.QuickPairing.Delivery) ||
			!reflect.DeepEqual(final.Command.QuickPairing.Sender, failedImport.Command.QuickPairing.Sender) {
			t.Fatal("correction substituted original or sender")
		}
		if !get(firstA.ID, "verified").Receipt.Equal(*successA.Receipt) || !get(importA.ID, "verified").Receipt.Equal(*successImport.Receipt) {
			t.Fatal("successful receipts changed")
		}
		if a.adapter.creates != ac+1 || b.adapter.creates != bc+2 || a.adapter.imports != ai+1 || b.adapter.imports != bi+2 {
			t.Fatal("successful native sibling repeated or rejected child not retried")
		}
		t.Log("QUICK_PAIRING_PARTIAL_CORRECTION_PASS")
	})

}
