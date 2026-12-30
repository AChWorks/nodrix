package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func spoofSetupPair() protocol.STLQuickPairing {
	p := reviewedCarrierFixture("spoof")
	p.Carrier.WireGuard = nil
	p.Carrier.Local, p.Carrier.Peer = "10.90.0.1/32", "10.90.0.2/32"
	p.Carrier.Spoof = &protocol.STLSpoofCreate{ListenPort: 5000, PeerPort: 5001, LocalAlternates: "192.0.2.3:5010", PeerAlternates: "192.0.2.4:5011"}
	return p
}

// Opt in with an official, disposable private Code for spoofSetupPair.
// Capabilities and preview only, without State, helper or traffic operations.
func TestReleasedSpoofSetupReview(t *testing.T) {
	path := os.Getenv("NODRIX_TEST_STL_SETUP")
	if path == "" {
		t.Skip("select released STL and disposable private Setup Code")
	}
	original, err := ReadOriginalHandoff(path)
	if err != nil {
		t.Fatal("private fixture unavailable")
	}
	defer clear(original)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	s := STL{Binary: os.Getenv("NODRIX_TEST_STL_BINARY"), Digest: os.Getenv("NODRIX_TEST_STL_DIGEST")}
	p := spoofSetupPair()
	review, err := s.PreviewProtectedHandoff(ctx, p.Handoff.Mode, p.Handoff.LinkID, original)
	if err != nil || review.spoof == nil || !review.spoof.matches(*p.Carrier) || review.spoof.Confirmation != protocol.Digest(original) {
		t.Fatal("actual Setup Code v2 preview unconfirmed", err)
	}
	if _, err = s.PreviewProtectedHandoff(ctx, p.Handoff.Mode, "lnk_22222222222222222222222222222222", original); err == nil {
		t.Fatal("wrong selection accepted")
	}
	t.Log("STL_RELEASED_SPOOF_SETUP_REVIEW_PASS")
}

const setupBytes = "PRIVATE-TEST-SETUP\n"

type setupFixture struct {
	t                 *testing.T
	caps              STLProviderCapabilities
	intent, committed stlSavedIntent
	status            stlResult
	effects           []string
	snapshots         []string
	changeReview      func(map[string]any)
	effectPhase       string
}

func newSetupFixture(t *testing.T, recipient bool) *setupFixture {
	t.Helper()
	i, _, status := spoofFixture(t)
	a := i.Link
	x := a.Spoof
	x.Interface, x.IngressInterface, x.TxProfile, x.BindAlternates = "", "", "", ""
	x.ManageIngress, x.DiscoveryPPS, x.BackgroundPPS = false, 0, 0
	if recipient {
		a.UnderlayLocal, a.UnderlayPeer = a.UnderlayPeer, a.UnderlayLocal
		a.Local, a.Peer = a.Peer, a.Local
		x.Role = "recipient"
		x.ListenPort, x.PeerPort = x.PeerPort, x.ListenPort
		x.LocalAlternates, x.PeerAlternates = x.PeerAlternates, x.LocalAlternates
		x.LocalPublicKey, x.PeerPublicKey = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI", x.LocalPublicKey
	}
	x.PrivateMTU = protocol.STLMTUPolicy{Mode: "auto"}
	x.BindIPv4, x.BindPort = a.UnderlayLocal, x.ListenPort
	status.Link = a.stlLink
	caps := carrierCapabilitiesFixture("spoof")
	m := &caps.Modes[0]
	m.SetupReviewVersion, m.PairingFormat, m.RoleSemantics = 2, "protected_spoof_setup", "creator_recipient_setup_only"
	m.CreateSchemas = nil
	f := &setupFixture{t: t, caps: caps, committed: i, status: status, intent: stlSavedIntent{ID: providerFixtureID, State: "absent", RetainedIdentity: new(false)}}
	t.Cleanup(func() {
		for _, path := range f.snapshots {
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Error("leaked setup snapshot")
			}
		}
	})
	return f
}
func (f *setupFixture) providerCapabilities(context.Context) (STLProviderCapabilities, error) {
	return f.caps, nil
}
func (f *setupFixture) savedIntent(_ context.Context, id string) (stlSavedIntent, error) {
	if id != providerFixtureID {
		f.t.Fatal("unexpected intent selection")
	}
	return f.intent, nil
}
func (f *setupFixture) call(_ context.Context, _ []byte, args ...string) (stlResult, error) {
	if !slices.Equal(args, []string{"link", "status", providerFixtureID}) {
		f.t.Fatal("unexpected status selection")
	}
	return f.status, nil
}

func (f *setupFixture) providerCommandResult(_ context.Context, graceful bool, args ...string) ([]byte, error) {
	t := f.t
	if len(args) < 2 || args[0] != "link" || graceful == (args[1] == "review-spoof") {
		t.Fatal("unexpected provider invocation")
	}
	values := map[string]string{}
	for j := 2; j < len(args); j += 2 {
		if j+1 >= len(args) || args[j] == "--sources" || values[args[j]] != "" {
			t.Fatal("unexpected or repeated native input")
		}
		values[args[j]] = args[j+1]
	}
	if path := values["--setup"]; path != "" {
		data, err := ReadOriginalHandoff(path)
		if err != nil || string(data) != setupBytes {
			t.Fatal("private snapshot differs")
		}
		f.snapshots = append(f.snapshots, path)
	}
	op := args[1]
	result := map[string]any{"schema_version": 1, "link_id": providerFixtureID, "operation": op, "retain_original": true}
	if op == "review-spoof" {
		if values["--setup"] == "" || values["--link-id"] != providerFixtureID || values["--recipient"] != "192.0.2.2:5001" {
			t.Fatal("unguarded setup selection")
		}
		role, phase := values["--role"], values["--phase"]
		proof := "none"
		if role == "" {
			if phase != "" {
				t.Fatal("unexpected preview phase")
			}
			phase = "preview"
		} else {
			if phase != f.intent.State || role != f.committed.Link.Spoof.Role {
				t.Fatal("wrong native proof selection")
			}
			proof = "original_digest"
			if role == "recipient" {
				proof = "recipient_equivalent"
			}
			if phase == "committed" {
				if values["--revision"] != providerRevision || values["--incarnation"] != providerIncarnation {
					t.Fatal("missing native generation selection")
				}
				result["revision"], result["incarnation"] = providerRevision, providerIncarnation
			}
		}
		result["role"], result["phase"], result["proof"] = role, phase, proof
		result["confirmation"], result["peer_delivery_verified"] = protocol.Digest([]byte(setupBytes)), false
		result["creator"], result["recipient"] = "192.0.2.1:5000", "192.0.2.2:5001"
		result["creator_private"], result["recipient_private"] = "10.90.0.1", "10.90.0.2"
		result["creator_alternates"], result["recipient_alternates"] = []string{"192.0.2.3:5010"}, []string{"192.0.2.4:5011"}
		result["outer"] = "auto"
		if f.changeReview != nil {
			f.changeReview(result)
		}
		return json.Marshal(result)
	}
	f.effects = append(f.effects, op)
	switch op {
	case "create-spoof":
		if values["--link-id"] != providerFixtureID || values["--creator"] != "192.0.2.1:5000" || values["--recipient"] != "192.0.2.2:5001" ||
			values["--creator-private"] != "10.90.0.1" || values["--recipient-private"] != "10.90.0.2" || values["--outer"] != "auto" ||
			values["--creator-alts"] != "192.0.2.3:5010" || values["--recipient-alts"] != "192.0.2.4:5011" {
			t.Fatal("creator selection differs")
		}
		if os.WriteFile(values["--output"], []byte(setupBytes), 0600) != nil {
			t.Fatal("fixture write failed")
		}
	case "import-spoof", "resume-spoof":
		if values["--confirm"] != protocol.Digest([]byte(setupBytes)) || values["--setup"] == "" {
			t.Fatal("unconfirmed import or resume")
		}
	default:
		t.Fatal("unexpected effect")
	}
	if f.effectPhase != "" {
		result["phase"], result["peer_delivery_verified"], result["private"] = f.effectPhase, false, "DO_NOT_EXPOSE"
		raw, _ := json.Marshal(result)
		return raw, errors.New("DO_NOT_EXPOSE")
	}
	f.intent = f.committed
	result["operation"], result["provisioned"], result["peer_connected"] = strings.TrimSuffix(op, "-spoof"), true, false
	return json.Marshal(result)
}

func TestSpoofSetupPairAndReconcile(t *testing.T) {
	p := spoofSetupPair()
	ctx := t.Context()
	a, b := newSetupFixture(t, false), newSetupFixture(t, true)
	path := filepath.Join(t.TempDir(), "offer")
	sender, err := createSpoofSetup(ctx, a, p, path)
	if err != nil || !p.MatchesCommittedSender(sender) {
		t.Fatal("sender", err)
	}
	if _, err = createSpoofSetup(ctx, a, p, path); err == nil {
		t.Fatal("repeated Create")
	}
	data, err := ReadOriginalHandoff(path)
	if err != nil || string(data) != setupBytes {
		t.Fatal("original changed")
	}
	recipient, err := importSpoofSetup(ctx, b, p, sender, data)
	if err != nil || !p.MatchesPair(sender, recipient) {
		t.Fatal("pair", err)
	}
	if _, err = importSpoofSetup(ctx, b, p, sender, data); err == nil {
		t.Fatal("repeated Import")
	}
	for _, retained := range []*protocol.Resource{nil, &sender} {
		if _, err = reconcileSpoof(ctx, a, p, data, spoofRecovery{retained: retained}); err != nil {
			t.Fatal("creator recovery", err)
		}
	}
	if _, err = reconcileSpoof(ctx, b, p, data, spoofRecovery{sender: &sender, allowPending: true}); err != nil {
		t.Fatal("recipient recovery", err)
	}
	if !slices.Equal(a.effects, []string{"create-spoof"}) || !slices.Equal(b.effects, []string{"import-spoof"}) {
		t.Fatal("committed recovery repeated effect")
	}
}

func TestSpoofSetupPending(t *testing.T) {
	for _, recipient := range []bool{false, true} {
		f := newSetupFixture(t, recipient)
		p := spoofSetupPair()
		sel := spoofRecovery{}
		expected := "resume-spoof"
		if recipient {
			sender, err := carrierResource(newSetupFixture(t, false).committed)
			if err != nil {
				t.Fatal(err)
			}
			sel.sender = &sender
			expected = "import-spoof"
		}
		recoverSetup := func() error { _, err := reconcileSpoof(t.Context(), f, p, []byte(setupBytes), sel); return err }
		if recoverSetup() == nil {
			t.Fatal("absent state recovered")
		}
		f.intent.State, f.intent.RetainedIdentity, f.intent.PendingOperations = "pending", new(true), []string{"spoof_setup"}
		if recoverSetup() == nil {
			t.Fatal("automatic pending continuation")
		}
		sel.allowPending = true
		f.intent.PendingOperations = []string{"spoof_reconciliation"}
		if recoverSetup() == nil {
			t.Fatal("unreserved footprint resumed")
		}
		f.intent.PendingOperations = []string{"spoof_setup"}
		f.changeReview = func(m map[string]any) { m["proof"] = "historical_equivalence" }
		if recoverSetup() == nil || len(f.effects) != 0 {
			t.Fatal("weak pending proof")
		}
		f.changeReview = nil
		if err := recoverSetup(); err != nil || !slices.Equal(f.effects, []string{expected}) {
			t.Fatal("exact pending continuation", err)
		}
	}
}

func TestSpoofSetupReviewRejectsDrift(t *testing.T) {
	p := spoofSetupPair()
	for key, value := range map[string]any{
		"confirmation":   protocol.Digest([]byte(strings.TrimSpace(setupBytes))),
		"schema_version": 2, "phase": "pending", "proof": "recipient_equivalent", "role": "recipient",
		"creator": "192.0.2.1:6000", "creator_private": "10.90.0.3", "recipient": "192.0.2.2:6001",
		"recipient_private": "10.90.0.1", "creator_alternates": []string{}, "recipient_alternates": []string{"192.0.2.5:5011"},
		"outer": "udp", "revision": nil, "incarnation": "i1:33333333333333333333333333333333",
		"retain_original": false, "peer_delivery_verified": true, "evidence": map[string]any{"stage": "DO_NOT_EXPOSE"},
	} {
		t.Run(key, func(t *testing.T) {
			f := newSetupFixture(t, false)
			f.intent = f.committed
			f.changeReview = func(m map[string]any) { m[key] = value }
			if _, err := reconcileSpoof(t.Context(), f, p, []byte(setupBytes), spoofRecovery{allowPending: true}); err == nil || len(f.effects) != 0 || strings.Contains(err.Error(), "DO_NOT_EXPOSE") {
				t.Fatal("mismatch not safely rejected", err)
			}
		})
	}
	f := newSetupFixture(t, false)
	f.intent = f.committed
	f.status.Verified = false
	if _, err := reconcileSpoof(t.Context(), f, p, []byte(setupBytes), spoofRecovery{}); err == nil {
		t.Fatal("setup proof promoted to active ownership")
	}
}

func TestSpoofSetupUncertainPublication(t *testing.T) {
	for _, phase := range []string{"publication_uncertain", "published", "conflicting", "reconciliation_required", "retired", "DO_NOT_EXPOSE"} {
		t.Run(phase, func(t *testing.T) {
			p := spoofSetupPair()
			f := newSetupFixture(t, false)
			path := filepath.Join(t.TempDir(), "offer")
			f.effectPhase = phase
			_, err := createSpoofSetup(t.Context(), f, p, path)
			if err == nil || IsNoEffect(err) || strings.Contains(err.Error(), "DO_NOT_EXPOSE") || strings.Contains(err.Error(), path) {
				t.Fatal("unsafe failure", err)
			}
			data, e := ReadOriginalHandoff(path)
			if e != nil || string(data) != setupBytes {
				t.Fatal("lost published original")
			}
			if _, e = reconcileSpoof(t.Context(), f, p, data, spoofRecovery{allowPending: true}); e == nil || !slices.Equal(f.effects, []string{"create-spoof"}) {
				t.Fatal("reissued creator or inferred success")
			}
		})
	}
	r := spoofSetupReview{Schema: 1, Operation: "create-spoof", Phase: "source_unavailable", Retain: new(false), PeerVerified: new(false)}
	if !IsNoEffect(spoofSetupFailure(r, r.Operation, providerFixtureID)) {
		t.Fatal("lost preflight rejection")
	}
	r.Phase = "input_rejected"
	r.ID = providerFixtureID
	if !IsNoEffect(spoofSetupFailure(r, r.Operation, providerFixtureID)) {
		t.Fatal("pre-publication rejection not distinguished")
	}
	r.Retain = new(true)
	if IsNoEffect(spoofSetupFailure(r, r.Operation, providerFixtureID)) {
		t.Fatal("retained result treated as absent")
	}
	r.Retain = new(false)
	r.Evidence = &stlOperationEvidence{DesiredState: "committed"}
	if IsNoEffect(spoofSetupFailure(r, r.Operation, providerFixtureID)) {
		t.Fatal("contradictory rejection")
	}
}

func TestSpoofSetupRequiresSelectedCapabilityAndPreview(t *testing.T) {
	p := spoofSetupPair()
	ctx := t.Context()
	f := newSetupFixture(t, false)
	path := filepath.Join(t.TempDir(), "offer")
	sender, err := carrierResource(f.committed)
	if err != nil {
		t.Fatal(err)
	}
	f.caps.Modes[0].SetupReviewVersion = 1
	if _, err = createSpoofSetup(ctx, f, p, path); err == nil || len(f.effects) != 0 {
		t.Fatal("old review accepted")
	}
	f.caps.Modes[0].SetupReviewVersion = 2
	p.Carrier.Spoof.OuterProtocol = "icmp"
	if checkSpoofSetup(ctx, f, p) == nil {
		t.Fatal("different encapsulation qualified")
	}
	f.caps.Modes[0].Encapsulation = "native"
	if err = checkSpoofSetup(ctx, f, p); err != nil {
		t.Fatal(err)
	}
	b := newSetupFixture(t, true)
	p.Carrier.Spoof.OuterProtocol = ""
	b.changeReview = func(m map[string]any) { m["recipient_private"] = "10.90.0.3" }
	if _, err = importSpoofSetup(ctx, b, p, sender, []byte(setupBytes)); err == nil || len(b.effects) != 0 {
		t.Fatal("wrong public selection imported")
	}
	b.changeReview = func(m map[string]any) { m["confirmation"] = protocol.Digest([]byte(strings.TrimSpace(setupBytes))) }
	if _, err = importSpoofSetup(ctx, b, p, sender, []byte(setupBytes)); err == nil || len(b.effects) != 0 {
		t.Fatal("silently refreshed confirmation")
	}
}

func TestSpoofPreflightReservation(t *testing.T) {
	ctx := t.Context()
	for op, phase := range map[string]string{"create-spoof": "preflight_failed", "import-spoof": "reconciliation_required"} {
		f := newSetupFixture(t, op == "import-spoof")
		e := &stlOperationEvidence{Stage: "plan", HostMutation: "not_attempted", DesiredState: "no_commit_attempted", Rollback: "not_required"}
		r := spoofSetupReview{Schema: 1, Operation: op, Phase: phase, ID: providerFixtureID, Retain: new(true), PeerVerified: new(false), Evidence: e}
		path := ""
		if op == "create-spoof" {
			path = filepath.Join(t.TempDir(), "offer")
		}
		rejected := func() bool {
			return IsNoEffect(confirmSpoofRejection(ctx, f, providerFixtureID, path, spoofSetupFailure(r, op, providerFixtureID)))
		}
		if !rejected() {
			t.Fatal("preflight conflict retained reservation", op)
		}
		e.CredentialProvision = "attempted"
		if rejected() {
			t.Fatal("credential staging ignored")
		}
		e.CredentialProvision = ""
		if path != "" {
			if os.WriteFile(path, []byte(setupBytes), 0600) != nil {
				t.Fatal("fixture")
			}
			if rejected() {
				t.Fatal("published output ignored")
			}
			path = ""
		}
		f.intent = f.committed
		if rejected() {
			t.Fatal("committed identity ignored")
		}
	}
}
