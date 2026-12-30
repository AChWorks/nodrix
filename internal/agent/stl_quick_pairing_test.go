package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Synthetic native adapter. The ordinary Journal, claims, operation
// replay, private file custody, HPKE delivery and restart are real.
type quickPairFixture struct {
	handoffFixtureProvider
	native                       map[string]protocol.Resource
	original                     []byte
	fault                        string
	creates, imports, recoveries int
}

func (a *quickPairFixture) Inspect(_ context.Context, v protocol.Resource) (engine.Observation, error) {
	actual, ok := a.native[v.Key()]
	if ok && a.fault == "readback-unavailable" {
		return engine.Observation{}, errors.New("synthetic readback temporarily unavailable")
	}
	return engine.Observation{Present: ok, Owned: ok, Exact: !ok || sameSpec(mustJSON(actual), v)}, nil
}
func (a *quickPairFixture) Ensure(context.Context, protocol.Resource) error {
	return errors.New("ordinary Ensure must not receive incomplete pairing input")
}
func (a *quickPairFixture) Remove(_ context.Context, v protocol.Resource) error {
	delete(a.native, v.Key())
	return nil
}
func (a *quickPairFixture) Claims(v protocol.Resource) []string { return (engine.STL{}).Claims(v) }
func (a *quickPairFixture) CheckNewQuickPairing(_ context.Context, p protocol.STLQuickPairing) error {
	if _, ok := a.native[p.Handoff.Resource()]; ok {
		return errors.New("native identity already present")
	}
	return nil
}

func quickFixtureResult(p protocol.STLQuickPairing, node string) protocol.Resource {
	v, err := p.Reservation(node)
	if err != nil {
		panic(err)
	}
	recipient := node == p.Handoff.Recipient
	token := "i1:11111111111111111111111111111111"
	if recipient {
		token = "i1:22222222222222222222222222222222"
	}
	if v.Link.WireGuard != nil {
		key := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
		a, b := key(1), key(2)
		if recipient {
			a, b = b, a
		}
		v.Link.WireGuard.LocalPublicKey, v.Link.WireGuard.PeerPublicKey = a, b
		if v.Link.Carrier == nil {
			v.Link.WireGuard.ProviderIncarnation = token
		}
	} else if v.Link.Carrier == nil {
		v.Link.IPsec = &protocol.STLIPsecLink{ProviderIncarnation: token}
	}
	if v.Link.Carrier != nil {
		v.Link.Carrier.ProviderIncarnation, v.Link.Carrier.Interface = token, "stl-test"
		if s := v.Link.Carrier.Spoof; s != nil {
			key := func(b byte) string { return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
			s.LocalPublicKey = key(1)
			if recipient {
				s.LocalPublicKey, s.PeerPublicKey = key(2), key(1)
			}
			s.BindIPv4, s.BindPort = v.Link.UnderlayLocal, s.ListenPort
			s.PrivateMTU = protocol.STLMTUPolicy{Mode: "auto"}
		}
	}
	return v
}
func (a *quickPairFixture) CreateReviewedQuickLink(_ context.Context, p protocol.STLQuickPairing, path string) (protocol.Resource, error) {
	a.creates++
	if a.fault == "no-effect" {
		return protocol.Resource{}, engine.NoEffect(errors.New("synthetic native no effect"))
	}
	if err := os.WriteFile(path, a.original, 0600); err != nil {
		return protocol.Resource{}, err
	}
	v := quickFixtureResult(p, p.Handoff.Sender)
	a.native[v.Key()] = v
	if a.fault == "lost-result" {
		return protocol.Resource{}, errors.New("synthetic native acknowledgement lost")
	}
	return v, nil
}
func (a *quickPairFixture) ImportReviewedQuickLink(_ context.Context, p protocol.STLQuickPairing, sender protocol.Resource, original []byte) (protocol.Resource, error) {
	a.imports++
	if a.fault == "no-effect" {
		return protocol.Resource{}, engine.NoEffect(errors.New("synthetic native no effect"))
	}
	v := quickFixtureResult(p, p.Handoff.Recipient)
	if !bytes.Equal(original, a.original) || !p.MatchesPair(sender, v) {
		return protocol.Resource{}, engine.NoEffect(errors.New("synthetic original mismatch"))
	}
	a.native[v.Key()] = v
	return v, nil
}
func (a *quickPairFixture) VerifyReviewedQuickLinkOriginal(_ context.Context, p protocol.STLQuickPairing, sender protocol.Resource, original []byte) error {
	if !p.MatchesCommittedSender(sender) || !bytes.Equal(original, a.original) {
		return errors.New("synthetic original mismatch")
	}
	return nil
}
func (a *quickPairFixture) RecoverReviewedQuickLinkSender(_ context.Context, p protocol.STLQuickPairing, original []byte, retained *protocol.Resource) (protocol.Resource, error) {
	a.recoveries++
	if (p.IPsec != nil || p.Carrier != nil) && retained == nil {
		return protocol.Resource{}, errors.New("provider recovery requires retained creator result")
	}
	v, ok := a.native[p.Handoff.Resource()]
	if !ok || !bytes.Equal(original, a.original) || retained != nil && !sameSpec(mustJSON(*retained), v) {
		return protocol.Resource{}, errors.New("synthetic recovery unavailable")
	}
	return v, nil
}

func quickPairFixtureSelection(mode, id string) protocol.STLQuickPairing {
	sel := protocol.HandoffSelection{ID: "pair-" + id, Sender: "a", Recipient: "b", Mode: mode, LinkID: id}
	p := protocol.STLQuickPairing{Handoff: sel}
	if mode == "wireguard" {
		p.WireGuard = &protocol.STLWireGuardCreate{LinkID: id, UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "10.1.0.1/30", Peer: "10.1.0.2/30", ListenPort: 51820, PeerPort: 51821, PeerKeepalive: 20}
	} else if mode == "ipsec" {
		p.IPsec = &protocol.STLIPsecCreate{STLIPsecEndpoint: protocol.STLIPsecEndpoint{LinkID: id, Encapsulation: "nat-t", UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "10.1.0.1/30", Peer: "10.1.0.2/30"}}
	} else {
		f := false
		c := &protocol.STLCarrierCreate{LinkID: id, UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "10.1.0.1/30", Peer: "10.1.0.2/30"}
		switch mode {
		case "wss":
			c.WSS = &protocol.STLWSSConfig{Role: "listen", TCPPort: 1443, TLSServerName: "fixture.example", PublicTLS: &f}
		case "quic":
			c.QUIC = &protocol.STLQUICConfig{Role: "dial", UDPPort: 1444, ForwardUDPPort: 51823, TLSServerName: "fixture.example", PublicHTTP3: &f}
		case "spoof":
			c.Local, c.Peer = "10.1.0.1/32", "10.1.0.2/32"
			c.Spoof = &protocol.STLSpoofCreate{ListenPort: 54100, PeerPort: 54101}
		case "masque":
			c.MASQUE = &protocol.STLMASQUEConfig{Role: "listen", TCPPort: 1445, TLSServerName: "fixture.example", PublicTLS: &f}
			c.Local, c.Peer = "10.1.0.1/32", "10.1.0.2/32"
		}
		if mode != "masque" && mode != "spoof" {
			c.WireGuard = &protocol.STLCarrierWireGuardCreate{ListenPort: 51820, PeerPort: 51821}
			if mode == "wss" {
				c.PeerForwardUDPPort = 51822
			}
		}
		p.Carrier = c
	}
	return p
}
func quickPairFixtureCommand(p protocol.STLQuickPairing, node, id string) protocol.Command {
	v, err := p.Reservation(node)
	if err != nil {
		panic(err)
	}
	return protocol.Command{Version: protocol.CommandSTLQuickPairingVersion, ID: id, Node: node, Epoch: "epoch-a", Actor: "fixture", Action: "ensure", Resource: v, QuickPairing: &protocol.STLQuickPairingOperation{Selection: p}}
}

func TestQuickPairingJournal(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"wireguard", "ipsec", "wss", "quic", "masque", "spoof"} {
		t.Run(mode, func(t *testing.T) {
			p := quickPairFixtureSelection(mode, "lnk_1234567890abcdef1234567890abcdef")
			original := fixtureHandoff(t, mode, p.Handoff.LinkID)
			a := &quickPairFixture{native: map[string]protocol.Resource{}, original: original}
			b := &quickPairFixture{native: map[string]protocol.Resource{}, original: original}
			root := t.TempDir()
			open := func(node string, adapter *quickPairFixture) *Journal {
				t.Helper()
				j, err := Open(ctx, filepath.Join(root, node+".db"), node, "epoch-a", engine.Registry{"stl": adapter})
				if err != nil {
					t.Fatal(err)
				}
				return j
			}
			ja, jb := open("a", a), open("b", b)
			defer func() { ja.Close(); jb.Close() }()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			run := func(j *Journal, c protocol.Command, state string) protocol.Receipt {
				t.Helper()
				r, err := j.Execute(ctx, c, "remote", nil)
				if err != nil || r.State != state || r.ValidateFor(c, "remote") != nil {
					t.Fatalf("unexpected pairing receipt: %v %+v", err, r)
				}
				return r
			}
			c := quickPairFixtureCommand(p, "a", "creator")
			sender := run(ja, c, "verified")
			if sender.QuickPairingResource == nil || !p.MatchesCommittedSender(*sender.QuickPairingResource) || a.creates != 1 {
				t.Fatal("native result missing")
			}
			assertSQLiteVersion(t, ja.db, journalCurrent)
			var spec []byte
			var managed bool
			must(ja.db.QueryRowContext(ctx, "SELECT managed,spec FROM resources WHERE key=?", c.Resource.Key()).Scan(&managed, &spec))
			if !managed || !sameSpec(spec, *sender.QuickPairingResource) {
				t.Fatal("reservation became managed spec")
			}
			ja.Close()
			ja = open("a", a)
			if replay := run(ja, c, "verified"); !sender.Equal(replay) || a.creates != 1 {
				t.Fatal("creator replayed")
			}
			record, err := ja.readHandoffSource(p.Handoff.ID)
			must(err)
			if record.Result == nil || !sameSpec(mustJSON(*record.Result), *sender.QuickPairingResource) {
				t.Fatal("creator result not bound to retained original")
			}
			key, err := jb.handoffKey(ctx)
			must(err)
			task := protocol.HandoffTask{Intent: protocol.HandoffIntent{HandoffSelection: p.Handoff, Epoch: c.Epoch, Actor: c.Actor}, RecipientKey: key.PublicKey().Bytes()}
			envelope, err := ja.sealHandoff(ctx, task)
			must(err)
			task.Envelope = &envelope
			delivery, err := jb.openHandoff(ctx, task, key)
			must(err)
			recipient := quickPairFixtureCommand(p, "b", "import")
			recipient.QuickPairing.SourceOperation = c.ID
			recipient.QuickPairing.Sender = sender.QuickPairingResource
			recipient.QuickPairing.Delivery = &delivery
			got := run(jb, recipient, "verified")
			if got.QuickPairingResource == nil || !p.MatchesPair(*sender.QuickPairingResource, *got.QuickPairingResource) || b.imports != 1 {
				t.Fatal("recipient result mismatch")
			}
			must(jb.db.QueryRowContext(ctx, "SELECT managed,spec FROM resources WHERE key=?", recipient.Resource.Key()).Scan(&managed, &spec))
			if !managed || !sameSpec(spec, *got.QuickPairingResource) {
				t.Fatal("recipient exact managed spec missing")
			}
			if replay := run(jb, recipient, "verified"); !got.Equal(replay) || b.imports != 1 {
				t.Fatal("recipient replayed")
			}
			inspect := protocol.Command{ID: "inspect", Node: "b", Epoch: c.Epoch, Actor: c.Actor, Action: "inspect", Resource: *got.QuickPairingResource}
			inspect.Version = inspect.WireVersion()
			run(jb, inspect, "verified")
			again := recipient
			again.ID = "new-import"
			run(jb, again, "rejected")
			if b.imports != 1 {
				t.Fatal("new operation adopted an already managed resource")
			}
		})
	}
	t.Log("QUICK_PAIRING_JOURNAL_PASS")
}

func TestQuickPairingJournalRecovery(t *testing.T) {
	ctx := context.Background()
	for _, fault := range []string{"no-effect", "lost-result", "interrupted", "interrupted-before-native"} {
		t.Run(fault, func(t *testing.T) {
			p := quickPairFixtureSelection("wireguard", "lnk_1234567890abcdef1234567890abcdef")
			a := &quickPairFixture{native: map[string]protocol.Resource{}, original: fixtureHandoff(t, p.Handoff.Mode, p.Handoff.LinkID), fault: fault}
			path := filepath.Join(t.TempDir(), "journal.db")
			open := func() *Journal {
				t.Helper()
				j, err := Open(ctx, path, "a", "epoch-a", engine.Registry{"stl": a})
				if err != nil {
					t.Fatal(err)
				}
				return j
			}
			j := open()
			defer func() { j.Close() }()
			c := quickPairFixtureCommand(p, "a", "creator")
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			run := func(c protocol.Command, state string) protocol.Receipt {
				t.Helper()
				r, err := j.Execute(ctx, c, "remote", nil)
				if err != nil || r.State != state || r.ValidateFor(c, "remote") != nil {
					t.Fatalf("unexpected result: %v %+v", err, r)
				}
				return r
			}
			switch fault {
			case "no-effect":
				run(c, "rejected")
			case "lost-result":
				run(c, "uncertain")
				run(c, "uncertain")
				reconcile := c
				reconcile.ID, reconcile.Action = "reconcile", "reconcile"
				run(reconcile, "verified")
				if r := run(c, "verified"); r.QuickPairingResource == nil || a.recoveries != 1 {
					t.Fatal("exact old result not recovered")
				}
			default:
				tx, err := j.db.BeginTx(ctx, nil)
				must(err)
				_, err = tx.ExecContext(ctx, "INSERT INTO resources(key,pending) VALUES(?,?)", c.Resource.Key(), operationKey("remote", c.ID))
				must(err)
				if reason, err := reserveInstanceClaims(ctx, tx, c.Resource, a, false); err != nil || reason != "" {
					t.Fatal(reason, err)
				}
				must(insertOperation(ctx, tx, c, "remote", "pending"))
				must(tx.Commit())
				if fault == "interrupted" {
					dest, err := j.generatedHandoffDestination(ctx, p.Handoff)
					must(err)
					_, err = a.CreateReviewedQuickLink(ctx, p, dest)
					must(err)
				}
				j.Close()
				j = open()
				if fault == "interrupted" {
					run(c, "verified")
					if a.recoveries != 1 || a.creates != 1 {
						t.Fatal("restart recreated original")
					}
				} else {
					run(c, "rejected")
					if a.creates != 0 {
						t.Fatal("restart generated replacement without original")
					}
				}
			}
			var pending any
			must(j.db.QueryRowContext(ctx, "SELECT pending FROM resources WHERE key=?", c.Resource.Key()).Scan(&pending))
			if pending != nil {
				t.Fatal("settled pairing retained pending")
			}
			if fault == "no-effect" || fault == "interrupted-before-native" {
				var claims int
				must(j.db.QueryRowContext(ctx, "SELECT count(*) FROM claims WHERE resource=?", c.Resource.Key()).Scan(&claims))
				if claims != 0 {
					t.Fatal("no-effect pairing retained claims")
				}
			}
		})
	}
	t.Log("QUICK_PAIRING_JOURNAL_RECOVERY_PASS")
}

// The native creator returned its verified result, but the additional
// Journal readback failed. Preserve that result across an offline
// snapshot; do not make a new creator or deliver before durable success.
func TestQuickPairingRetainedResultRecovery(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	path := filepath.Join(root, "journal.db")
	p := quickPairFixtureSelection("ipsec", "lnk_1234567890abcdef1234567890abcde5")
	original := fixtureHandoff(t, p.Handoff.Mode, p.Handoff.LinkID)
	a := &quickPairFixture{native: map[string]protocol.Resource{}, original: original, fault: "readback-unavailable"}
	b := &quickPairFixture{native: map[string]protocol.Resource{}, original: original}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	open := func(path, node string, adapter *quickPairFixture) *Journal {
		t.Helper()
		j, err := Open(ctx, path, node, "epoch-a", engine.Registry{"stl": adapter})
		must(err)
		return j
	}
	ja := open(path, "a", a)
	defer func() {
		if ja != nil {
			ja.Close()
		}
	}()
	jb := open(filepath.Join(root, "recipient.db"), "b", b)
	defer jb.Close()
	c := quickPairFixtureCommand(p, "a", "creator")
	r, err := ja.Execute(ctx, c, "remote", nil)
	must(err)
	if r.State != "uncertain" || a.creates != 1 {
		t.Fatal("did not reproduce post-create readback failure", r.State)
	}
	rec, err := ja.readHandoffSource(p.Handoff.ID)
	if err != nil || rec.Result == nil || !p.MatchesCommittedSender(*rec.Result) {
		t.Fatal("verified native creator output lost after readback error", err)
	}
	key, err := jb.handoffKey(ctx)
	must(err)
	task := protocol.HandoffTask{Intent: protocol.HandoffIntent{HandoffSelection: p.Handoff, Epoch: c.Epoch, Actor: c.Actor}, RecipientKey: key.PublicKey().Bytes()}
	if _, err = ja.sealHandoff(ctx, task); err == nil {
		t.Fatal("uncertain creator published before durable verification")
	}
	ja.Close()
	ja = nil
	archive := filepath.Join(root, "archive")
	manifest, err := BackupOfflineState(ctx, path, "a", "epoch-a", archive)
	must(err)
	restored := filepath.Join(root, "restored")
	view, err := StageOfflineManagement(ctx, archive, restored, manifest)
	must(err)
	if view.Evidence == nil || len(view.Evidence.Operations) != 1 {
		t.Fatal("restored management evidence unavailable", view.FailureStage, view.FailureClass)
	}
	op := view.Evidence.Operations[0]
	if op.Identity.ID != c.ID || op.Identity.Source != "remote" || op.Fingerprint != c.Fingerprint() || op.State != "uncertain" {
		t.Fatal("restored operation evidence differs", op)
	}
	a.fault = ""
	ja = open(filepath.Join(restored, "journal.db"), "a", a)
	reconcile := c
	reconcile.ID, reconcile.Action = "reconcile", "reconcile"
	r, err = ja.Execute(ctx, reconcile, "remote", nil)
	must(err)
	if r.State != "verified" {
		t.Fatal("retained original did not recover", r.State)
	}
	r, err = ja.Execute(ctx, c, "remote", nil)
	must(err)
	if r.State != "verified" || r.QuickPairingResource == nil || a.creates != 1 || a.recoveries != 1 {
		t.Fatal("original effect not reconciled exactly")
	}
	rec, err = ja.readHandoffSource(p.Handoff.ID)
	must(err)
	changed := rec
	changed.Fingerprint = c.ID + "-changed"
	if err := ja.verifiedGeneratedSource(ctx, changed); err == nil {
		t.Fatal("unrelated operation fingerprint accepted")
	}
	envelope, err := ja.sealHandoff(ctx, task)
	must(err)
	task.Envelope = &envelope
	receipt, err := jb.openHandoff(ctx, task, key)
	must(err)
	got, err := jb.receivedHandoffOriginal(ctx, receipt)
	must(err)
	defer clear(got)
	if !bytes.Equal(got, original) {
		t.Fatal("restored original changed")
	}
	t.Log("QUICK_PAIRING_RETAINED_RESULT_RECOVERY_PASS")
}

// An IPsec native effect that loses its creator result before it is
// retained cannot be certified from the public endpoints alone. Exercise
// the exact unresolved history through restart, compatible offline
// restore and an actual optional pre-feature SQLite reader.
func TestQuickPairingUncertainOriginalCompatibility(t *testing.T) {
	ctx := context.Background()
	for _, bound := range []bool{false, true} {
		name := "unbound"
		if bound {
			name = "bound"
		}
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			root := t.TempDir()
			path := filepath.Join(root, "journal.db")
			p := quickPairFixtureSelection("ipsec", "lnk_1234567890abcdef1234567890abcde6")
			p.Handoff.Sender, p.Handoff.Recipient = "node-a", "node-b"
			original := fixtureHandoff(t, p.Handoff.Mode, p.Handoff.LinkID)
			a := &quickPairFixture{native: map[string]protocol.Resource{}, original: original, fault: "lost-result"}
			open := func(path string) *Journal {
				t.Helper()
				j, err := Open(ctx, path, p.Handoff.Sender, "epoch-a", engine.Registry{"stl": a})
				must(err)
				return j
			}
			j := open(path)
			j.Close()
			generation := ""
			want := journalCurrent
			if bound {
				generation = protocol.Digest([]byte("quick-pairing-fixture-writer"))
				_, err := BindWriterGeneration(ctx, path, p.Handoff.Sender, "epoch-a", "", generation)
				must(err)
				want = journalRecovered
			}
			j = open(path)
			c := quickPairFixtureCommand(p, p.Handoff.Sender, "ambiguous-ipsec-creator")
			c.WriterGeneration = generation
			r, err := j.Execute(ctx, c, "remote", nil)
			must(err)
			if r.State != "uncertain" || r.QuickPairingResource != nil || a.creates != 1 {
				t.Fatal("ambiguous result promoted to success or repeated")
			}
			assertSQLiteVersion(t, j.db, want)
			before := j.generatedOriginal(p.Handoff.ID)
			if _, err = j.readHandoffSource(p.Handoff.ID); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unverified original published as source", err)
			}
			got, err := readHandoffPrivate(before)
			must(err)
			if !bytes.Equal(got, original) {
				t.Fatal("original not retained")
			}
			clear(got)
			j.Close()
			archive := filepath.Join(root, "archive")
			manifest, err := BackupOfflineState(ctx, path, p.Handoff.Sender, "epoch-a", archive)
			must(err)
			if manifest.Components[0].SchemaVersion != want {
				t.Fatal("backup lost compatibility marker")
			}
			restored := filepath.Join(root, "restored")
			view, err := StageOfflineManagement(ctx, archive, restored, manifest)
			must(err)
			if view.Evidence == nil || view.Evidence.WriterGeneration != generation || len(view.Evidence.Operations) != 1 {
				t.Fatal("retained operation evidence unavailable", view.FailureStage, view.FailureClass)
			}
			op := view.Evidence.Operations[0]
			if op.Identity.ID != c.ID || op.Fingerprint != c.Fingerprint() || op.State != "uncertain" {
				t.Fatal("original retained evidence changed", op)
			}
			staged := filepath.Join(restored, "journal.db")
			j = open(staged)
			defer j.Close()
			assertSQLiteVersion(t, j.db, want)
			a.fault = ""
			reconcile := c
			reconcile.ID, reconcile.Action = "ambiguous-ipsec-reconcile", "reconcile"
			rr, err := j.Execute(ctx, reconcile, "remote", nil)
			must(err)
			if rr.State != "rejected" {
				t.Fatal("unproven native original-result binding accepted", rr.State)
			}
			replay, err := j.Execute(ctx, c, "remote", nil)
			must(err)
			if !r.Equal(replay) || replay.State != "uncertain" || a.creates != 1 {
				t.Fatal("uncertain creator history changed or native effect repeated")
			}
			another := c
			another.ID = "ambiguous-ipsec-new"
			next, err := j.Execute(ctx, another, "remote", nil)
			must(err)
			if next.State != "rejected" || a.creates != 1 {
				t.Fatal("unresolved effect allowed replacement")
			}
			tx, err := j.db.BeginTx(ctx, nil)
			must(err)
			state, err := readState(ctx, tx, c.Resource.Key())
			must(err)
			must(tx.Commit())
			if state.Managed || state.Pending.String != operationKey("remote", c.ID) {
				t.Fatal("unresolved pending authority changed")
			}
			got, err = readHandoffPrivate(j.generatedOriginal(p.Handoff.ID))
			must(err)
			defer clear(got)
			if !bytes.Equal(got, original) {
				t.Fatal("original changed during restore or recovery attempt")
			}
			t.Log("QUICK_PAIRING_UNCERTAIN_COMPATIBILITY_PASS", name)
		})
	}
}

func (a *quickPairFixture) ReconcileSpoofSender(_ context.Context, p protocol.STLQuickPairing, original []byte, _ *protocol.Resource, explicit bool) (protocol.Resource, error) {
	a.recoveries++
	v, ok := a.native[p.Handoff.Resource()]
	if !ok || !explicit || !bytes.Equal(original, a.original) {
		return protocol.Resource{}, errors.New("unconfirmed")
	}
	return v, nil
}
func (a *quickPairFixture) ReconcileSpoofRecipient(context.Context, protocol.STLQuickPairing, protocol.Resource, []byte, bool) (protocol.Resource, error) {
	return protocol.Resource{}, errors.New("unexpected recipient recovery")
}
func TestSpoofJournalLostResult(t *testing.T) {
	ctx := t.Context()
	p := quickPairFixtureSelection("spoof", "lnk_1234567890abcdef1234567890abcdef")
	a := &quickPairFixture{native: map[string]protocol.Resource{}, original: fixtureHandoff(t, p.Handoff.Mode, p.Handoff.LinkID), fault: "lost-result"}
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), "a", "epoch-a", engine.Registry{"stl": a})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	c := quickPairFixtureCommand(p, "a", "creator")
	if !c.ResourceFeatureSupported(protocol.ResourceFeatures()) || c.ResourceFeatureSupported(slices.DeleteFunc(protocol.ResourceFeatures(), func(x string) bool { return x == protocol.ResourceFeatureSTLSpoofSetup })) {
		t.Fatal("provider negotiation")
	}
	run := func(c protocol.Command, want string) {
		t.Helper()
		r, err := j.Execute(ctx, c, "remote", nil)
		if err != nil || r.State != want || r.ValidateFor(c, "remote") != nil {
			t.Fatal(r.State, err)
		}
	}
	run(c, "uncertain")
	run(c, "uncertain")
	path, err := j.generatedHandoffDestination(ctx, p.Handoff)
	if err != nil || os.Rename(path, path+".saved") != nil {
		t.Fatal("cannot exercise missing original")
	}
	missing := c
	missing.ID, missing.Action = "missing", "reconcile"
	r, err := j.Execute(ctx, missing, "remote", nil)
	if err != nil || r.State != "rejected" || bytes.Contains([]byte(r.Detail), []byte(filepath.Dir(path))) || a.creates != 1 || a.recoveries != 0 {
		t.Fatal("unsafe missing original recovery", r.State, err)
	}
	if err = os.Rename(path+".saved", path); err != nil {
		t.Fatal(err)
	}
	reconcile := c
	reconcile.ID, reconcile.Action = "recover", "reconcile"
	run(reconcile, "verified")
	run(c, "verified")
	if a.creates != 1 || a.recoveries != 1 {
		t.Fatal("unexpected repeated effect", a.creates, a.recoveries)
	}
}

func TestSpoofJournalPreflightReleasesClaims(t *testing.T) {
	ctx := t.Context()
	p := quickPairFixtureSelection("spoof", "lnk_1234567890abcdef1234567890abcdef")
	a := &quickPairFixture{native: map[string]protocol.Resource{}, fault: "no-effect"}
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), "a", "epoch-a", engine.Registry{"stl": a})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	c := quickPairFixtureCommand(p, "a", "creator")
	r, err := j.Execute(ctx, c, "remote", nil)
	if err != nil || r.State != "rejected" || a.creates != 1 {
		t.Fatal("preflight", err, r.State)
	}
	var claims int
	if err = j.db.QueryRowContext(ctx, "SELECT count(*) FROM claims WHERE resource=?", c.Resource.Key()).Scan(&claims); err != nil || claims != 0 {
		t.Fatal("reservation retained", err)
	}
}
