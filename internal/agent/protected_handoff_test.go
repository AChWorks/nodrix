package agent

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Synthetic native preview only. The file/HPKE/management transport,
// authorization, storage, retry and restart paths are real.
type handoffFixtureProvider struct{ routeFixtureEngine }
type handoffFixtureOffer struct{ Mode, Link, Material string }

func (p handoffFixtureProvider) ValidateProtectedHandoff(_ context.Context, mode, id string, raw []byte) error {
	var v handoffFixtureOffer
	if json.Unmarshal(raw, &v) != nil || v.Mode != mode || v.Link != id || v.Material == "" {
		return errors.New("invalid synthetic native preview")
	}
	return nil
}
func handoffFixtureRegistry() engine.Registry {
	return engine.Registry{"stl": &handoffFixtureProvider{routeFixtureEngine{state: map[string]bool{}}}}
}
func fixtureHandoff(t *testing.T, mode, id string) []byte {
	t.Helper()
	var secret [64]byte
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(handoffFixtureOffer{mode, id, protocol.Digest(secret[:])})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func TestProtectedHandoffLocalBindingAndReplay(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	registry := handoffFixtureRegistry()
	open := func(name string) *Journal {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		j, err := Open(ctx, filepath.Join(dir, "journal.db"), name, "epoch-a", registry)
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	a, b, c := open("a"), open("b"), open("c")
	defer a.Close()
	defer c.Close()
	defer func() { b.Close() }()
	k, err := b.handoffKey(ctx)
	must(err)
	foreignKey, err := c.handoffKey(ctx)
	must(err)
	const linkID = "lnk_11111111111111111111111111111111"
	for _, mode := range []string{"wireguard", "ipsec", "wss", "quic", "masque"} {
		sel := protocol.HandoffSelection{ID: "transfer-" + mode, Sender: "a", Recipient: "b", Mode: mode, LinkID: linkID}
		data := fixtureHandoff(t, mode, linkID)
		source := filepath.Join(root, mode+".offer")
		must(os.WriteFile(source, data, 0600))
		intent := protocol.HandoffIntent{HandoffSelection: sel, Epoch: "epoch-a", Actor: "local-uid:0"}
		task := protocol.HandoffTask{Intent: intent, RecipientKey: k.PublicKey().Bytes()}
		_, err = a.StageHandoffSource(ctx, HandoffSourceSelection{sel, source})
		must(err)
		_, err = a.StageHandoffSource(ctx, HandoffSourceSelection{sel, source})
		must(err)
		e, err := a.sealHandoff(ctx, task)
		must(err)
		if bytes.Contains(e.Ciphertext, data) || e.Binding.RecipientKeySHA256 != protocol.Digest(task.RecipientKey) {
			t.Fatal("plaintext or wrong key binding")
		}
		task.Envelope = &e
		if _, err = c.openHandoff(ctx, task, foreignKey); err == nil {
			t.Fatal("foreign node decrypted")
		}
		bad := task
		bad.RecipientKey = foreignKey.PublicKey().Bytes()
		badEnvelope := e
		badEnvelope.Binding.RecipientKeySHA256 = protocol.Digest(bad.RecipientKey)
		bad.Envelope = &badEnvelope
		if _, err = b.openHandoff(ctx, bad, foreignKey); err == nil {
			t.Fatal("substituted key decrypted")
		}
		bad = task
		bad.Intent.ID = "another-" + mode
		badEnvelope = e
		badEnvelope.Binding.Intent = bad.Intent
		bad.Envelope = &badEnvelope
		if _, err = b.openHandoff(ctx, bad, k); err == nil {
			t.Fatal("cross-transfer replay decrypted")
		}
		bad = task
		badEnvelope = e
		badEnvelope.Ciphertext = bytes.Clone(e.Ciphertext)
		badEnvelope.Ciphertext[len(badEnvelope.Ciphertext)-1] ^= 1
		bad.Envelope = &badEnvelope
		if _, err = b.openHandoff(ctx, bad, k); err == nil {
			t.Fatal("tampered ciphertext decrypted")
		}
		r, err := b.openHandoff(ctx, task, k)
		must(err)
		status, err := b.LocalHandoff(ctx, sel.ID)
		must(err)
		received, err := os.ReadFile(status.Path)
		must(err)
		if !bytes.Equal(received, data) || status.State != "received" || status.Receipt == nil || *status.Receipt != r {
			t.Fatal("original bytes or receipt not retained")
		}
		st, err := os.Stat(status.Path)
		must(err)
		if st.Mode().Perm() != 0600 {
			t.Fatal("offer permissions")
		}
		// Restart recipient: private key and exact receipt survive. No
		// second publication or overwrite on lost acknowledgment.
		b.Close()
		b = open("b")
		reloaded, err := b.handoffKey(ctx)
		must(err)
		if !k.Equal(reloaded) {
			t.Fatal("recipient key regenerated")
		}
		k = reloaded
		replay, err := b.openHandoff(ctx, task, k)
		must(err)
		if replay != r {
			t.Fatal("receipt replay differs")
		}
		// Import must bind the exact retained receipt and current writer,
		// not merely the Link ID or a historical local status/path.
		original, err := b.receivedHandoffOriginal(ctx, r)
		must(err)
		if !bytes.Equal(original, data) {
			t.Fatal("received snapshot differs from exact original")
		}
		for _, alter := range []func(*protocol.HandoffReceipt){
			func(v *protocol.HandoffReceipt) { v.EnvelopeSHA256 = protocol.Digest([]byte("different envelope")) },
			func(v *protocol.HandoffReceipt) { v.Binding.RecipientKeySHA256 = protocol.Digest([]byte("other key")) },
			func(v *protocol.HandoffReceipt) { v.Binding.Intent.Actor = "local-uid:1" },
			func(v *protocol.HandoffReceipt) { v.Binding.Intent.ID += "-other" },
			func(v *protocol.HandoffReceipt) { v.Binding.Intent.LinkID = "lnk_22222222222222222222222222222222" },
			func(v *protocol.HandoffReceipt) { v.Binding.Intent.Epoch = "other-epoch" },
			func(v *protocol.HandoffReceipt) { v.Binding.Intent.Recipient = "c" },
			func(v *protocol.HandoffReceipt) {
				v.Binding.Intent.WriterGeneration = protocol.Digest([]byte("other writer"))
			},
		} {
			wrong := r
			alter(&wrong)
			if got, err := b.receivedHandoffOriginal(ctx, wrong); err == nil || got != nil {
				t.Fatal("mismatched receipt exposed material")
			}
		}
		if got, err := a.receivedHandoffOriginal(ctx, r); err == nil || got != nil {
			t.Fatal("source selection accepted as received material")
		}
		if got, err := c.receivedHandoffOriginal(ctx, r); err == nil || got != nil {
			t.Fatal("foreign recipient received material")
		}
		oldWriter := b.writerGeneration
		b.writerGeneration = protocol.Digest([]byte("new writer"))
		if got, err := b.receivedHandoffOriginal(ctx, r); err == nil || got != nil {
			t.Fatal("historical receipt admitted under another writer")
		}
		historical, err := b.LocalHandoff(ctx, sel.ID)
		must(err)
		if historical.State != "received" {
			t.Fatal("historical read visibility changed")
		}
		b.writerGeneration = oldWriter
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		if got, err := b.receivedHandoffOriginal(canceled, r); err == nil || got != nil {
			t.Fatal("canceled snapshot read")
		}
		must(os.WriteFile(status.Path, []byte("changed local file"), 0600))
		if !bytes.Equal(original, data) {
			t.Fatal("subsequent file write changed bound snapshot")
		}
		clear(original)
		if got, err := b.receivedHandoffOriginal(ctx, r); !errors.Is(err, errHandoffOriginalChanged) || got != nil {
			t.Fatal("changed material accepted")
		}
		changedStatus, err := b.LocalHandoff(ctx, sel.ID)
		must(err)
		if changedStatus.State != "received_file_changed" {
			t.Fatal("changed original not reported")
		}
		if _, err = b.openHandoff(ctx, task, k); err == nil {
			t.Fatal("overwrote changed local original")
		}
		must(os.WriteFile(source, fixtureHandoff(t, mode, linkID), 0600))
		task.Envelope = nil
		if _, err = a.sealHandoff(ctx, task); err == nil {
			t.Fatal("changed source sealed")
		}
		if _, err = a.StageHandoffSource(ctx, HandoffSourceSelection{sel, source}); err == nil {
			t.Fatal("rebound source identity")
		}
	}
	t.Log("PROTECTED_HANDOFF_LOCAL_PASS five native families, HPKE context and key binding, exact protected files, tamper/replay/restart; synthetic native preview")
}

type handoffFixtureFault struct {
	base        http.RoundTripper
	losePublish atomic.Bool
	loseAck     atomic.Bool
	published   atomic.Int32
	acked       atomic.Int32
}

func (f *handoffFixtureFault) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := f.base.RoundTrip(r)
	if err == nil && response.StatusCode == 200 && r.Method == "POST" {
		lost := false
		switch r.URL.Path {
		case "/v1/protected-handoffs/publish":
			f.published.Add(1)
			lost = f.losePublish.Swap(false)
		case "/v1/protected-handoffs/ack":
			f.acked.Add(1)
			lost = f.loseAck.Swap(false)
		}
		if lost {
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
			return nil, io.ErrUnexpectedEOF
		}
	}
	return response, err
}
func testProtectedHandoffPG(t *testing.T, ctx context.Context, s *controller.Store, base string, pool *x509.CertPool, issue func(*testing.T, int64, x509.ExtKeyUsage) tls.Certificate) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	type endpoint struct {
		id, path string
		j        *Journal
		sync     *Syncer
		fault    *handoffFixtureFault
		cert     tls.Certificate
		cancel   func()
	}
	newNode := func(id string, serial int64) *endpoint {
		t.Helper()
		cert := issue(t, serial, x509.ExtKeyUsageClientAuth)
		dir := t.TempDir()
		secret := "private-handoff-fixture-enrollment-" + id
		join := filepath.Join(dir, "join")
		must(os.WriteFile(join, []byte(secret), 0600))
		must(s.Register(ctx, protocol.NodeRegistration{Node: id, CertificateSHA256: protocol.Digest(cert.Certificate[0]), JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
		path := filepath.Join(dir, "journal.db")
		j, err := Open(ctx, path, id, "epoch-a", handoffFixtureRegistry())
		must(err)
		sync, err := NewSyncer(j, SyncConfig{URL: base, JoinFile: join, TLS: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, RequestTimeout: 2 * time.Second, EffectTimeout: 2 * time.Second, PollInterval: 40 * time.Millisecond, Parallelism: 1})
		must(err)
		fault := &handoffFixtureFault{base: sync.client.Transport}
		sync.client.Transport = fault
		must(sync.session(ctx))
		n := &endpoint{id: id, path: path, j: j, sync: sync, fault: fault, cert: cert, cancel: func() {}}
		t.Cleanup(func() { n.cancel(); n.j.Close() })
		return n
	}
	a, b, c := newNode("handoff-a", 181), newNode("handoff-b", 182), newNode("handoff-c", 183)
	start := func(n *endpoint) {
		run, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); n.sync.Run(run) }()
		n.cancel = func() { cancel(); <-done }
	}
	stop := func(n *endpoint) { n.cancel(); n.cancel = func() {} }
	wait := func(f func() bool) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for ctx.Err() == nil && time.Now().Before(deadline) {
			if f() {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatal("protected delivery fixture did not reach expected state")
	}
	const linkID = "lnk_22222222222222222222222222222222"
	sel := protocol.HandoffSelection{ID: "fixture-handoff", Sender: a.id, Recipient: b.id, Mode: "wireguard", LinkID: linkID}
	source := filepath.Join(filepath.Dir(a.path), "original.offer")
	raw := fixtureHandoff(t, sel.Mode, sel.LinkID)
	must(os.WriteFile(source, raw, 0600))
	// Controller owner admission via actual Unix peer. The source and
	// recipient never disclose local file paths or private keys centrally.
	socket := filepath.Join(t.TempDir(), "owner.sock")
	owner := func(uid uint32) bool { return uid == uint32(os.Geteuid()) }
	server, l, err := localapi.Listen(socket, s.LocalWithOwnerCreation(3*time.Second, owner), owner)
	must(err)
	defer server.Close()
	defer l.Close()
	go server.Serve(l)
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}}
	defer client.CloseIdleConnections()
	prepare := func(v protocol.HandoffSelection, want int) controller.HandoffStatus {
		t.Helper()
		data, _ := json.Marshal(v)
		response, e := client.Post("http://owner/v1/protected-handoffs", "application/json", bytes.NewReader(data))
		must(e)
		defer response.Body.Close()
		if response.StatusCode != want {
			t.Fatal("owner handoff prepare status", response.StatusCode)
		}
		var out controller.HandoffStatus
		if want == 200 {
			must(json.NewDecoder(response.Body).Decode(&out))
		}
		return out
	}
	prepared := prepare(sel, 200)
	if prepared.State != "waiting_source" || prepared.Intent.HandoffSelection != sel {
		t.Fatal("wrong selected intent")
	}
	prepare(sel, 200)
	conflict := sel
	conflict.Recipient = c.id
	prepare(conflict, 409)
	// Source can be selected offline. Nothing is published until the
	// intended recipient advertises its own current key.
	_, err = a.j.StageHandoffSource(ctx, HandoffSourceSelection{sel, source})
	must(err)
	start(a)
	wait(func() bool { v, e := s.HandoffStatus(ctx, sel.ID); must(e); return v.State == "waiting_recipient_key" })
	// A third enrolled identity cannot request another node's tasks.
	foreignKey, err := c.j.handoffKey(ctx)
	must(err)
	poll := protocol.HandoffPoll{Version: protocol.Version, Node: c.id, Epoch: "epoch-a", PublicKey: foreignKey.PublicKey().Bytes()}
	var result protocol.HandoffPollResult
	must(c.sync.request(ctx, "POST", "/v1/protected-handoffs/poll", poll, &result))
	if result.Task != nil {
		t.Fatal("foreign node received task")
	}
	poll.Node = b.id
	if err = c.sync.request(ctx, "POST", "/v1/protected-handoffs/poll", poll, &result); err == nil {
		t.Fatal("foreign key registered for recipient")
	}
	// Real lost ACK after sender commit. Controller retains only sealed
	// bytes until recipient independently validates and publishes original.
	a.fault.losePublish.Store(true)
	key, err := b.j.handoffKey(ctx)
	must(err)
	poll.Node = b.id
	poll.PublicKey = key.PublicKey().Bytes()
	must(b.sync.request(ctx, "POST", "/v1/protected-handoffs/poll", poll, &result))
	wait(func() bool {
		v, e := s.HandoffStatus(ctx, sel.ID)
		must(e)
		return v.State == "waiting_recipient" && a.fault.published.Load() == 1
	})
	must(b.sync.request(ctx, "POST", "/v1/protected-handoffs/poll", poll, &result))
	if result.Task == nil || result.Task.Envelope == nil || bytes.Contains(result.Task.Envelope.Ciphertext, raw) {
		t.Fatal("missing sealed relay")
	}
	e := *result.Task.Envelope
	if err = c.sync.request(ctx, "POST", "/v1/protected-handoffs/publish", e, nil); err == nil {
		t.Fatal("foreign publication accepted")
	}
	wrong := protocol.HandoffReceipt{Binding: e.Binding, EnvelopeSHA256: e.Fingerprint()}
	if err = c.sync.request(ctx, "POST", "/v1/protected-handoffs/ack", wrong, nil); err == nil {
		t.Fatal("foreign acknowledgment accepted")
	}
	// Recipient durably writes the original, then loses its ACK. Normal
	// automatic poll drives delivery; sender does not resend/recreate.
	b.fault.loseAck.Store(true)
	start(b)
	wait(func() bool {
		v, e := s.HandoffStatus(ctx, sel.ID)
		must(e)
		return v.State == "received" && b.fault.acked.Load() == 1
	})
	stop(a)
	stop(b)
	local, err := b.j.LocalHandoff(ctx, sel.ID)
	must(err)
	got, err := os.ReadFile(local.Path)
	must(err)
	if !bytes.Equal(got, raw) || local.Receipt == nil || *local.Receipt != wrong {
		t.Fatal("recipient material or receipt differs")
	}
	// Restart recipient journal/worker with the same on-disk key and
	// original; no new data effect on an already acknowledged transfer.
	b.j.Close()
	b.j, err = Open(ctx, b.path, b.id, "epoch-a", handoffFixtureRegistry())
	must(err)
	b.sync.j = b.j
	recovered, err := b.j.handoffKey(ctx)
	must(err)
	if !key.Equal(recovered) {
		t.Fatal("restart changed recipient identity")
	}
	must(b.sync.request(ctx, "POST", "/v1/protected-handoffs/ack", wrong, nil))
	must(a.sync.request(ctx, "POST", "/v1/protected-handoffs/publish", e, nil))
	poll.After = ""
	result = protocol.HandoffPollResult{}
	must(b.sync.request(ctx, "POST", "/v1/protected-handoffs/poll", poll, &result))
	if result.Task != nil {
		t.Fatal("delivered ciphertext served again")
	}
	status, err := s.HandoffStatus(ctx, sel.ID)
	must(err)
	encoded, _ := json.Marshal(status)
	if status.State != "received" || status.Receipt == nil || *status.Receipt != wrong || bytes.Contains(encoded, raw) || bytes.Contains(encoded, []byte(source)) || bytes.Contains(encoded, []byte("ciphertext")) {
		t.Fatal("nonsecret central receipt contract")
	}
	// Recipient key replacement before delivery exposes a recoverable
	// state, not automatic decryption using another identity.
	next := sel
	next.ID = "fixture-key-change"
	prepare(next, 200)
	_, err = a.j.StageHandoffSource(ctx, HandoffSourceSelection{next, source})
	must(err)
	start(a)
	wait(func() bool { v, e := s.HandoffStatus(ctx, next.ID); must(e); return v.State == "waiting_recipient" })
	replacement, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(err)
	poll.PublicKey = replacement.PublicKey().Bytes()
	result = protocol.HandoffPollResult{}
	must(b.sync.request(ctx, "POST", "/v1/protected-handoffs/poll", poll, &result))
	if result.Task != nil {
		t.Fatal("old envelope exposed to replacement key")
	}
	status, err = s.HandoffStatus(ctx, next.ID)
	must(err)
	if status.State != "recipient_key_changed" {
		t.Fatal("missing key continuity finding", status.State)
	}
	stop(a)
	// Re-advertising retained original key is enough to resume; no
	// artificial requirement for new source selection or new tunnel.
	poll.PublicKey = recovered.PublicKey().Bytes()
	must(b.sync.request(ctx, "POST", "/v1/protected-handoffs/poll", poll, &result))
	if result.Task == nil || result.Task.Intent.ID != next.ID {
		t.Fatal("original key failed to restore delivery")
	}
	r, err := b.j.openHandoff(ctx, *result.Task, recovered)
	must(err)
	must(b.sync.request(ctx, "POST", "/v1/protected-handoffs/ack", r, nil))
	status, err = s.HandoffStatus(ctx, next.ID)
	must(err)
	if status.State != "received" {
		t.Fatal("retained key recovery not verified")
	}
	// Explicit cancellation stops only future transfer; it preserves
	// known receipt state and does not erase original local material.
	cancelSel := sel
	cancelSel.ID = "fixture-cancel"
	prepare(cancelSel, 200)
	canceled, err := s.CancelHandoff(ctx, cancelSel.ID)
	must(err)
	if canceled.State != "canceled" || canceled.CanceledAt == nil {
		t.Fatal("cancel before publication")
	}
	canceledAgain, err := s.CancelHandoff(ctx, cancelSel.ID)
	must(err)
	if canceledAgain.State != "canceled" || !canceledAgain.CanceledAt.Equal(*canceled.CanceledAt) {
		t.Fatal("cancellation replay differs")
	}
	pending := sel
	pending.ID = "fixture-cancel-after-publication"
	prepare(pending, 200)
	_, err = a.j.StageHandoffSource(ctx, HandoffSourceSelection{pending, source})
	must(err)
	start(a)
	wait(func() bool { v, e := s.HandoffStatus(ctx, pending.ID); must(e); return v.State == "waiting_recipient" })
	stop(a)
	result = protocol.HandoffPollResult{}
	must(b.sync.request(ctx, "POST", "/v1/protected-handoffs/poll", poll, &result))
	if result.Task == nil || result.Task.Intent.ID != pending.ID {
		t.Fatal("missing pending cancellation fixture")
	}
	canceled, err = s.CancelHandoff(ctx, pending.ID)
	must(err)
	if canceled.State != "canceled_delivery_unconfirmed" {
		t.Fatal("cancellation incorrectly claimed no delivery")
	}
	var afterCancel protocol.HandoffPollResult
	must(b.sync.request(ctx, "POST", "/v1/protected-handoffs/poll", poll, &afterCancel))
	if afterCancel.Task != nil {
		t.Fatal("canceled transfer dispatched again")
	}
	// Exact receipt arriving after cancellation remains valid evidence.
	r, err = b.j.openHandoff(ctx, *result.Task, recovered)
	must(err)
	must(b.sync.request(ctx, "POST", "/v1/protected-handoffs/ack", r, nil))
	canceled, err = s.HandoffStatus(ctx, pending.ID)
	must(err)
	if canceled.State != "received" || canceled.CanceledAt == nil {
		t.Fatal("late verified receipt lost")
	}
	if _, err = os.Stat(source); err != nil {
		t.Fatal("source was removed")
	}
	t.Log("PROTECTED_HANDOFF_PG_MTLS_PASS real owner Unix, authenticated Agents, HPKE, lost publication and delivery ACK, exact local bytes, restart, foreign identity denial, key change and recovery; native preview synthetic")
}
