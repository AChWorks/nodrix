package agent

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Native preview is the only parser of protected provider bytes. The
// transport never regenerates, imports or interprets credential fields.
type handoffProvider interface {
	ValidateProtectedHandoff(context.Context, string, string, []byte) error
}

func (j *Journal) handoffProvider() handoffProvider {
	a, _ := j.adapterRegistry()["stl"].(handoffProvider)
	return a
}

// HandoffPreviewer is a local read-only validation hook. It is deliberately
// separate from EngineProvisioner: delivery is not native effect authority.
type HandoffPreviewer func(context.Context, string, string, []byte) error

func (j *Journal) ConfigureHandoffPreview(p HandoffPreviewer) {
	j.handoffPreview = p
}

func (j *Journal) supportsHandoffDelivery() bool {
	return j.handoffProvider() != nil || j.handoffPreview != nil
}

func (j *Journal) validateReceivedHandoff(ctx context.Context, mode, id string, data []byte) error {
	if p := j.handoffProvider(); p != nil {
		return p.ValidateProtectedHandoff(ctx, mode, id, data)
	}
	if j.handoffPreview != nil {
		return j.handoffPreview(ctx, mode, id, data)
	}
	return errors.New("native protected preview provider unavailable")
}

type HandoffSourceSelection struct {
	protocol.HandoffSelection
	Path string `json:"path"`
}
type localHandoffSource struct {
	HandoffSourceSelection
	Epoch            string
	WriterGeneration string
	Digest           string
	// A workflow-generated original is owned by the existing private
	// handoff sidecar. Store its relative identity, not a path that
	// becomes stale when a local backup is restored elsewhere.
	Generated   bool               `json:"generated,omitempty"`
	Result      *protocol.Resource `json:"result,omitempty"`
	Operation   string             `json:"operation,omitempty"`
	Fingerprint string             `json:"fingerprint,omitempty"`
}
type localHandoffReceipt struct {
	Receipt protocol.HandoffReceipt
	Digest  string // local original-file integrity, never sent centrally
}
type LocalHandoffStatus struct {
	Selection protocol.HandoffSelection `json:"selection"`
	State     string                    `json:"state"`
	Path      string                    `json:"path"`
	Receipt   *protocol.HandoffReceipt  `json:"receipt,omitempty"`
}

func (j *Journal) handoffDir() string { return j.path + ".handoffs" }
func handoffPrivateDir(path string) error {
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := privatefs.TrustedDirectory(path, uint32(os.Geteuid())); err != nil {
		return err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0077 != 0 {
		return errors.New("protected handoff directory must be private")
	}
	parent, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}
func readHandoffPrivate(path string) ([]byte, error) {
	// Journal-derived directories are owned/private. Open exact files
	// without following a final symlink, including the local key.
	if err := privatefs.TrustedDirectory(filepath.Dir(path), uint32(os.Geteuid())); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("invalid private handoff file")
	}
	return io.ReadAll(f)
}
func (j *Journal) handoffDirectories() error {
	if j.path == "" || !filepath.IsAbs(j.path) {
		return errors.New("owned journal path unavailable")
	}
	if err := handoffPrivateDir(j.handoffDir()); err != nil {
		return err
	}
	for _, name := range []string{"sources", "received"} {
		if err := handoffPrivateDir(filepath.Join(j.handoffDir(), name)); err != nil {
			return err
		}
	}
	return nil
}
func handoffWriteJSON(root *os.Root, name string, value any) error {
	return privatefs.WriteFile(root, name, 0600, func(w io.Writer) error { return json.NewEncoder(w).Encode(value) })
}
func handoffReadJSON(path string, out any) error {
	raw, err := readHandoffPrivate(path)
	if err != nil {
		return err
	}
	defer clear(raw)
	if localapi.DecodeDocument(bytes.NewReader(raw), out, true) != nil {
		return errors.New("invalid retained private handoff metadata")
	}
	return nil
}
func (j *Journal) handoffKey(ctx context.Context) (*ecdh.PrivateKey, error) {
	j.handoffMu.Lock()
	defer j.handoffMu.Unlock()
	if err := j.handoffDirectories(); err != nil {
		return nil, err
	}
	dir := filepath.Join(j.handoffDir(), "key")
	path := filepath.Join(dir, "x25519")
	raw, err := readHandoffPrivate(path)
	if err == nil {
		defer clear(raw)
		return ecdh.X25519().NewPrivateKey(raw)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// No replacement if an existing private key directory is incomplete.
	// A lost key is not silently regenerated under an existing identity.
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	_, err = privatefs.Publish(ctx, dir, "handoff.key", ".key-", func(root *os.Root, _ string) error {
		secret := key.Bytes()
		defer clear(secret)
		return privatefs.WriteFile(root, "x25519", 0600, func(w io.Writer) error { _, err := w.Write(secret); return err })
	})
	if err != nil {
		return nil, err
	}
	return key, nil
}
func (j *Journal) sourceDir(id string) string   { return filepath.Join(j.handoffDir(), "sources", id) }
func (j *Journal) receivedDir(id string) string { return filepath.Join(j.handoffDir(), "received", id) }

func (j *Journal) generatedOriginal(id string) string {
	return filepath.Join(j.handoffDir(), "originals", id, "offer")
}

func (j *Journal) sourceOriginalPath(record localHandoffSource) string {
	if record.Generated {
		return j.generatedOriginal(record.ID)
	}
	return record.Path
}

// The caller owns an exact already-admitted native creator selection.
// Allocate no new identity, secret or external path. If creation was
// interrupted the same private destination survives; the caller must
// reconcile the original and the native result before any further effect.
func (j *Journal) generatedHandoffDestination(ctx context.Context, sel protocol.HandoffSelection) (string, error) {
	if sel.Validate() != nil || sel.Sender != j.node {
		return "", errors.New("select exact generated native handoff and sender")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	j.handoffMu.Lock()
	defer j.handoffMu.Unlock()
	if err := j.handoffDirectories(); err != nil {
		return "", err
	}
	old, err := j.readHandoffSource(sel.ID)
	if err == nil {
		if !old.Generated || old.HandoffSelection != sel || old.Epoch != j.epoch || old.WriterGeneration != j.writerGeneration {
			return "", errors.New("transfer source already selected; reconcile existing original")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	path := j.generatedOriginal(sel.ID)
	if err := handoffPrivateDir(filepath.Dir(filepath.Dir(path))); err != nil {
		return "", err
	}
	if err := handoffPrivateDir(filepath.Dir(path)); err != nil {
		return "", err
	}
	return path, nil
}

func (j *Journal) readSourceOriginal(record localHandoffSource) ([]byte, error) {
	path := j.sourceOriginalPath(record)
	if record.Generated {
		return readHandoffPrivate(path)
	}
	return engine.ReadOriginalHandoff(path)
}
func (j *Journal) readHandoffSource(id string) (out localHandoffSource, err error) {
	if !protocol.ValidID(id) {
		return out, errors.New("invalid transfer identity")
	}
	err = handoffReadJSON(filepath.Join(j.sourceDir(id), "selection.json"), &out)
	if err == nil && (out.ID != id || out.HandoffSelection.Validate() != nil || out.Sender != j.node || out.Epoch != j.epoch || !protocol.ValidWriterGeneration(out.WriterGeneration) || !protocol.ValidDigest(out.Digest) || (out.Generated && out.Path != "") || (!out.Generated && (!filepath.IsAbs(out.Path) || out.Result != nil)) || (out.Result != nil && (out.Result.Validate() != nil || out.Result.Key() != out.Resource())) || !out.resultBindingValid()) {
		return localHandoffSource{}, errors.New("retained source selection differs")
	}
	return
}

func (r localHandoffSource) resultBindingValid() bool {
	if r.Result == nil {
		return r.Operation == "" && r.Fingerprint == ""
	}
	source, id, ok := strings.Cut(r.Operation, ":")
	return r.Generated && ok && (source == "remote" || source == "local") && protocol.ValidID(id) && protocol.ValidDigest(r.Fingerprint)
}

// Read retained metadata independently of current writer so historical
// local status remains inspectable. Effect admission additionally binds
// the exact expected receipt and current writer below.
func (j *Journal) readHandoffReceipt(id string) (out localHandoffReceipt, err error) {
	if !protocol.ValidID(id) {
		return out, errors.New("invalid transfer identity")
	}
	err = handoffReadJSON(filepath.Join(j.receivedDir(id), "receipt.json"), &out)
	if err == nil {
		r := out.Receipt
		if r.Validate() != nil || r.Binding.Intent.ID != id || r.Binding.Intent.Recipient != j.node || r.Binding.Intent.Epoch != j.epoch || !protocol.ValidDigest(out.Digest) {
			return localHandoffReceipt{}, errors.New("invalid received handoff identity")
		}
	}
	return
}

var errHandoffOriginalChanged = errors.New("retained received handoff changed")

func (j *Journal) readReceivedOriginal(record localHandoffReceipt) ([]byte, error) {
	data, err := readHandoffPrivate(filepath.Join(j.receivedDir(record.Receipt.Binding.Intent.ID), "offer"))
	if err != nil {
		return nil, err
	}
	if protocol.Digest(data) != record.Digest {
		clear(data)
		return nil, errHandoffOriginalChanged
	}
	return data, nil
}

// receivedHandoffOriginal returns the exact private byte snapshot for a
// reviewed receipt, never a path to reopen later. Callers own its lifetime
// and must clear it. This is a material binding, not native effect admission.
func (j *Journal) receivedHandoffOriginal(ctx context.Context, expected protocol.HandoffReceipt) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	i := expected.Binding.Intent
	if expected.Validate() != nil || i.Recipient != j.node || i.Epoch != j.epoch || i.WriterGeneration != j.writerGeneration {
		return nil, errors.New("received handoff does not match current recipient authority")
	}
	return j.readExpectedHandoffOriginal(expected)
}

func (j *Journal) readExpectedHandoffOriginal(expected protocol.HandoffReceipt) ([]byte, error) {
	record, err := j.readHandoffReceipt(expected.Binding.Intent.ID)
	if err != nil {
		return nil, err
	}
	if record.Receipt != expected {
		return nil, errors.New("received handoff differs from expected receipt")
	}
	return j.readReceivedOriginal(record)
}

// The local operator selects an existing original native file once.
// Persist only its exact local reference and digest, not a duplicate
// plaintext. Re-read/validate the same bytes before sealing; changing
// the file cannot silently substitute a different handoff.
func (j *Journal) StageHandoffSource(ctx context.Context, v HandoffSourceSelection) (LocalHandoffStatus, error) {
	return j.stageHandoffSource(ctx, localHandoffSource{HandoffSourceSelection: v}, nil)
}

// Bind the exact original generated by the already-admitted native
// creator. Native creation/readback and journal admission remain the
// caller's responsibility; this is only existing handoff publication.
func (j *Journal) stageGeneratedHandoffSource(ctx context.Context, sel protocol.HandoffSelection) (LocalHandoffStatus, error) {
	if _, err := j.generatedHandoffDestination(ctx, sel); err != nil {
		return LocalHandoffStatus{}, err
	}
	return j.stageHandoffSource(ctx, localHandoffSource{HandoffSourceSelection: HandoffSourceSelection{HandoffSelection: sel}, Generated: true}, nil)
}

// A provider-returned, verified creator result is retained with the
// exact admitted operation and original before further Journal readback.
// Delivery remains pending until that operation's receipt is verified.
func (j *Journal) stageGeneratedHandoffResult(ctx context.Context, c protocol.Command, source string, result protocol.Resource) error {
	if c.QuickPairing == nil || c.Action != "ensure" || c.Validate() != nil || c.ValidateSource(source) != nil {
		return errors.New("invalid admitted native creator")
	}
	pair := c.QuickPairing.Selection
	sel := pair.Handoff
	if _, err := j.generatedHandoffDestination(ctx, sel); err != nil {
		return err
	}
	if !pair.MatchesCommittedSender(result) {
		return errors.New("generated original has no exact native result")
	}
	record := localHandoffSource{HandoffSourceSelection: HandoffSourceSelection{HandoffSelection: sel}, Generated: true,
		Result: &result, Operation: operationKey(source, c.ID), Fingerprint: c.Fingerprint()}
	_, err := j.stageHandoffSource(ctx, record, &pair)
	return err
}

func (j *Journal) stageHandoffSource(ctx context.Context, record localHandoffSource, pair *protocol.STLQuickPairing) (LocalHandoffStatus, error) {
	v, generated, result := record.HandoffSourceSelection, record.Generated, record.Result
	if v.Mode == protocol.STLModeSpoof && (!generated || result == nil || pair == nil) {
		return LocalHandoffStatus{}, errors.New("select a verified native Setup Code creator")
	}
	if v.HandoffSelection.Validate() != nil || v.Sender != j.node || (generated && v.Path != "") || (!generated && !filepath.IsAbs(v.Path)) || !record.resultBindingValid() {
		return LocalHandoffStatus{}, errors.New("select exact sender and original private handoff")
	}
	p := j.handoffProvider()
	if p == nil {
		return LocalHandoffStatus{}, errors.New("native protected preview provider unavailable")
	}
	record.Epoch, record.WriterGeneration = j.epoch, j.writerGeneration
	data, err := j.readSourceOriginal(record)
	if err != nil {
		return LocalHandoffStatus{}, err
	}
	defer clear(data)
	if result != nil {
		a, ok := j.adapterRegistry()["stl"].(quickPairingAdapter)
		if !ok || pair == nil {
			return LocalHandoffStatus{}, errors.New("native pairing result verifier unavailable")
		}
		err = a.VerifyReviewedQuickLinkOriginal(ctx, *pair, *result, data)
	} else {
		err = p.ValidateProtectedHandoff(ctx, v.Mode, v.LinkID, data)
	}
	if err != nil {
		return LocalHandoffStatus{}, err
	}
	record.Digest = protocol.Digest(data)
	j.handoffMu.Lock()
	defer j.handoffMu.Unlock()
	if err = j.handoffDirectories(); err != nil {
		return LocalHandoffStatus{}, err
	}
	old, err := j.readHandoffSource(v.ID)
	if err == nil {
		if !bytes.Equal(mustJSON(old), mustJSON(record)) {
			return LocalHandoffStatus{}, errors.New("transfer source already bound to another original selection")
		}
		parent, err := os.Open(filepath.Dir(j.sourceDir(v.ID)))
		if err != nil {
			return LocalHandoffStatus{}, err
		}
		err = parent.Sync()
		parent.Close()
		if err != nil {
			return LocalHandoffStatus{}, err
		}
	} else if errors.Is(err, os.ErrNotExist) {
		_, err = privatefs.Publish(ctx, j.sourceDir(v.ID), "handoff.source", ".source-", func(root *os.Root, _ string) error {
			return handoffWriteJSON(root, "selection.json", record)
		})
		if err != nil {
			return LocalHandoffStatus{}, err
		}
	} else {
		return LocalHandoffStatus{}, err
	}
	return LocalHandoffStatus{Selection: v.HandoffSelection, State: "source_selected", Path: j.sourceOriginalPath(record)}, nil
}

// The local retained result can survive a failed follow-up observation.
// Only the exact settled Journal receipt makes it ready for delivery.
// Manual sources continue to use their existing explicit selection.
func (j *Journal) verifiedGeneratedSource(ctx context.Context, record localHandoffSource) error {
	if record.Result == nil {
		return nil
	}
	var state, fp string
	var command, raw []byte
	err := j.db.QueryRowContext(ctx, "SELECT state,fingerprint,command,receipt FROM operations WHERE id=?", record.Operation).Scan(&state, &fp, &command, &raw)
	if errors.Is(err, sql.ErrNoRows) || err == nil && state != "verified" {
		return os.ErrNotExist // normal pending source, not a transfer failure
	}
	if err != nil {
		return err
	}
	var c protocol.Command
	var r protocol.Receipt
	source, _, _ := strings.Cut(record.Operation, ":")
	if json.Unmarshal(command, &c) != nil || json.Unmarshal(raw, &r) != nil ||
		fp != record.Fingerprint || c.Fingerprint() != fp || operationKey(source, c.ID) != record.Operation ||
		c.Node != record.Sender || c.Epoch != record.Epoch || c.WriterGeneration != record.WriterGeneration ||
		c.Action != "ensure" || c.QuickPairing == nil || c.QuickPairing.Selection.Handoff != record.HandoffSelection ||
		r.State != "verified" || r.ValidateFor(c, source) != nil || r.QuickPairingResource == nil ||
		!sameSpec(mustJSON(*r.QuickPairingResource), *record.Result) {
		return errors.New("generated source differs from settled native creator receipt")
	}
	return nil
}

func (j *Journal) sealHandoff(ctx context.Context, t protocol.HandoffTask) (protocol.HandoffEnvelope, error) {
	var out protocol.HandoffEnvelope
	if t.Validate() != nil || t.Intent.Sender != j.node || t.Intent.Epoch != j.epoch || t.Intent.WriterGeneration != j.writerGeneration || t.Envelope != nil {
		return out, errors.New("invalid sender task")
	}
	selection := t.Intent.OriginalSelection()
	record, err := j.readHandoffSource(selection.ID)
	if err != nil {
		return out, err
	}
	writer := t.Intent.WriterGeneration
	if t.Intent.RecoveryOriginalID != "" {
		writer = t.Intent.RecoverySourceWriter
	}
	if record.HandoffSelection != selection || record.Epoch != t.Intent.Epoch || record.WriterGeneration != writer {
		return out, errors.New("source selection does not match authorized transfer")
	}
	if t.Intent.RecoveryOriginalID != "" {
		unlock := j.lockResource(record.Resource(), false)
		defer unlock()
		if err = j.checkRecoveryHandoffSource(ctx, t.Intent, record); err != nil {
			return out, err
		}
	} else if err = j.verifiedGeneratedSource(ctx, record); err != nil {
		return out, err
	}
	data, err := j.readSourceOriginal(record)
	if err != nil {
		return out, err
	}
	defer clear(data)
	if protocol.Digest(data) != record.Digest {
		return out, errors.New("selected original handoff changed; reconcile local selection")
	}
	p := j.handoffProvider()
	if p == nil {
		return out, errors.New("native protected preview provider unavailable")
	}
	if err = p.ValidateProtectedHandoff(ctx, record.Mode, record.LinkID, data); err != nil {
		return out, err
	}
	out.Binding = protocol.HandoffBinding{Intent: t.Intent, RecipientKeySHA256: protocol.Digest(t.RecipientKey)}
	info, err := out.Binding.Context()
	if err != nil {
		return out, err
	}
	pub, err := ecdh.X25519().NewPublicKey(t.RecipientKey)
	if err != nil {
		return out, err
	}
	key, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return out, err
	}
	out.Ciphertext, err = hpke.Seal(key, hpke.HKDFSHA256(), hpke.AES256GCM(), info, data)
	return out, err
}
func (j *Journal) openHandoff(ctx context.Context, t protocol.HandoffTask, key *ecdh.PrivateKey) (protocol.HandoffReceipt, error) {
	var receipt protocol.HandoffReceipt
	if t.Validate() != nil || t.Intent.Recipient != j.node || t.Intent.Epoch != j.epoch || t.Intent.WriterGeneration != j.writerGeneration || t.Envelope == nil || !bytes.Equal(t.RecipientKey, key.PublicKey().Bytes()) {
		return receipt, errors.New("invalid recipient task or key")
	}
	e := *t.Envelope
	receipt = protocol.HandoffReceipt{Binding: e.Binding, EnvelopeSHA256: e.Fingerprint()}
	info, err := e.Binding.Context()
	if err != nil {
		return receipt, err
	}
	priv, err := hpke.NewDHKEMPrivateKey(key)
	if err != nil {
		return receipt, err
	}
	data, err := hpke.Open(priv, hpke.HKDFSHA256(), hpke.AES256GCM(), info, e.Ciphertext)
	if err != nil {
		return receipt, errors.New("sealed handoff authentication failed")
	}
	defer clear(data)
	if err = j.validateReceivedHandoff(ctx, t.Intent.Mode, t.Intent.LinkID, data); err != nil {
		return receipt, err
	}
	record := localHandoffReceipt{Receipt: receipt, Digest: protocol.Digest(data)}
	j.handoffMu.Lock()
	defer j.handoffMu.Unlock()
	if err = j.handoffDirectories(); err != nil {
		return receipt, err
	}
	dir := j.receivedDir(t.Intent.ID)
	existing, err := j.readHandoffReceipt(t.Intent.ID)
	if err == nil {
		if existing != record {
			return receipt, errors.New("retained received handoff differs")
		}
		original, err := j.readReceivedOriginal(existing)
		if err != nil {
			return receipt, err
		}
		clear(original)
		// Re-establish parent durability if publication ACK was lost.
		parent, err := os.Open(filepath.Dir(dir))
		if err != nil {
			return receipt, err
		}
		defer parent.Close()
		return receipt, parent.Sync()
	}
	if !errors.Is(err, os.ErrNotExist) {
		return receipt, err
	}
	_, err = privatefs.Publish(ctx, dir, "handoff.receive", ".receive-", func(root *os.Root, _ string) error {
		if err := privatefs.WriteFile(root, "offer", 0600, func(w io.Writer) error { _, err := w.Write(data); return err }); err != nil {
			return err
		}
		return handoffWriteJSON(root, "receipt.json", record)
	})
	return receipt, err
}
func (j *Journal) LocalHandoff(ctx context.Context, id string) (LocalHandoffStatus, error) {
	return j.localHandoff(ctx, id, nil)
}
func (j *Journal) localHandoff(ctx context.Context, id string, authorize func(protocol.HandoffSelection) error) (LocalHandoffStatus, error) {
	if !protocol.ValidID(id) {
		return LocalHandoffStatus{}, errors.New("invalid transfer identity")
	}
	if err := ctx.Err(); err != nil {
		return LocalHandoffStatus{}, err
	}
	dir := j.receivedDir(id)
	received, err := j.readHandoffReceipt(id)
	if err == nil {
		r := received.Receipt
		if authorize != nil {
			if err = authorize(r.Binding.Intent.HandoffSelection); err != nil {
				return LocalHandoffStatus{}, err
			}
		}
		data, err := j.readReceivedOriginal(received)
		defer clear(data)
		state := "received"
		if errors.Is(err, errHandoffOriginalChanged) {
			state = "received_file_changed"
		} else if err != nil {
			return LocalHandoffStatus{}, err
		}
		return LocalHandoffStatus{Selection: r.Binding.Intent.HandoffSelection, State: state, Path: filepath.Join(dir, "offer"), Receipt: &r}, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return LocalHandoffStatus{}, err
	}
	source, err := j.readHandoffSource(id)
	if err != nil {
		return LocalHandoffStatus{}, err
	}
	if authorize != nil {
		if err = authorize(source.HandoffSelection); err != nil {
			return LocalHandoffStatus{}, err
		}
	}
	state := "source_selected"
	data, err := j.readSourceOriginal(source)
	if err != nil {
		state = "source_unavailable"
	} else {
		if protocol.Digest(data) != source.Digest {
			state = "source_file_changed"
		}
		clear(data)
	}
	return LocalHandoffStatus{Selection: source.HandoffSelection, State: state, Path: j.sourceOriginalPath(source)}, nil
}
func (j *Journal) registerHandoffLocal(m *http.ServeMux, policy Policy, timeout time.Duration) {
	m.HandleFunc("POST /v1/protected-handoffs/source", func(w http.ResponseWriter, r *http.Request) {
		var v HandoffSourceSelection
		if localapi.Decode(r, &v) != nil || v.HandoffSelection.Validate() != nil {
			localapi.Error(w, 400, errors.New("invalid original handoff selection"))
			return
		}
		uid, ok := localapi.UID(r.Context())
		if !ok || policy.Allows(uid, v.Resource(), "handoff-send") != nil {
			localapi.Error(w, 403, ErrLocalDenied)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		out, err := j.StageHandoffSource(ctx, v)
		if err != nil {
			localapi.Error(w, 422, errors.New("protected source unavailable or selection changed; inspect original local file and provider"))
			return
		}
		localapi.JSON(w, 200, out)
	})
	m.HandleFunc("GET /v1/protected-handoffs/local/{id}", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		uid, ok := localapi.UID(r.Context())
		if !ok {
			localapi.Error(w, 403, ErrLocalDenied)
			return
		}
		out, err := j.localHandoff(ctx, r.PathValue("id"), func(sel protocol.HandoffSelection) error { return policy.Allows(uid, sel.Resource(), "inspect") })
		if err != nil {
			// Do not disclose a protected local path to an unrelated reader.
			localapi.Error(w, 403, ErrLocalDenied)
			return
		}
		localapi.JSON(w, 200, out)
	})
}

// The authenticated management cycle offers a route to the same optional
// worker. File IO and HPKE never delay ordinary job/receipt admission.
type handoffOpportunity struct {
	route          int
	writerRecovery bool
}

func (s *Syncer) handoffOpportunity() handoffOpportunity {
	return handoffOpportunity{route: int(s.activeRoute.Load()), writerRecovery: slices.Contains(s.peerCommands.ResourceFeatures, protocol.ResourceFeatureSTLPairingWriterRecovery)}
}

func (s *Syncer) syncHandoff(ctx context.Context, ticket handoffOpportunity, after *string, key *ecdh.PrivateKey) error {
	var err error
	p := protocol.HandoffPoll{Version: protocol.Version, Node: s.j.node, Epoch: s.j.epoch, WriterGeneration: s.j.writerGeneration, PublicKey: key.PublicKey().Bytes(), After: *after, WriterRecovery: ticket.writerRecovery}
	client := s.managementClientAt(ticket.route)
	var out protocol.HandoffPollResult
	if err = s.requestVia(ctx, client, "POST", "/v1/protected-handoffs/poll", p, &out, nil); err != nil {
		return err
	}
	if out.Version != protocol.Version || out.Node != s.j.node || out.Epoch != s.j.epoch || out.WriterGeneration != s.j.writerGeneration {
		return errors.New("protected handoff response identity mismatch")
	}
	if out.Task == nil {
		*after = ""
		return nil
	}
	t := *out.Task
	if t.Validate() != nil || t.Intent.Epoch != s.j.epoch || t.Intent.WriterGeneration != s.j.writerGeneration {
		return errors.New("invalid protected transfer response")
	}
	*after = t.Intent.ID
	switch {
	case t.Intent.Sender == s.j.node && t.Envelope == nil:
		op, cancel := context.WithTimeout(ctx, s.c.EffectTimeout)
		e, err := s.j.sealHandoff(op, t)
		cancel()
		if errors.Is(err, os.ErrNotExist) {
			return nil
		} // source not yet selected
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				return diagnostic.Wrap("handoff.local.seal", err)
			}
			return diagnostic.Known("handoff.local.seal", "unavailable", errors.New("selected original native handoff unavailable or changed"))
		}
		return s.requestVia(ctx, client, "POST", "/v1/protected-handoffs/publish", e, nil, nil)
	case t.Intent.Recipient == s.j.node && t.Envelope != nil:
		op, cancel := context.WithTimeout(ctx, s.c.EffectTimeout)
		if s.j.handoffProvider() == nil && s.j.handoffPreview != nil {
			// A locally selected verified parser may have to be acquired.
			// This independent read-only worker must not inherit the
			// native resource effect deadline or block management.
			cancel()
			op, cancel = context.WithCancel(ctx)
		}
		r, err := s.j.openHandoff(op, t, key)
		cancel()
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				return diagnostic.Wrap("handoff.local.receive", err)
			}
			return diagnostic.Known("handoff.local.receive", "unavailable", errors.New("selected sealed handoff could not be verified or privately published"))
		}
		return s.requestVia(ctx, client, "POST", "/v1/protected-handoffs/ack", r, nil, nil)
	default:
		return errors.New("protected transfer assigned to different node")
	}
}
func (s *Syncer) runHandoffs(ctx context.Context) {
	after, lastFailure := "", ""
	var recipientKey *ecdh.PrivateKey
	for {
		select {
		case <-ctx.Done():
			return
		case ticket := <-s.handoffReady:
			var err error
			if recipientKey == nil {
				recipientKey, err = s.j.handoffKey(ctx)
				if err != nil {
					err = diagnostic.Known("handoff.local.key", "unavailable", errors.New("local protected handoff key unavailable"))
				}
			}
			if err == nil {
				err = s.syncHandoff(ctx, ticket, &after, recipientKey)
			}
			if err == nil {
				lastFailure = ""
				continue
			}
			if ctx.Err() != nil {
				return
			}
			key := syncFailureKey(err)
			if key != lastFailure {
				slog.WarnContext(ctx, "protected handoff synchronization unavailable", append([]any{"node", s.j.node, "handoff_cursor", after}, syncFailureAttrs(err)...)...)
				lastFailure = key
			}
		}
	}
}
