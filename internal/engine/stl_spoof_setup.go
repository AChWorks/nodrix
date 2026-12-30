package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Only STL parses a Setup Code or opens its provider-local Source inventory.
// V2 review is independent of both the v1 JSON envelope and Code schema.
type spoofSetupProvider interface {
	providerCapabilities(context.Context) (STLProviderCapabilities, error)
	providerCommandResult(context.Context, bool, ...string) ([]byte, error)
	savedIntent(context.Context, string) (stlSavedIntent, error)
	call(context.Context, []byte, ...string) (stlResult, error)
}

var (
	errSpoofCapabilities = errors.New("cannot verify the selected STL executable or read its setup capabilities")
	errSpoofUnsupported  = errors.New("selected provider lacks protected Spoof Setup Code review v2")
	errSpoofUnconfirmed  = errors.New("Spoof setup unconfirmed, preserve the original and reconcile the selected native Link")
	errSpoofMismatch     = errors.New("Spoof setup differs from the selected original, role or generation")
	errSpoofSnapshot     = errors.New("private local Spoof setup snapshot unavailable")
)

func supportsSpoofSetup(c STLProviderCapabilities, encap string) bool {
	m, ok := c.mode(protocol.STLModeSpoof, encap)
	return ok && c.IntentSchema == 1 && c.ResponseSchema == 1 && m.SetupReviewVersion == 2 &&
		m.CreateCommand == "create-spoof" && m.PairingFormat == "protected_spoof_setup" &&
		m.RoleSemantics == "creator_recipient_setup_only" && slices.Contains(m.PairingSchemas, 1) &&
		slices.Contains(m.UnderlayFamilies, "ipv4") && slices.Contains(m.LinkAddressFamilies, "ipv4")
}

func checkSpoofSetup(ctx context.Context, s spoofSetupProvider, p protocol.STLQuickPairing) error {
	if p.Handoff.Mode != protocol.STLModeSpoof {
		return errSpoofMismatch
	}
	v, err := p.Reservation(p.Handoff.Sender)
	if err != nil {
		return errSpoofMismatch
	}
	_, encap := v.Link.STLNativeMode()
	caps, err := s.providerCapabilities(ctx)
	if err != nil {
		return errSpoofCapabilities
	}
	if !supportsSpoofSetup(caps, encap) {
		return errSpoofUnsupported
	}
	return nil
}

// The native reader accepts a private regular file only. Never reopen an
// operator path, normalize the newline, or replace the durable Journal copy.
// Keep this disposable snapshot private and clean it up on every return.
func withSpoofSnapshot(data []byte, use func(string) error) (err error) {
	if len(data) == 0 {
		return errSpoofSnapshot
	}
	dir, e := os.MkdirTemp("", ".nodrix-setup-")
	if e != nil {
		return errSpoofSnapshot
	}
	var snapshot string
	defer func() {
		var fileErr error
		if snapshot != "" {
			fileErr = os.Remove(snapshot)
		}
		if os.Remove(dir) != nil || fileErr != nil {
			err = errors.Join(err, errors.New("private Spoof snapshot cleanup unconfirmed"))
		}
	}()
	if privatefs.TrustedDirectory(dir, uint32(os.Geteuid())) != nil {
		return errSpoofSnapshot
	}
	f, e := os.CreateTemp(dir, "original-")
	if e != nil {
		return errSpoofSnapshot
	}
	snapshot = f.Name()
	_, e = f.Write(data)
	if f.Close() != nil || e != nil {
		return errSpoofSnapshot
	}
	return use(snapshot)
}

type spoofSetupReview struct {
	Schema              int      `json:"schema_version"`
	ID                  string   `json:"link_id"`
	Operation           string   `json:"operation"`
	Phase               string   `json:"phase"`
	Role                string   `json:"role"`
	Proof               string   `json:"proof"`
	Retain              *bool    `json:"retain_original"`
	PeerVerified        *bool    `json:"peer_delivery_verified"`
	Confirmation        string   `json:"confirmation"`
	Creator             string   `json:"creator"`
	Recipient           string   `json:"recipient"`
	CreatorPrivate      string   `json:"creator_private"`
	RecipientPrivate    string   `json:"recipient_private"`
	CreatorAlternates   []string `json:"creator_alternates"`
	RecipientAlternates []string `json:"recipient_alternates"`
	Outer               string   `json:"outer"`
	stlProviderIdentity
	Evidence      *stlOperationEvidence `json:"evidence"`
	Provisioned   *bool                 `json:"provisioned"`
	PeerConnected *bool                 `json:"peer_connected"`
}

func spoofEndpoints(c protocol.STLCarrierCreate) (string, string) {
	return c.UnderlayLocal + ":" + strconv.Itoa(int(c.Spoof.ListenPort)), c.UnderlayPeer + ":" + strconv.Itoa(int(c.Spoof.PeerPort))
}

func (r spoofSetupReview) matches(c protocol.STLCarrierCreate) bool {
	a, b := spoofEndpoints(c)
	return r.ID == c.LinkID && r.Creator == a && r.Recipient == b &&
		r.CreatorPrivate+"/32" == c.Local && r.RecipientPrivate+"/32" == c.Peer &&
		r.Outer == c.Spoof.EffectiveOuter() && slices.Equal(r.CreatorAlternates, splitSpoofAlternates(c.Spoof.LocalAlternates)) &&
		slices.Equal(r.RecipientAlternates, splitSpoofAlternates(c.Spoof.PeerAlternates))
}

func splitSpoofAlternates(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// The only accepted public errors are authored from typed machine fields.
// Even a failed host operation can have published the original. Neither
// stdout, stderr, arbitrary phase names nor private paths leave this boundary.
func spoofSetupFailure(r spoofSetupReview, command, id string) error {
	if r.Schema != 1 || r.Operation != command || r.ID != "" && r.ID != id || r.Retain == nil ||
		r.PeerVerified == nil || *r.PeerVerified || r.Provisioned != nil || r.PeerConnected != nil || r.Confirmation != "" {
		return errSpoofUnconfirmed
	}
	if e := r.Evidence; e != nil && r.ID == id && *r.Retain && r.Role == "" && r.Proof == "" &&
		(command == "create-spoof" && r.Phase == "preflight_failed" || command == "import-spoof" && r.Phase == "reconciliation_required") &&
		(e.Stage == "preflight" || e.Stage == "inspect" || e.Stage == "plan") && e.HostMutation == "not_attempted" && e.DesiredState == "no_commit_attempted" && e.Rollback == "not_required" && e.CredentialProvision == "" {
		return NoEffect(errors.New("provider preflight rejected setup before credential or host mutation"))
	}
	switch r.Phase {
	case "input_rejected":
		// The provider sets retain before entering the publication transaction.
		if command == "create-spoof" && !*r.Retain && r.Evidence == nil && r.Role == "" && r.Proof == "" {
			return NoEffect(errors.New("provider rejected setup before publication"))
		}
	case "source_unavailable":
		// v2 rejects missing Source data before staging. Create has no ID
		// selected yet. Import retains the reviewed original on failure.
		if r.Evidence == nil && r.Proof == "" && r.Role == "" && (command == "create-spoof" && !*r.Retain && r.ID == "" ||
			command == "import-spoof" && *r.Retain && r.ID == id) {
			return NoEffect(errors.New("native Spoof Source inventory unavailable on this endpoint"))
		}
	case "conflicting", "retired":
		return errSpoofMismatch
	case "publication_uncertain", "published":
		return errors.New("Spoof Setup Code publication or provisioning incomplete, preserve all original material for local reconciliation")
	case "reconciliation_required":
		if r.Evidence != nil && r.Evidence.DesiredState == "committed" {
			return errors.New("native Spoof commit reported, verify active ownership against the original before proceeding")
		}
	}
	return errSpoofUnconfirmed
}

type spoofReviewGuard struct {
	recipient, role, phase string
	identity               stlProviderIdentity
}

func reviewSpoofSetup(ctx context.Context, s spoofSetupProvider, path, id, digest string, guard spoofReviewGuard) (spoofSetupReview, error) {
	role, phase, identity := guard.role, guard.phase, guard.identity
	args := []string{"link", "review-spoof", "--link-id", id, "--setup", path}
	if guard.recipient != "" {
		args = append(args, "--recipient", guard.recipient)
	}
	proof := "none"
	if role != "" {
		args = append(args, "--role", role, "--phase", phase)
		proof = "original_digest"
		if role == "recipient" {
			proof = "recipient_equivalent"
		}
		if phase == "committed" {
			if !identity.valid() || identity == (stlProviderIdentity{}) {
				return spoofSetupReview{}, errSpoofMismatch
			}
			args = append(args, "--revision", identity.Revision, "--incarnation", identity.Incarnation)
		}
	}
	raw, err := s.providerCommandResult(ctx, false, args...)
	var r spoofSetupReview
	if json.Unmarshal(raw, &r) != nil {
		return spoofSetupReview{}, errSpoofUnconfirmed
	}
	if err != nil {
		return spoofSetupReview{}, spoofSetupFailure(r, "review-spoof", id)
	}
	if r.Schema != 1 || r.Operation != "review-spoof" || r.ID != id || r.Phase != phase ||
		r.Proof != proof || r.Role != role || r.stlProviderIdentity != identity || r.Confirmation != digest ||
		r.Retain == nil || !*r.Retain || r.PeerVerified == nil || *r.PeerVerified || r.Evidence != nil ||
		r.Provisioned != nil || r.PeerConnected != nil || r.Creator == "" || r.Recipient == "" ||
		r.CreatorPrivate == "" || r.RecipientPrivate == "" || r.Outer == "" {
		return spoofSetupReview{}, errSpoofMismatch
	}
	return r, nil
}

func (s STL) previewSpoofSetup(ctx context.Context, id string, data []byte) (ProtectedHandoffReview, error) {
	var review ProtectedHandoffReview
	if !protocol.ValidSTLLinkID(id) {
		return review, errSpoofMismatch
	}
	caps, err := s.providerCapabilities(ctx)
	if err != nil {
		return review, errSpoofCapabilities
	}
	if !supportsSpoofSetup(caps, "udp") && !supportsSpoofSetup(caps, "native") {
		return review, errSpoofUnsupported
	}
	digest := protocol.Digest(data)
	err = withSpoofSnapshot(data, func(path string) error {
		r, e := reviewSpoofSetup(ctx, s, path, id, digest, spoofReviewGuard{phase: "preview"})
		if e != nil {
			return e
		}
		l := protocol.Link{Backend: protocol.STLModeSpoof, Carrier: &protocol.STLCarrierLink{Spoof: &protocol.STLSpoofConfig{OuterProtocol: r.Outer}}}
		_, encap := l.STLNativeMode()
		if !supportsSpoofSetup(caps, encap) {
			return errSpoofUnsupported
		}
		review = ProtectedHandoffReview{mode: protocol.STLModeSpoof, id: id, digest: digest, spoof: &r}
		return nil
	})
	return review, err
}

// No Source path, host network options or credentials are remote inputs.
// The v2 native effect requires the byte confirmation from the previous
// review. Only an initial creator may use the no-replace output option.
func applySpoofSetup(ctx context.Context, s spoofSetupProvider, c protocol.STLCarrierCreate, op, path, confirmation string) error {
	command := op + "-spoof"
	args := []string{"link", command}
	switch op {
	case "create":
		a, b := spoofEndpoints(c)
		args = append(args, "--link-id", c.LinkID, "--output", path, "--creator", a, "--recipient", b,
			"--creator-private", strings.TrimSuffix(c.Local, "/32"), "--recipient-private", strings.TrimSuffix(c.Peer, "/32"),
			"--outer", c.Spoof.EffectiveOuter())
		if c.Spoof.LocalAlternates != "" {
			args = append(args, "--creator-alts", c.Spoof.LocalAlternates)
		}
		if c.Spoof.PeerAlternates != "" {
			args = append(args, "--recipient-alts", c.Spoof.PeerAlternates)
		}
	case "import", "resume":
		if !protocol.ValidDigest(confirmation) {
			return errSpoofMismatch
		}
		args = append(args, "--setup", path, "--confirm", confirmation)
	default:
		return errSpoofMismatch
	}
	if c.MTU != nil && c.MTU.Mode == "manual" {
		args = append(args, "--mtu", strconv.Itoa(c.MTU.Bytes))
	}
	raw, err := s.providerCommandResult(ctx, true, args...)
	var r spoofSetupReview
	if json.Unmarshal(raw, &r) != nil {
		return errSpoofUnconfirmed
	}
	if err != nil {
		return spoofSetupFailure(r, command, c.LinkID)
	}
	if r.Schema != 1 || r.Operation != op || r.ID != c.LinkID || r.Provisioned == nil || !*r.Provisioned ||
		r.Retain == nil || !*r.Retain || r.PeerConnected == nil || *r.PeerConnected ||
		r.Evidence != nil || r.Phase != "" || r.PeerVerified != nil || r.Confirmation != "" || r.Role != "" || r.Proof != "" {
		return errSpoofUnconfirmed
	}
	return nil
}

// A pristine provider rejection can release a new reservation only
// when readback agrees. A pending continuation never takes this path.
func confirmSpoofRejection(ctx context.Context, s spoofSetupProvider, id, output string, err error) error {
	if !IsNoEffect(err) {
		return err
	}
	if output != "" {
		if _, e := os.Lstat(output); !errors.Is(e, os.ErrNotExist) {
			return errSpoofUnconfirmed
		}
	}
	i, e := s.savedIntent(ctx, id)
	if checkNewQuickPairingIntent(i, e) != nil || i.ID != id || len(i.RemovalReceipts) != 0 || len(i.RecoveryReceipts) != 0 {
		return errSpoofUnconfirmed
	}
	return err
}

func createSpoofSetup(ctx context.Context, s spoofSetupProvider, p protocol.STLQuickPairing, path string) (protocol.Resource, error) {
	var empty protocol.Resource
	if err := checkSpoofSetup(ctx, s, p); err != nil {
		return empty, NoEffect(err)
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || privatefs.TrustedDirectory(filepath.Dir(path), uint32(os.Geteuid())) != nil {
		return empty, NoEffect(errSpoofSnapshot)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return empty, NoEffect(errors.New("protected Spoof destination occupied or unavailable, preserve the existing original"))
	}
	if err := checkNewQuickPairingIntent(s.savedIntent(ctx, p.Handoff.LinkID)); err != nil {
		return empty, NoEffect(err)
	}
	if err := applySpoofSetup(ctx, s, *p.Carrier, "create", path, ""); err != nil {
		return empty, confirmSpoofRejection(ctx, s, p.Handoff.LinkID, path, err)
	}
	original, err := ReadOriginalHandoff(path)
	if err != nil {
		return empty, errSpoofUnconfirmed
	}
	defer clear(original)
	return reconcileSpoof(ctx, s, p, original, spoofRecovery{})
}

func importSpoofSetup(ctx context.Context, s spoofSetupProvider, p protocol.STLQuickPairing, sender protocol.Resource, original []byte) (v protocol.Resource, err error) {
	if !p.MatchesCommittedSender(sender) {
		return v, NoEffect(errSpoofMismatch)
	}
	if err = checkSpoofSetup(ctx, s, p); err != nil {
		return v, NoEffect(err)
	}
	digest := protocol.Digest(original)
	entered := false
	err = withSpoofSnapshot(original, func(path string) error {
		_, recipient := spoofEndpoints(*p.Carrier)
		r, e := reviewSpoofSetup(ctx, s, path, p.Handoff.LinkID, digest, spoofReviewGuard{recipient: recipient, phase: "preview"})
		if e != nil {
			return e
		}
		if !r.matches(*p.Carrier) {
			return errSpoofMismatch
		}
		if e = checkNewQuickPairingIntent(s.savedIntent(ctx, p.Handoff.LinkID)); e != nil {
			return e
		}
		entered = true
		if e = applySpoofSetup(ctx, s, *p.Carrier, "import", path, r.Confirmation); e != nil {
			return confirmSpoofRejection(ctx, s, p.Handoff.LinkID, "", e)
		}
		v, e = verifySpoofCommit(ctx, s, p, path, digest, spoofRecovery{sender: &sender})
		return e
	})
	if !entered {
		return v, NoEffect(err)
	}
	return v, err
}

// A retained creator result can only be verified against its own committed
// incarnation. A pending continuation needs an explicit reconciliation,
// never a transport retry. Neither path can issue another Create.
type spoofRecovery struct {
	sender       *protocol.Resource // recipient side only
	retained     *protocol.Resource // creator side only
	allowPending bool
}

func (s STL) ReconcileSpoofSender(ctx context.Context, p protocol.STLQuickPairing, original []byte, retained *protocol.Resource, allowPending bool) (protocol.Resource, error) {
	return reconcileSpoof(ctx, s, p, original, spoofRecovery{retained: retained, allowPending: allowPending})
}

func (s STL) ReconcileSpoofRecipient(ctx context.Context, p protocol.STLQuickPairing, sender protocol.Resource, original []byte, allowPending bool) (protocol.Resource, error) {
	return reconcileSpoof(ctx, s, p, original, spoofRecovery{sender: &sender, allowPending: allowPending})
}

func reconcileSpoof(ctx context.Context, s spoofSetupProvider, p protocol.STLQuickPairing, original []byte, selection spoofRecovery) (v protocol.Resource, err error) {
	if err = checkSpoofSetup(ctx, s, p); err != nil {
		return v, err
	}
	if selection.sender != nil && !p.MatchesCommittedSender(*selection.sender) || selection.retained != nil && !p.MatchesCommittedSender(*selection.retained) {
		return v, errSpoofMismatch
	}
	digest := protocol.Digest(original)
	err = withSpoofSnapshot(original, func(path string) error {
		var e error
		v, e = verifySpoofCommit(ctx, s, p, path, digest, selection)
		return e
	})
	return v, err
}

func verifySpoofCommit(ctx context.Context, s spoofSetupProvider, p protocol.STLQuickPairing, path, digest string, selection spoofRecovery) (protocol.Resource, error) {
	var empty protocol.Resource
	id := p.Handoff.LinkID
	_, recipient := spoofEndpoints(*p.Carrier)
	role, op := "creator", "resume"
	if selection.sender != nil {
		role, op = "recipient", "import"
	}
	i, err := s.savedIntent(ctx, id)
	if err != nil {
		return empty, errSpoofUnconfirmed
	}
	if i.State == "pending" {
		if !selection.allowPending || selection.retained != nil || i.RetainedIdentity == nil || !*i.RetainedIdentity || !slices.Equal(i.PendingOperations, []string{"spoof_setup"}) ||
			len(i.RemovalReceipts) != 0 || len(i.RecoveryReceipts) != 0 {
			return empty, errSpoofUnconfirmed
		}
		r, e := reviewSpoofSetup(ctx, s, path, id, digest, spoofReviewGuard{recipient: recipient, role: role, phase: "pending"})
		if e != nil {
			return empty, e
		}
		if !r.matches(*p.Carrier) {
			return empty, errSpoofMismatch
		}
		if e = applySpoofSetup(ctx, s, *p.Carrier, op, path, r.Confirmation); e != nil {
			return empty, e
		}
		i, err = s.savedIntent(ctx, id)
		if err != nil {
			return empty, errSpoofUnconfirmed
		}
	}
	v, err := carrierResource(i)
	if err != nil || len(i.RemovalReceipts) != 0 || len(i.RecoveryReceipts) != 0 ||
		selection.sender == nil && !p.MatchesCommittedSender(v) || selection.sender != nil && !p.MatchesPair(*selection.sender, v) {
		return empty, errSpoofMismatch
	}
	if selection.retained != nil {
		if !exactCarrierIntent(*selection.retained, i) {
			return empty, errSpoofMismatch
		}
		v = *selection.retained
	}
	r, err := reviewSpoofSetup(ctx, s, path, id, digest, spoofReviewGuard{recipient: recipient, role: role, phase: "committed", identity: i.Link.ProviderIdentity})
	if err != nil {
		return empty, err
	}
	if !r.matches(*p.Carrier) {
		return empty, errSpoofMismatch
	}
	// Review proves protected local State, never activation or peer delivery.
	// Read active ownership under the very same saved revision and incarnation.
	status, statusErr := s.call(ctx, nil, "link", "status", id)
	if statusErr != nil || !stlProviderActive(v, i, status) {
		return empty, errSpoofUnconfirmed
	}
	return v, nil
}
