package engine

import (
	"bytes"
	"context"
	"errors"
	"io"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// ReadOriginalHandoff uses the existing private, no-symlink file boundary.
// Bytes are for local encryption/validation only; never a public response.
func ReadOriginalHandoff(path string) ([]byte, error) {
	f, err := openSTLHandoff(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// ProtectedHandoffReview is an opaque local selection. Its digest binds
// the original bytes independently of the provider's native confirmation.
// It is not a wire contract, central receipt, or authorization to mutate.
type ProtectedHandoffReview struct {
	mode, id, digest string
	wireguard        WireGuardPreview
	ipsec            IPsecPreview
	carrier          STLCarrierPreview
	spoof            *spoofSetupReview
}

// MatchesWireGuardRecipient compares the received provider preview with
// the reviewed endpoint inputs without exposing the native confirmation
// or inventing the recipient's eventual provider incarnation.
func (r ProtectedHandoffReview) MatchesWireGuardRecipient(want WireGuardCreate) bool {
	return r.mode == "wireguard" && want.matchesPublicResource(r.wireguard.Resource)
}

// ProtectedImportResult distinguishes a verified local native resource
// from a carrier invocation receipt. For carriers, the resource is populated
// only after independent active readback. Neither establishes Journal
// ownership or verifies the remote endpoint.
type ProtectedImportResult struct {
	Resource *protocol.Resource
	Carrier  *STLCarrierReceipt
}

func (s STL) ValidateProtectedHandoff(ctx context.Context, mode, id string, data []byte) error {
	_, err := s.PreviewProtectedHandoff(ctx, mode, id, data)
	return err
}

func validateProtectedHandoff(ctx context.Context, s carrierPairingCaller, mode, id string, data []byte) error {
	_, err := previewProtectedHandoff(ctx, s, mode, id, data)
	return err
}

func (s STL) PreviewProtectedHandoff(ctx context.Context, mode, id string, data []byte) (ProtectedHandoffReview, error) {
	if mode == protocol.STLModeSpoof {
		return s.previewSpoofSetup(ctx, id, data)
	}
	return previewProtectedHandoff(ctx, s, mode, id, data)
}

func previewProtectedHandoff(ctx context.Context, s carrierPairingCaller, mode, id string, data []byte) (ProtectedHandoffReview, error) {
	if len(data) == 0 || !protocol.ValidSTLLinkID(id) {
		return ProtectedHandoffReview{}, errors.New("select exact nonempty native handoff and Link")
	}
	if mode != "wireguard" && mode != "ipsec" && !carrierPairingMode(mode) {
		return ProtectedHandoffReview{}, errors.New("unsupported native handoff family")
	}
	op := "preview"
	if carrierPairingMode(mode) {
		op += "-" + mode
	}
	raw, err := s.pairingCall(ctx, bytes.NewReader(data), "link", op, "--stdin")
	if err != nil {
		return ProtectedHandoffReview{}, err
	}
	review := ProtectedHandoffReview{mode: mode, id: id, digest: protocol.Digest(data)}
	switch mode {
	case "wireguard":
		p, e := decodeWireGuardPreview(raw)
		if e == nil && p.Resource.Instance == id {
			review.wireguard = p
			return review, nil
		}
	case "ipsec":
		p, e := decodeIPsecPreview(raw)
		if e == nil && p.Endpoint.LinkID == id && p.Confirmation != "" {
			review.ipsec = p
			return review, nil
		}
	case "wss", "quic", "masque":
		p, e := decodeCarrierPreview(mode, raw)
		if e == nil && p.ID == id {
			review.carrier = p
			return review, nil
		}
	}
	return ProtectedHandoffReview{}, errors.New("native handoff does not match selected Link and mode")
}

type protectedHandoffImporter interface {
	carrierPairingCaller
	applyWireGuardHandoffReader(context.Context, io.ReadSeeker, WireGuardPreview, bool) (protocol.Resource, error)
	importIPsecReader(context.Context, io.ReadSeeker, IPsecPreview) (protocol.Resource, error)
}

// ImportProtectedHandoff consumes an already reviewed local byte snapshot.
// The caller must own the Journal admission and the snapshot lifetime.
// Existing native import paths perform the fresh preview and exact
// confirmation, with no regenerated offer, new credential or path reopen.
// An error is not evidence of absence; the caller must reconcile the
// original native effect, not fall back to create.
func (s STL) ImportProtectedHandoff(ctx context.Context, review ProtectedHandoffReview, original []byte, local STLCarrierLocalOptions) (ProtectedImportResult, error) {
	result, err := importProtectedHandoff(ctx, s, review, original, local)
	if err != nil || result.Carrier == nil {
		return result, err
	}
	return completeCarrierImportReadback(ctx, review, result, func(ctx context.Context, mode, id string) (protocol.Resource, error) {
		return s.readCarrierResource(ctx, mode, id, true)
	})
}

func importProtectedHandoff(ctx context.Context, s protectedHandoffImporter, review ProtectedHandoffReview, original []byte, local STLCarrierLocalOptions) (ProtectedImportResult, error) {
	if err := ctx.Err(); err != nil {
		return ProtectedImportResult{}, err
	}
	if !protocol.ValidSTLLinkID(review.id) || len(original) == 0 || protocol.Digest(original) != review.digest {
		return ProtectedImportResult{}, errors.New("original protected handoff differs from reviewed bytes")
	}
	if _, err := local.args(review.mode, "import"); err != nil {
		return ProtectedImportResult{}, err
	}
	f := bytes.NewReader(original)
	switch review.mode {
	case "wireguard":
		v, err := s.applyWireGuardHandoffReader(ctx, f, review.wireguard, false)
		if err != nil {
			return ProtectedImportResult{}, err
		}
		return ProtectedImportResult{Resource: &v}, nil
	case "ipsec":
		v, err := s.importIPsecReader(ctx, f, review.ipsec)
		if err != nil {
			return ProtectedImportResult{}, err
		}
		return ProtectedImportResult{Resource: &v}, nil
	case "wss", "quic", "masque":
		v, err := applyCarrierHandoffReader(ctx, s, review.mode, "import", f, review.carrier, local)
		if err != nil {
			return ProtectedImportResult{}, err
		}
		return ProtectedImportResult{Carrier: &v}, nil
	default:
		return ProtectedImportResult{}, errors.New("unsupported native handoff family")
	}
}

// MatchesQuickLinkRecipient compares the native local preview with the
// reviewed public selection and the sender's actual verified result.
// The latter is not guessed from the requested address or Link ID.
// The protected confirmation and original bytes remain local.
func (r ProtectedHandoffReview) MatchesQuickLinkRecipient(pair protocol.STLQuickPairing, sender protocol.Resource) bool {
	if r.mode != pair.Handoff.Mode || r.id != pair.Handoff.LinkID || !pair.MatchesSender(sender) {
		return false
	}
	switch r.mode {
	case "wireguard":
		return pair.MatchesPair(sender, r.wireguard.Resource)
	case "ipsec":
		return pair.IPsec.Recipient() == protocol.STLIPsecEndpoint(r.ipsec.Endpoint)
	case "wss", "quic", "masque":
		return matchesReviewedCarrierPreview(pair, r)
	case protocol.STLModeSpoof:
		return r.spoof != nil && r.spoof.matches(*pair.Carrier)
	}
	return false
}

// ImportReviewedQuickLink is the native operation adapter for a reviewed
// pairing with a previously verified sender output. The caller owns the
// ordinary durable admission and selects the exact retained original.
// It performs no second confirmation ceremony, retry or key generation.
func (s STL) ImportReviewedQuickLink(ctx context.Context, pair protocol.STLQuickPairing, sender protocol.Resource, original []byte) (protocol.Resource, error) {
	if pair.Handoff.Mode == protocol.STLModeSpoof {
		return importSpoofSetup(ctx, s, pair, sender, original)
	}
	if pair.Carrier != nil {
		return s.importReviewedCarrier(ctx, pair, sender, original)
	}
	return importReviewedQuickLink(ctx, s, pair, sender, original)
}

func importReviewedQuickLink(ctx context.Context, s protectedHandoffImporter, pair protocol.STLQuickPairing, sender protocol.Resource, original []byte) (protocol.Resource, error) {
	if !pair.MatchesSender(sender) {
		return protocol.Resource{}, NoEffect(errors.New("reviewed pairing differs from verified sender output"))
	}
	review, err := previewProtectedHandoff(ctx, s, pair.Handoff.Mode, pair.Handoff.LinkID, original)
	if err != nil {
		return protocol.Resource{}, NoEffect(err)
	}
	if !review.MatchesQuickLinkRecipient(pair, sender) {
		return protocol.Resource{}, NoEffect(errors.New("received original differs from reviewed pairing and sender output"))
	}
	result, err := importProtectedHandoff(ctx, s, review, original, STLCarrierLocalOptions{})
	if err != nil {
		return protocol.Resource{}, err
	}
	if result.Resource == nil || result.Carrier != nil || !pair.MatchesPair(sender, *result.Resource) {
		// Native invocation may already have changed the host. Do not
		// claim absence, recreate an offer or retry another effect.
		return protocol.Resource{}, errors.New("native import result unconfirmed; reconcile original pairing")
	}
	return *result.Resource, nil
}

// CreateReviewedQuickLink reuses the actual provider creator and verifies
// the resulting public endpoint. The original destination is chosen by
// the caller's existing local durable material/Journal boundary.
func (s STL) CreateReviewedQuickLink(ctx context.Context, pair protocol.STLQuickPairing, originalPath string) (protocol.Resource, error) {
	if err := pair.Validate(); err != nil {
		return protocol.Resource{}, err
	}
	var v protocol.Resource
	var err error
	switch {
	case pair.WireGuard != nil:
		v, err = s.CreateWireGuard(ctx, WireGuardCreate(*pair.WireGuard), originalPath)
	case pair.IPsec != nil:
		v, err = s.CreateIPsec(ctx, IPsecCreate{IPsecEndpoint: IPsecEndpoint(pair.IPsec.STLIPsecEndpoint), MTU: pair.IPsec.MTU}, originalPath)
	case pair.Handoff.Mode == protocol.STLModeSpoof:
		v, err = createSpoofSetup(ctx, s, pair, originalPath)
	case pair.Carrier != nil:
		v, err = s.createReviewedCarrier(ctx, pair, originalPath)
	}
	if err != nil {
		return protocol.Resource{}, err
	}
	if !pair.MatchesSender(v) {
		return protocol.Resource{}, errors.New("native creator result unconfirmed; preserve original and reconcile")
	}
	return v, nil
}

// CheckNewQuickPairing shares the provider's guarded new-link admission
// semantics. Exact existing native resources remain independently
// adoptable; a new paired ensure must not silently claim them.
func (s STL) CheckNewQuickPairing(ctx context.Context, pair protocol.STLQuickPairing) error {
	if err := pair.Validate(); err != nil {
		return err
	}
	if pair.Handoff.Mode == protocol.STLModeSpoof {
		if err := checkSpoofSetup(ctx, s, pair); err != nil {
			return err
		}
	} else if pair.Carrier != nil {
		if _, err := s.checkReviewedCarrierCapability(ctx, *pair.Carrier); err != nil {
			return err
		}
	}
	return s.checkNewQuickPairingIdentity(ctx, pair.Handoff.LinkID)
}

func (s STL) checkNewQuickPairingIdentity(ctx context.Context, id string) error {
	return checkNewQuickPairingIntent(s.savedIntent(ctx, id))
}

func checkNewQuickPairingIntent(i stlSavedIntent, err error) error {
	if err != nil {
		return err
	}
	if i.State != "absent" || i.RetainedIdentity == nil || *i.RetainedIdentity || len(i.PendingOperations) != 0 {
		return errors.New("selected Link has saved or retained native identity; use the existing exact recovery or adoption")
	}
	return nil
}

// Verify the original's native public preview against the actual sender.
// Native Create establishes the original IPsec material; public address
// equivalence alone is not evidence that an interrupted IPsec create
// committed that original.
func (s STL) VerifyReviewedQuickLinkOriginal(ctx context.Context, pair protocol.STLQuickPairing, sender protocol.Resource, original []byte) error {
	if pair.Handoff.Mode == protocol.STLModeSpoof {
		_, err := s.ReconcileSpoofSender(ctx, pair, original, &sender, false)
		return err
	}
	r, err := s.PreviewProtectedHandoff(ctx, pair.Handoff.Mode, pair.Handoff.LinkID, original)
	if err != nil {
		return err
	}
	if !r.MatchesQuickLinkRecipient(pair, sender) {
		return errors.New("original native pairing differs from verified sender")
	}
	return nil
}

// Recover a sender from the original material, not another Create.
// WireGuard's public keys in the provider preview bind both endpoints.
// IPsec requires retained creator readback because public endpoints
// cannot establish original PSK equivalence after an ambiguous effect.
func (s STL) RecoverReviewedQuickLinkSender(ctx context.Context, pair protocol.STLQuickPairing, original []byte, retained *protocol.Resource) (protocol.Resource, error) {
	if pair.Handoff.Mode == protocol.STLModeSpoof {
		return s.ReconcileSpoofSender(ctx, pair, original, retained, false)
	}
	if retained != nil {
		if !pair.MatchesCommittedSender(*retained) {
			return protocol.Resource{}, errors.New("retained creator result differs from reviewed pairing")
		}
		if err := s.VerifyReviewedQuickLinkOriginal(ctx, pair, *retained, original); err != nil {
			return protocol.Resource{}, err
		}
		o, err := s.Inspect(ctx, *retained)
		if err != nil || !o.Exact || !o.Present || !o.Owned {
			return protocol.Resource{}, errors.Join(errors.New("retained native creator result not verified"), err)
		}
		return *retained, nil
	}
	if err := pair.Validate(); err != nil {
		return protocol.Resource{}, err
	}
	if pair.Carrier != nil {
		// Released carrier Resume invokes ordinary Ensure, which may
		// change committed settings. Without the retained verified result
		// or a guarded original-sender witness, do not replay the effect.
		return protocol.Resource{}, errors.New("native carrier creator outcome lacks retained original-result evidence; preserve the original for exact provider reconciliation")
	}
	if pair.WireGuard == nil {
		return protocol.Resource{}, errors.New("native IPsec creator outcome lacks retained original-result evidence; preserve the original and inspect the provider recovery journal")
	}
	review, err := s.PreviewProtectedHandoff(ctx, pair.Handoff.Mode, pair.Handoff.LinkID, original)
	if err != nil {
		return protocol.Resource{}, err
	}
	expected := invertWireGuardPreview(review.wireguard.Resource)
	if !pair.MatchesSender(expected) || !review.MatchesQuickLinkRecipient(pair, expected) {
		return protocol.Resource{}, errors.New("original WireGuard pairing differs from selected creator")
	}
	actual, err := s.ReadWireGuardResource(ctx, pair.Handoff.LinkID)
	if err == nil && pair.MatchesCommittedSender(actual) && review.MatchesQuickLinkRecipient(pair, actual) {
		return actual, nil
	}
	// The provider owns exact original resume and its native admission.
	// Never fall back to a new creator or another original.
	actual, err = s.applyWireGuardHandoffReader(ctx, bytes.NewReader(original), review.wireguard, true)
	if err != nil {
		return protocol.Resource{}, err
	}
	if !pair.MatchesCommittedSender(actual) || !review.MatchesQuickLinkRecipient(pair, actual) {
		return protocol.Resource{}, errors.New("native original resume result unconfirmed")
	}
	return actual, nil
}
