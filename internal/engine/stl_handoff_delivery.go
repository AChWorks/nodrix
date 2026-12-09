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
}

// MatchesWireGuardRecipient compares the received provider preview with
// the reviewed endpoint inputs without exposing the native confirmation
// or inventing the recipient's eventual provider incarnation.
func (r ProtectedHandoffReview) MatchesWireGuardRecipient(want WireGuardCreate) bool {
	return r.mode == "wireguard" && want.matchesPublicResource(r.wireguard.Resource)
}

// ProtectedImportResult distinguishes Quick Link's verified native resource
// from a carrier's invocation receipt. Neither establishes Journal
// ownership. Carrier adoption still requires independent native readback.
type ProtectedImportResult struct {
	Resource *protocol.Resource
	Carrier  *STLCarrierReceipt
}

func (s STL) ValidateProtectedHandoff(ctx context.Context, mode, id string, data []byte) error {
	return validateProtectedHandoff(ctx, s, mode, id, data)
}

func validateProtectedHandoff(ctx context.Context, s carrierPairingCaller, mode, id string, data []byte) error {
	_, err := previewProtectedHandoff(ctx, s, mode, id, data)
	return err
}

func (s STL) PreviewProtectedHandoff(ctx context.Context, mode, id string, data []byte) (ProtectedHandoffReview, error) {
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
	return importProtectedHandoff(ctx, s, review, original, local)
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
