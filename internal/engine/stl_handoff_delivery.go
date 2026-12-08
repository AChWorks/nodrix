package engine

import (
	"bytes"
	"context"
	"errors"
	"io"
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

// ValidateProtectedHandoff delegates the original bytes to the native
// public preview. No private State parsing, config regeneration or import.
func (s STL) ValidateProtectedHandoff(ctx context.Context, mode, id string, data []byte) error {
	return validateProtectedHandoff(ctx, s, mode, id, data)
}

func validateProtectedHandoff(ctx context.Context, s carrierPairingCaller, mode, id string, data []byte) error {
	if len(data) == 0 {
		return errors.New("empty native handoff")
	}
	if mode != "wireguard" && mode != "ipsec" && !carrierPairingMode(mode) {
		return errors.New("unsupported native handoff family")
	}
	op := "preview"
	if carrierPairingMode(mode) {
		op += "-" + mode
	}
	raw, err := s.pairingCall(ctx, bytes.NewReader(data), "link", op, "--stdin")
	if err != nil {
		return err
	}
	switch mode {
	case "wireguard":
		p, e := decodeWireGuardPreview(raw)
		if e == nil && p.Resource.Instance == id {
			return nil
		}
	case "ipsec":
		p, e := decodeIPsecPreview(raw)
		if e == nil && p.Endpoint.LinkID == id && p.Confirmation != "" {
			return nil
		}
	case "wss", "quic", "masque":
		p, e := decodeCarrierPreview(mode, raw)
		if e == nil && p.ID == id {
			return nil
		}
	}
	return errors.New("native handoff does not match selected Link and mode")
}
