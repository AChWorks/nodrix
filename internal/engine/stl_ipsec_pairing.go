package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Local public endpoint selection, never a request to accept PSK bytes.
type IPsecEndpoint struct {
	LinkID        string `json:"link_id"`
	Encapsulation string `json:"encapsulation"`
	UnderlayLocal string `json:"underlay_local"`
	UnderlayPeer  string `json:"underlay_peer"`
	Local         string `json:"local"`
	Peer          string `json:"peer"`
}

func (e IPsecEndpoint) validate() error {
	if !protocol.ValidSTLLinkID(e.LinkID) || ipsecMode(e.Encapsulation) == "" {
		return errors.New("select exact IPsec Link ID and native ESP or NAT-T")
	}
	return protocol.ValidateSTLIPv4Endpoints(e.UnderlayLocal, e.UnderlayPeer, e.Local, e.Peer)
}
func (e IPsecEndpoint) inverse() IPsecEndpoint {
	e.UnderlayLocal, e.UnderlayPeer = e.UnderlayPeer, e.UnderlayLocal
	e.Local, e.Peer = e.Peer, e.Local
	return e
}
func ipsecEndpoint(v protocol.Resource) IPsecEndpoint {
	_, encap := v.Link.STLNativeMode()
	return IPsecEndpoint{v.Instance, encap, v.Link.UnderlayLocal, v.Link.UnderlayPeer, v.Link.Local, v.Link.Peer}
}

type IPsecCreate struct {
	IPsecEndpoint
	MTU *protocol.STLMTUPolicy `json:"mtu,omitempty"`
}
type ipsecCreatorRequest struct {
	Schema    int                    `json:"schema_version"`
	ID        string                 `json:"link_id"`
	Encap     string                 `json:"encapsulation"`
	Underlay  wireGuardPair          `json:"underlay"`
	Addresses wireGuardPair          `json:"addresses"`
	MTU       *protocol.STLMTUPolicy `json:"mtu,omitempty"`
}

func (c IPsecCreate) request(cap STLProviderCapabilities) (ipsecCreatorRequest, error) {
	if err := c.IPsecEndpoint.validate(); err != nil {
		return ipsecCreatorRequest{}, err
	}
	m, ok := cap.mode("ipsec", c.Encapsulation)
	if !ok || cap.IntentSchema != 1 || cap.ResponseSchema != 1 || m.CreateCommand != "create-ipsec" || m.PairingFormat != "quick_link" || !slices.Contains(m.PairingSchemas, 2) || !slices.Contains(m.UnderlayFamilies, "ipv4") || !slices.Contains(m.LinkAddressFamilies, "ipv4") {
		return ipsecCreatorRequest{}, errors.New("selected provider lacks native IPsec creator/Quick Link contract")
	}
	schema := 1
	if c.MTU != nil {
		if err := c.MTU.Validate(); err != nil {
			return ipsecCreatorRequest{}, err
		}
		schema = 2
	} else if !slices.Contains(m.CreateSchemas, 1) {
		schema = 2
	}
	if !slices.Contains(m.CreateSchemas, schema) {
		return ipsecCreatorRequest{}, errors.New("selected provider lacks requested IPsec creator schema")
	}
	return ipsecCreatorRequest{schema, c.LinkID, c.Encapsulation, wireGuardPair{c.UnderlayLocal, c.UnderlayPeer}, wireGuardPair{c.Local, c.Peer}, c.MTU}, nil
}

// A preview is recipient-oriented and local-only. Confirmation binds
// the original protected bytes, not a credential or an authority token.
// Non-importable legacy offers remain reviewable.
type IPsecPreview struct {
	Endpoint      IPsecEndpoint `json:"endpoint"`
	PairingSchema int           `json:"pairing_schema_version"`
	Confirmation  string        `json:"import_confirmation,omitempty"`
}

func decodeIPsecPreview(raw []byte) (IPsecPreview, error) {
	var p stlQuickPreview
	if json.Unmarshal(raw, &p) != nil || p.Schema != 1 || p.PairingSchema != 2 || p.Mode != "quick" || p.Backend != "ipsec" || !p.Sensitive || !p.HasCredential || p.CredentialKind != "ipsec_psk" || p.Confirmation != "" && !protocol.ValidDigest(p.Confirmation) {
		return IPsecPreview{}, errors.New("invalid native IPsec protected preview")
	}
	e := IPsecEndpoint{p.ID, p.Encapsulation, p.UnderlayLocal, p.UnderlayPeer, p.Local, p.Peer}
	if err := e.validate(); err != nil {
		return IPsecPreview{}, err
	}
	return IPsecPreview{e, p.PairingSchema, p.Confirmation}, nil
}

func (s STL) previewIPsecFile(ctx context.Context, f io.ReadSeeker) (IPsecPreview, error) {
	raw, err := s.previewQuickFile(ctx, f)
	if err != nil {
		return IPsecPreview{}, err
	}
	return decodeIPsecPreview(raw)
}
func (s STL) PreviewIPsec(ctx context.Context, path string) (IPsecPreview, error) {
	f, err := openSTLHandoff(path)
	if err != nil {
		return IPsecPreview{}, err
	}
	defer f.Close()
	return s.previewIPsecFile(ctx, f)
}

func (s STL) verifyIPsecPair(ctx context.Context, e IPsecEndpoint, mtu *protocol.STLMTUPolicy) (protocol.Resource, error) {
	v, err := s.ReadIPsecResource(ctx, e.LinkID)
	if err != nil {
		return protocol.Resource{}, err
	}
	if ipsecEndpoint(v) != e || mtu != nil && (v.Link.Native == nil || v.Link.Native.MTU == nil || *v.Link.Native.MTU != *mtu) {
		return protocol.Resource{}, ErrForeign
	}
	o, err := s.ObserveInstance(ctx, v)
	if err != nil || !o.Owned || o.State != protocol.InstanceActive {
		return protocol.Resource{}, errors.Join(ErrForeign, err)
	}
	return v, nil
}

// The native staging transaction owns PSK generation and no-replace
// handoff publication. v0.1.41 has no --expected-absent on IPsec create;
// do not fabricate a guard. The provider's locked sender staging rejects
// existing/pending incompatible identities and never overwrites a PSK.
func (s STL) CreateIPsec(ctx context.Context, c IPsecCreate, path string) (protocol.Resource, error) {
	if !filepath.IsAbs(path) {
		return protocol.Resource{}, errors.New("select an absolute private handoff destination")
	}
	cap, err := s.providerCapabilities(ctx)
	if err != nil {
		return protocol.Resource{}, err
	}
	req, err := c.request(cap)
	if err != nil {
		return protocol.Resource{}, err
	}
	if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return protocol.Resource{}, errors.New("selected handoff destination is occupied or unavailable; preserve original")
	}
	i, err := s.savedIntent(ctx, c.LinkID)
	if err != nil {
		return protocol.Resource{}, err
	}
	if i.State != "absent" || i.RetainedIdentity == nil || *i.RetainedIdentity || len(i.PendingOperations) != 0 {
		return protocol.Resource{}, errors.New("selected Link has saved or retained identity; recover original staged material")
	}
	input, err := json.Marshal(req)
	if err != nil {
		return protocol.Resource{}, err
	}
	raw, err := s.pairingCall(ctx, bytes.NewReader(input), "link", "create-ipsec", "--stdin", "--output", path)
	if err != nil {
		return protocol.Resource{}, err
	}
	var r struct {
		Schema    int    `json:"schema_version"`
		Operation string `json:"operation"`
		ID        string `json:"link_id"`
		Pairing   int    `json:"pairing_schema_version"`
		Mode      string `json:"mode"`
		Sensitive bool   `json:"sensitive"`
		Path      string `json:"handoff_file"`
	}
	if json.Unmarshal(raw, &r) != nil || r.Schema != 1 || r.Operation != "link_create_ipsec" || r.ID != c.LinkID || r.Pairing != 2 || r.Mode != "quick" || !r.Sensitive || r.Path != path {
		return protocol.Resource{}, errors.New("IPsec creator outcome not confirmed; preserve original handoff")
	}
	p, err := s.PreviewIPsec(ctx, path)
	if err != nil || p.Confirmation == "" || p.Endpoint.inverse() != c.IPsecEndpoint {
		return protocol.Resource{}, errors.Join(errors.New("IPsec creator handoff selection differs; preserve for reconciliation"), err)
	}
	return s.verifyIPsecPair(ctx, c.IPsecEndpoint, c.MTU)
}

func (s STL) ImportIPsec(ctx context.Context, path string, review IPsecPreview) (protocol.Resource, error) {
	f, err := openSTLHandoff(path)
	if err != nil {
		return protocol.Resource{}, err
	}
	defer f.Close()
	return s.importIPsecReader(ctx, f, review)
}

func (s STL) importIPsecReader(ctx context.Context, f io.ReadSeeker, review IPsecPreview) (protocol.Resource, error) {
	if review.Endpoint.validate() != nil || review.PairingSchema != 2 || !protocol.ValidDigest(review.Confirmation) {
		return protocol.Resource{}, errors.New("select exact importable IPsec handoff preview")
	}
	current, err := s.previewIPsecFile(ctx, f)
	if err != nil {
		return protocol.Resource{}, err
	}
	if current != review {
		return protocol.Resource{}, errors.New("original IPsec handoff differs from reviewed selection")
	}
	cap, err := s.providerCapabilities(ctx)
	if err != nil {
		return protocol.Resource{}, err
	}
	m, ok := cap.mode("ipsec", current.Endpoint.Encapsulation)
	if !ok || cap.IntentSchema != 1 || cap.ResponseSchema != 1 || m.PairingFormat != "quick_link" || !slices.Contains(m.PairingSchemas, current.PairingSchema) {
		return protocol.Resource{}, errors.New("selected provider lacks reviewed IPsec pairing contract")
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return protocol.Resource{}, err
	}
	// Native recipient import checks exact original PSK on committed replay
	// and binds the actual stdin bytes to the confirmation under its lock.
	raw, err := s.pairingCall(ctx, f, "link", "import", "--stdin", "--confirm", review.Confirmation)
	if err != nil {
		return protocol.Resource{}, err
	}
	var r struct {
		Schema    int    `json:"schema_version"`
		Operation string `json:"operation"`
		ID        string `json:"link_id"`
		Removed   bool   `json:"removed"`
	}
	if json.Unmarshal(raw, &r) != nil || r.Schema != 1 || r.Operation != "link_import" || r.ID != review.Endpoint.LinkID || r.Removed {
		return protocol.Resource{}, errors.New("IPsec import outcome not confirmed; preserve original handoff")
	}
	return s.verifyIPsecPair(ctx, review.Endpoint, nil)
}
