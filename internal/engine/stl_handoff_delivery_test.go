package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Exercise the actual delivery adapter's native preview dispatch and the
// already qualified public decoders. No native mutation is needed here.
func TestProtectedHandoffNativePreviewDispatch(t *testing.T) {
	ctx := context.Background()
	original := []byte("fixture protected original bytes\n")
	_, wg, _, _ := wireGuardIntentFixture(t)
	_, ipsec, _, _ := ipsecIntentFixture(t, "esp")
	wgPreview := map[string]any{
		"schema_version": 1, "pairing_schema_version": 3, "mode": "quick", "link_id": wg.Instance,
		"backend": "wireguard", "encapsulation": "udp", "local_underlay": wg.Link.UnderlayLocal,
		"peer_underlay": wg.Link.UnderlayPeer, "local_address": wg.Link.Local, "peer_address": wg.Link.Peer,
		"has_credential": true, "sensitive": true, "credential_kind": "wireguard_private_key",
		"import_confirmation": protocol.Digest(original), "wireguard": wg.Link.WireGuard,
	}
	ip := ipsecEndpoint(ipsec)
	ipsecPreview := map[string]any{
		"schema_version": 1, "pairing_schema_version": 2, "mode": "quick", "link_id": ip.LinkID,
		"backend": "ipsec", "encapsulation": ip.Encapsulation, "local_underlay": ip.UnderlayLocal,
		"peer_underlay": ip.UnderlayPeer, "local_address": ip.Local, "peer_address": ip.Peer,
		"has_credential": true, "sensitive": true, "credential_kind": "ipsec_psk",
		"import_confirmation": protocol.Digest(original),
	}
	wgRaw, _ := json.Marshal(wgPreview)
	ipsecRaw, _ := json.Marshal(ipsecPreview)
	responses := map[string][]byte{"wireguard": wgRaw, "ipsec": ipsecRaw}
	for _, mode := range []string{"wss", "quic", "masque"} {
		responses[mode] = carrierPreviewFixture(mode, original)
	}
	for mode, response := range responses {
		t.Run(mode, func(t *testing.T) {
			command := "preview"
			if carrierPairingMode(mode) {
				command += "-" + mode
			}
			calls := 0
			caller := carrierCallFunc(func(_ context.Context, input io.Reader, args ...string) ([]byte, error) {
				calls++
				got, err := io.ReadAll(input)
				if err != nil || !bytes.Equal(got, original) || !reflect.DeepEqual(args, []string{"link", command, "--stdin"}) {
					t.Fatal("native preview input or argv changed")
				}
				return response, nil
			})
			if err := validateProtectedHandoff(ctx, caller, mode, providerFixtureID, original); err != nil {
				t.Fatal(err)
			}
			if err := validateProtectedHandoff(ctx, caller, mode, providerSiblingID, original); err == nil {
				t.Fatal("wrong native Link ID accepted")
			}
			if err := validateProtectedHandoff(ctx, caller, "spoof", providerFixtureID, original); err == nil || calls != 2 {
				t.Fatal("unsupported family reached native preview")
			}
			if err := validateProtectedHandoff(ctx, caller, mode, providerFixtureID, nil); err == nil || calls != 2 {
				t.Fatal("empty original reached native preview")
			}
			other := "wireguard"
			if mode == other {
				other = "ipsec"
			}
			mismatch := carrierCallFunc(func(context.Context, io.Reader, ...string) ([]byte, error) { return responses[other], nil })
			if err := validateProtectedHandoff(ctx, mismatch, mode, providerFixtureID, original); err == nil {
				t.Fatal("wrong native mode accepted")
			}
			failure := carrierCallFunc(func(context.Context, io.Reader, ...string) ([]byte, error) { return nil, context.DeadlineExceeded })
			if err := validateProtectedHandoff(ctx, failure, mode, providerFixtureID, original); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("native timeout lost", err)
			}
		})
	}
	delete(ipsecPreview, "import_confirmation")
	legacy, _ := json.Marshal(ipsecPreview)
	caller := carrierCallFunc(func(context.Context, io.Reader, ...string) ([]byte, error) { return legacy, nil })
	if err := validateProtectedHandoff(ctx, caller, "ipsec", providerFixtureID, original); err == nil {
		t.Fatal("non-importable IPsec preview accepted as protected delivery")
	}
}
