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

// Quick-link dispatch shares the real manual import implementation.
// This narrow fixture checks family routing/byte identity; it does not
// stand in for native activation or the provider's own confirmation.
type protectedImportFixture struct {
	carrierCallFunc
	wireguard func(io.ReadSeeker, WireGuardPreview, bool) (protocol.Resource, error)
	ipsec     func(io.ReadSeeker, IPsecPreview) (protocol.Resource, error)
}

func (s protectedImportFixture) applyWireGuardHandoffReader(_ context.Context, f io.ReadSeeker, p WireGuardPreview, sender bool) (protocol.Resource, error) {
	return s.wireguard(f, p, sender)
}
func (s protectedImportFixture) importIPsecReader(_ context.Context, f io.ReadSeeker, p IPsecPreview) (protocol.Resource, error) {
	return s.ipsec(f, p)
}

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
			review, err := previewProtectedHandoff(ctx, caller, mode, providerFixtureID, original)
			if err != nil {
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
			// A material mismatch must not reach any native operation,
			// even if a different document has the same Link ID.
			nativeImports := 0
			readExact := func(f io.Reader) {
				t.Helper()
				data, err := io.ReadAll(f)
				if err != nil || !bytes.Equal(data, original) {
					t.Fatal("native import did not consume exact original")
				}
			}
			fault := false
			importer := protectedImportFixture{
				carrierCallFunc: func(_ context.Context, f io.Reader, args ...string) ([]byte, error) {
					readExact(f)
					switch args[1] {
					case "preview-" + mode:
						return response, nil
					case "import-" + mode:
						nativeImports++
						if !reflect.DeepEqual(args, []string{"link", "import-" + mode, "--stdin", "--confirm", review.carrier.Confirmation}) {
							t.Fatal("unexpected native import args", args)
						}
						if fault {
							return nil, context.DeadlineExceeded
						}
						return json.Marshal(map[string]any{"schema_version": 1, "operation": "import-" + mode, "link_id": providerFixtureID, "changed": true, "sensitive": true})
					default:
						t.Fatal("unexpected operation", args)
						return nil, nil
					}
				},
				wireguard: func(f io.ReadSeeker, p WireGuardPreview, sender bool) (protocol.Resource, error) {
					nativeImports++
					readExact(f)
					if mode != "wireguard" || sender || !reflect.DeepEqual(p, review.wireguard) {
						t.Fatal("wrong WG reviewed selection")
					}
					if fault {
						return protocol.Resource{}, context.DeadlineExceeded
					}
					return wg, nil
				},
				ipsec: func(f io.ReadSeeker, p IPsecPreview) (protocol.Resource, error) {
					nativeImports++
					readExact(f)
					if mode != "ipsec" || p != review.ipsec {
						t.Fatal("wrong IPsec reviewed selection")
					}
					if fault {
						return protocol.Resource{}, context.DeadlineExceeded
					}
					return ipsec, nil
				},
			}
			changed := bytes.Clone(original)
			changed[0] ^= 1
			for _, selected := range []ProtectedHandoffReview{review, {}} {
				if got, err := importProtectedHandoff(ctx, importer, selected, changed, STLCarrierLocalOptions{}); err == nil || got.Resource != nil || got.Carrier != nil || nativeImports != 0 {
					t.Fatal("changed or unreviewed bytes admitted")
				}
			}
			fault = true
			if got, err := importProtectedHandoff(ctx, importer, review, original, STLCarrierLocalOptions{}); !errors.Is(err, context.DeadlineExceeded) || got.Resource != nil || got.Carrier != nil || nativeImports != 1 {
				t.Fatal("uncertain native effect retried or promoted to success", err)
			}
			fault = false
			got, err := importProtectedHandoff(ctx, importer, review, original, STLCarrierLocalOptions{})
			if err != nil || nativeImports != 2 {
				t.Fatal("explicit original import failed", err)
			}
			if carrierPairingMode(mode) {
				if got.Resource != nil || got.Carrier == nil || got.Carrier.ID != providerFixtureID {
					t.Fatal("carrier receipt promoted or lost")
				}
				// A fresh native preview that differs from the reviewed
				// confirmation may never reach import.
				badPreview := importer
				badPreview.carrierCallFunc = func(_ context.Context, _ io.Reader, args ...string) ([]byte, error) {
					if args[1] != "preview-"+mode {
						t.Fatal("changed native preview reached import")
					}
					return carrierPreviewFixture(mode, changed), nil
				}
				if _, err := importProtectedHandoff(ctx, badPreview, review, original, STLCarrierLocalOptions{}); err == nil {
					t.Fatal("changed native preview accepted")
				}
			} else if got.Carrier != nil || got.Resource == nil || got.Resource.Instance != providerFixtureID {
				t.Fatal("quick-link readback lost")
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
