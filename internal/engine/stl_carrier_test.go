package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func carrierPreviewFixture(mode string, offer []byte) []byte {
	h := map[string]any{"schema_version": 1, "link_id": providerFixtureID, "backend": STLCarrierBackend(mode),
		"confirmation_sha256": protocol.Digest(offer), "sensitive": true, "private_key": "DO_NOT_RETAIN",
		"wss": map[string]string{"receiver_role": "DO_NOT_RETAIN"}}
	switch mode {
	case "wss", "quic":
		h["receiver_role"], h["receiver_underlay"], h["receiver_private_ip"] = "dial", "192.0.2.2", "10.0.0.2/30"
		h["public_tls"] = true
		if mode == "quic" {
			h["peer_role"], h["receiver_peer_underlay"], h["receiver_peer_private_ip"] = "listen", "192.0.2.1", "10.0.0.1/30"
			h["quic_udp_port"], h["receiver_forward_udp_port"], h["receiver_wireguard_udp_port"] = 443, 51913, 51912
			h["obfuscation"], h["public_http3"] = "plain", true
		}
	case "masque":
		h["role"], h["local_underlay"], h["peer_underlay"] = "listen", "2001:db8::2", "2001:db8::1"
		h["local_private"], h["peer_private"] = "10.0.0.2/32", "10.0.0.1/32"
		h["transport"], h["udp_port"], h["tls_server_name"] = "h3", 443, "fixture.example"
		h["public_tls"], h["server_trust"], h["local_certificate_required"] = true, "system", true
	}
	raw, _ := json.Marshal(h)
	return raw
}

type carrierCallFunc func(context.Context, io.Reader, ...string) ([]byte, error)

func (f carrierCallFunc) pairingCall(ctx context.Context, r io.Reader, args ...string) ([]byte, error) {
	return f(ctx, r, args...)
}

func TestCarrierLocalPairingContracts(t *testing.T) {
	for _, mode := range []string{"wss", "quic", "masque"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			path := filepath.Join(dir, "original.offer")
			original := []byte("synthetic private provider document")
			if err := os.WriteFile(path, original, 0600); err != nil {
				t.Fatal(err)
			}
			var calls [][]string
			var expectedCreate []byte
			var receiptID = providerFixtureID
			caller := carrierCallFunc(func(_ context.Context, input io.Reader, args ...string) ([]byte, error) {
				calls = append(calls, append([]string{}, args...))
				raw, err := io.ReadAll(input)
				if err != nil {
					return nil, err
				}
				if args[1] == "preview-"+mode {
					return carrierPreviewFixture(mode, raw), nil
				}
				out := map[string]any{"schema_version": 1, "operation": args[1], "link_id": receiptID, "changed": false, "sensitive": true, "private_key": "DO_NOT_RETAIN"}
				switch args[1] {
				case "create-" + mode:
					if !bytes.Equal(raw, expectedCreate) || args[2] != "--stdin" || args[3] != "--output" {
						t.Fatal("native creator document changed")
					}
					out["handoff_file"] = args[4]
				case "import-" + mode, "resume-" + mode:
					if !bytes.Equal(raw, original) || args[2] != "--stdin" || args[3] != "--confirm" || args[4] != protocol.Digest(raw) {
						return nil, errors.New("native confirmation mismatch")
					}
				default:
					t.Fatal("unexpected native operation", args)
				}
				return json.Marshal(out)
			})
			var local STLCarrierLocalOptions
			if mode == "masque" {
				local = STLCarrierLocalOptions{CertificateFile: "/private/cert.pem", PrivateKeyFile: "/private/key.pem", WebOrigin: "http://127.0.0.1:8080"}
			}
			// An explicit zero and future provider-supported fields travel
			// unchanged. Only STL decides whether they are applicable.
			expectedCreate = []byte(`{"schema_version":2,"link_id":"` + providerFixtureID + `","local_keepalive":0,"future_provider_field":true}`)
			r, err := createCarrier(ctx, caller, mode, bytes.NewReader(expectedCreate), path, local)
			if err != nil || r.ID != providerFixtureID || r.Changed == nil || *r.Changed {
				t.Fatal(r, err)
			}
			want := []string{"link", "create-" + mode, "--stdin", "--output", path}
			if mode == "masque" {
				want = append(want, "--certificate-file", local.CertificateFile, "--private-key-file", local.PrivateKeyFile, "--web-origin", local.WebOrigin)
			}
			if !reflect.DeepEqual(calls[0], want) {
				t.Fatal("wrong native argv", calls[0])
			}
			receiptID = providerSiblingID
			if _, err = createCarrier(ctx, caller, mode, bytes.NewReader(expectedCreate), path, local); err == nil {
				t.Fatal("mismatched explicitly selected create identity accepted")
			}
			expectedCreate = []byte(`{"schema_version":1}`)
			if r, err = createCarrier(ctx, caller, mode, bytes.NewReader(expectedCreate), path, local); err != nil || r.ID != providerSiblingID {
				t.Fatal("provider-assigned identity lost", r, err)
			}
			receiptID = providerFixtureID
			p, err := decodeCarrierPreview(mode, carrierPreviewFixture(mode, original))
			if err != nil {
				t.Fatal(err)
			}
			public, _ := json.Marshal(p)
			if strings.Contains(string(public), "DO_NOT_RETAIN") {
				t.Fatal("private or unprojected fields retained")
			}
			for _, action := range []string{"import", "resume"} {
				opts := local
				if action == "resume" {
					opts = STLCarrierLocalOptions{}
				}
				before := len(calls)
				r, err = applyCarrierHandoff(ctx, caller, mode, action, path, p, opts)
				if err != nil || r.ID != p.ID || len(calls) != before+2 {
					t.Fatal(r, err, len(calls)-before)
				}
				if calls[before][1] != "preview-"+mode || calls[before+1][1] != action+"-"+mode {
					t.Fatal("wrong native review/apply sequence")
				}
			}
			before := len(calls)
			changed := p
			changed.Confirmation = strings.Repeat("f", 64)
			if _, err := applyCarrierHandoff(ctx, caller, mode, "import", path, changed, local); err == nil || len(calls) != before+1 || diagnostic.Describe(err).Class != "conflict" || !strings.Contains(err.Error(), "differs from reviewed selection") {
				t.Fatal("changed review reached mutation or lacked actionable diagnostic", err)
			}
			if err := os.WriteFile(path, []byte("replacement offer"), 0600); err != nil {
				t.Fatal(err)
			}
			before = len(calls)
			if _, err := applyCarrierHandoff(ctx, caller, mode, "resume", path, p, STLCarrierLocalOptions{}); err == nil || len(calls) != before+1 {
				t.Fatal("changed protected bytes reached mutation")
			}
			if err := os.Chmod(path, 0644); err != nil {
				t.Fatal(err)
			}
			before = len(calls)
			if _, err := applyCarrierHandoff(ctx, caller, mode, "import", path, p, local); err == nil || len(calls) != before {
				t.Fatal("nonprivate handoff used")
			}
		})
	}
}

func TestCarrierPreviewAndReceiptDiscriminants(t *testing.T) {
	for _, mode := range []string{"wss", "quic", "masque"} {
		raw := carrierPreviewFixture(mode, []byte("fixture"))
		for _, other := range []string{"wss", "quic", "masque", "spoof", "other"} {
			_, err := decodeCarrierPreview(other, raw)
			if (err == nil) != (mode == other) {
				t.Fatal(mode, other, err)
			}
		}
	}
	raw := []byte(`{"schema_version":1,"operation":"import-quic","link_id":"` + providerFixtureID + `","changed":true,"sensitive":true}`)
	if _, err := decodeCarrierReceipt(raw, "import-quic", providerFixtureID, ""); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(string(raw), "import-quic", "resume-quic", 1),
		strings.Replace(string(raw), providerFixtureID, providerSiblingID, 1),
		strings.Replace(string(raw), `"changed":true,`, "", 1),
		strings.Replace(string(raw), `"sensitive":true`, `"sensitive":false`, 1),
	} {
		if _, err := decodeCarrierReceipt([]byte(bad), "import-quic", providerFixtureID, ""); err == nil {
			t.Fatal("bad receipt accepted")
		}
	}
}

func TestCarrierIntentAndObservationEvidence(t *testing.T) {
	for _, mode := range []string{"wss", "quic", "masque", "spoof"} {
		t.Run(mode, func(t *testing.T) {
			raw := `{"schema_version":1,"link_id":"` + providerFixtureID + `","saved_state":"committed","retained_identity":true,"known_dependent_links":[],"pending_operations":[],"removal_receipts":[],"recovery_receipts":[],"link":{"id":"` + providerFixtureID + `","backend":"` + STLCarrierBackend(mode) + `","encapsulation":"udp","local_address":"10.0.0.1/30","peer_address":"10.0.0.2/30","local_underlay":"192.0.2.1","peer_underlay":"192.0.2.2","desired_lifecycle":"active","provider_identity":{"incarnation":"` + providerIncarnation + `","revision":"` + providerRevision + `"},"` + mode + `":{"role":"listen","private_key":"DO_NOT_RETAIN"}}}`
			i, err := decodeSTLSavedIntent([]byte(raw), providerFixtureID)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(i)
			if strings.Contains(string(b), "DO_NOT_RETAIN") || !strings.Contains(string(b), `"`+mode+`":{"`) {
				t.Fatal("public carrier projection lost or private field retained")
			}
			v := STLProtectedIntent{STLCarrierBackend(mode), i}
			status := stlResult{Schema: 1, MachineDecoded: true, Link: i.Link.stlLink, Verified: true, SavedConsistency: "canonical_link_lease", Connectivity: "not_measured"}
			if mode != "spoof" {
				status.LocalActivation = &stlLocalActivation{State: "up", IfIndex: 7}
			}
			if mode == "quic" {
				status.SavedConsistency = "same_saved_record_at_boundaries"
			}
			o, err := projectCarrierStatus(v, status)
			if err != nil || !o.InterfaceVerified || o.Consistency != status.SavedConsistency || o.LocalActivation != status.LocalActivation {
				t.Fatal(o, err)
			}
			if mode == "quic" && stlSavedWitness(i, status) {
				t.Fatal("weakened managed lease witness")
			}
			status.Verified = false
			if o, err := projectCarrierStatus(v, status); err != nil || o.InterfaceVerified {
				t.Fatal("false verified native interface", o, err)
			}
			status.Link.ProviderIdentity.Revision = "r1:33333333333333333333333333333333"
			if _, err := projectCarrierStatus(v, status); err == nil {
				t.Fatal("stale revision accepted")
			}
			status.Link = i.Link.stlLink
			status.SavedConsistency = "unknown"
			if _, err := projectCarrierStatus(v, status); err == nil {
				t.Fatal("unknown consistency accepted")
			}
		})
	}
}

func TestNativePairingSafeDiagnostic(t *testing.T) {
	for code, want := range map[string]string{"invalid": "validation", "validation_failed": "validation", "unsupported": "unsupported", "conflict": "conflict", "apply_failed": "unknown", "future": "unknown"} {
		raw := []byte(`{"schema_version":1,"error":{"code":"` + code + `","detail":"DO_NOT_RETAIN","reason_code":"DO_NOT_RETAIN"}}`)
		e := pairingNativeFailure(raw, errors.New("DO_NOT_RETAIN"))
		d := diagnostic.Describe(e)
		if d.Class != want || strings.Contains(e.Error(), "DO_NOT_RETAIN") {
			t.Fatal("unsafe or inaccurate native diagnostic", d)
		}
	}
}

func TestCarrierHandoffUsesSameOpenFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "offer")
	original := []byte("original synthetic private offer")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	review, err := decodeCarrierPreview("wss", carrierPreviewFixture("wss", original))
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	caller := carrierCallFunc(func(_ context.Context, in io.Reader, args ...string) ([]byte, error) {
		calls++
		raw, err := io.ReadAll(in)
		if err != nil || !bytes.Equal(raw, original) {
			t.Fatal("review or apply did not use original file descriptor")
		}
		if args[1] == "preview-wss" {
			if err = os.Rename(path, filepath.Join(dir, "retained-original")); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, []byte("different path contents"), 0600); err != nil {
				t.Fatal(err)
			}
			return carrierPreviewFixture("wss", original), nil
		}
		if args[1] != "import-wss" || args[4] != review.Confirmation {
			t.Fatal("unexpected native selected operation")
		}
		return []byte(`{"schema_version":1,"operation":"import-wss","link_id":"` + providerFixtureID + `","changed":true,"sensitive":true}`), nil
	})
	if _, err := applyCarrierHandoff(context.Background(), caller, "wss", "import", path, review, STLCarrierLocalOptions{}); err != nil || calls != 2 {
		t.Fatal(err, calls)
	}
}
