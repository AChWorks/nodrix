package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestCarrierImportReadback(t *testing.T) {
	for _, mode := range []string{"wss", "quic", "masque"} {
		for _, role := range []string{"listen", "dial"} {
			t.Run(mode+"/"+role, func(t *testing.T) {
				v, err := carrierResource(carrierIntentFixture(t, STLCarrierBackend(mode), role))
				if err != nil {
					t.Fatal(err)
				}
				l, c := v.Link, v.Link.Carrier
				p := STLCarrierPreview{ID: v.Instance, Backend: l.Backend}
				r := STLCarrierReceiver{Role: role, Underlay: l.UnderlayLocal, PrivateIP: l.Local}
				switch mode {
				case "wss":
					p.WSS = &STLWSSPreview{STLCarrierReceiver: r, PublicTLS: c.WSS.PublicTLS}
				case "quic":
					p.QUIC = &STLQUICPreview{STLCarrierReceiver: r, PeerUnderlay: l.UnderlayPeer, PeerPrivateIP: l.Peer,
						UDPPort: c.QUIC.UDPPort, ForwardUDPPort: c.QUIC.ForwardUDPPort,
						WGListenPort: l.WireGuard.ListenPort, WGPeerPort: l.WireGuard.PeerPort,
						Obfuscation: c.QUIC.Obfuscation, PublicHTTP3: c.QUIC.PublicHTTP3}
				case "masque":
					m := c.MASQUE
					p.MASQUE = &STLMASQUEPreview{Role: role, LocalUnderlay: l.UnderlayLocal, PeerUnderlay: l.UnderlayPeer,
						LocalPrivate: l.Local, PeerPrivate: l.Peer, TCPPort: m.TCPPort, UDPPort: m.UDPPort,
						Transport: m.Transport, TLSServerName: m.TLSServerName, ServerTrust: m.ServerTrust, PublicTLS: m.PublicTLS}
				}
				review := ProtectedHandoffReview{mode: mode, id: v.Instance, carrier: p}
				receipt := &STLCarrierReceipt{ID: v.Instance, Operation: "import-" + mode}
				result := ProtectedImportResult{Carrier: receipt}
				ctx := context.Background()
				calls := 0
				read := func(_ context.Context, m, id string) (protocol.Resource, error) {
					calls++
					if m != mode || id != v.Instance {
						t.Fatal("readback selection changed")
					}
					return v, nil
				}
				got, err := completeCarrierImportReadback(ctx, review, result, read)
				if err != nil || got.Resource == nil || got.Resource.Key() != v.Key() || got.Carrier != receipt || calls != 1 {
					t.Fatalf("verified readback: %v (calls=%d)", err, calls)
				}
				if mode == "quic" {
					c.QUIC.Obfuscation, p.QUIC.Obfuscation = "", "plain"
					if !matchesCarrierRecipient(review, v) {
						t.Fatal("native plain QUIC default was rejected")
					}
				}
				if mode == "masque" {
					c.MASQUE.Transport, p.MASQUE.Transport = "", "h2"
					c.MASQUE.TCPPort, p.MASQUE.TCPPort = 443, 443
					c.MASQUE.UDPPort, p.MASQUE.UDPPort = 0, 0
					if !matchesCarrierRecipient(review, v) {
						t.Fatal("native HTTP/2 default was rejected")
					}
				}
				// A different local address cannot be accepted just because the
				// native invocation reported success for the same Link ID.
				l.UnderlayLocal = "192.0.2.9"
				got, err = completeCarrierImportReadback(ctx, review, result, read)
				if err == nil || got.Resource != nil || got.Carrier != receipt || calls != 2 {
					t.Fatal("mismatching readback lost uncertainty or receipt")
				}
				unavailable := errors.New("readback unavailable")
				got, err = completeCarrierImportReadback(ctx, review, result, func(context.Context, string, string) (protocol.Resource, error) {
					return protocol.Resource{}, unavailable
				})
				if !errors.Is(err, unavailable) || got.Resource != nil || got.Carrier != receipt {
					t.Fatal("observation failure lost receipt")
				}
				receipt.Operation = "create-" + mode
				if _, err = completeCarrierImportReadback(ctx, review, result, read); err == nil || calls != 2 {
					t.Fatal("wrong receipt reached readback")
				}
			})
		}
	}
}
