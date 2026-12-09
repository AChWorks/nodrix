//go:build ignore

// Copy into cmd/stl of a disposable checkout of the exact selected STL
// source, without the build tag. Reuse native canonical constructors and
// pairing codecs. No host state or production credentials are used.
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	wg "github.com/ach1992/simple-tun-link/internal/backend/wireguard"
	"github.com/ach1992/simple-tun-link/internal/carrier/masque"
	"github.com/ach1992/simple-tun-link/internal/carrier/wss"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/masquehost"
	"github.com/ach1992/simple-tun-link/internal/state"
)

func TestNODRIXCarrierPreviewFixtures(t *testing.T) {
	dir := os.Getenv("NODRIX_CARRIER_FIXTURE_DIR")
	if dir == "" || !filepath.IsAbs(dir) {
		t.Fatal("select absolute private fixture output")
	}
	write := func(name string, raw []byte) {
		t.Helper()
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal("fixture publication")
		}
		_, err = f.Write(raw)
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			t.Fatal("fixture write")
		}
	}
	t.Run("wss", func(t *testing.T) {
		r := testWSSCreateRequest()
		local, lp, err := wg.GenerateKeyPair()
		if err != nil {
			t.Fatal("key generation")
		}
		defer local.Zeroize()
		peer, pp, err := wg.GenerateKeyPair()
		if err != nil {
			t.Fatal("key generation")
		}
		defer peer.Zeroize()
		sender, receiver, err := makeWSSPair(r, r.LinkID, lp, pp)
		if err != nil {
			t.Fatal("native WSS fixture plan")
		}
		listen, dial, err := wss.GeneratePair(r.LinkID, r.Underlay.Local.String())
		if err != nil {
			t.Fatal("native WSS material")
		}
		defer listen.Clear()
		defer dial.Clear()
		offer := wssOffer{SchemaVersion: 1, Sender: sender, Receiver: receiver, ReceiverWGKey: peer.SecretWireValue(), ReceiverTLS: dial}
		defer offer.clear()
		raw, err := json.Marshal(offer)
		if err != nil {
			t.Fatal("native WSS fixture encode")
		}
		defer clear(raw)
		write("wss.offer", raw)
	})
	t.Run("quic", func(t *testing.T) {
		for _, c := range []struct{ name, mode string }{{"quic-v1.offer", ""}, {"quic-v2.offer", domain.QUICObfuscationSalamander}} {
			_, raw := testQUICOfferWithMode(t, c.mode)
			write(c.name, raw)
		}
	})
	t.Run("masque", func(t *testing.T) {
		for _, h3 := range []bool{false, true} {
			r := masqueInputTestRequest()
			name := "masque-h2.offer"
			if h3 {
				r.Transport, r.TCPPort, r.UDPPort = domain.MASQUETransportH3, 0, 443
				r.ServerTrust = domain.MASQUEServerTrustSystem
				name = "masque-h3.offer"
			}
			sender, receiver, err := r.makePair(r.LinkID)
			if err != nil {
				t.Fatal("native MASQUE fixture plan")
			}
			issued, err := masque.GeneratePair(r.LinkID, r.TLSServerName, 7)
			if err != nil {
				t.Fatal("native MASQUE material")
			}
			sender, own, err := masquehost.BuildMaterial(state.DefaultRoot, sender, issued)
			if err != nil {
				issued.Clear()
				t.Fatal("native MASQUE sender material")
			}
			receiver, other, err := masquehost.BuildMaterial(state.DefaultRoot, receiver, issued)
			issued.Clear()
			masquehost.ClearFiles(own)
			if err != nil {
				t.Fatal("native MASQUE receiver material")
			}
			offer := masqueOfferV1{SchemaVersion: 1, Sender: sender, Receiver: receiver, ReceiverMaterial: other}
			if err := offer.Validate(state.DefaultRoot); err != nil {
				offer.Clear()
				t.Fatal("native MASQUE offer")
			}
			raw, err := json.Marshal(offer)
			offer.Clear()
			if err != nil {
				t.Fatal("native MASQUE fixture encode")
			}
			write(name, raw)
			clear(raw)
		}
	})
}
