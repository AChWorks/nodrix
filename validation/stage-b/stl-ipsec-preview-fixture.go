//go:build ignore

// Copy this disposable fixture generator into a temporary checkout of the
// selected upstream STL source. Build there, not against a second codec.
// Only synthetic, independently generated PSKs are used. Output files are
// private and must never be committed, printed, or used as real credentials.
package main

import (
	"crypto/rand"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/pairing"
)

func main() {
	if len(os.Args) != 2 {
		panic("select private fixture directory")
	}
	for _, mode := range []domain.Encapsulation{domain.EncapESP, domain.EncapNATT} {
		id, err := domain.NewLinkID()
		if err != nil {
			panic("fixture identity")
		}
		l := domain.Link{ID: id, Backend: domain.BackendIPsec, Encapsulation: mode,
			Underlay:  domain.Underlay{Local: netip.MustParseAddr("192.0.2.1"), Peer: netip.MustParseAddr("192.0.2.2")},
			Addresses: domain.LinkAddresses{Local: netip.MustParsePrefix("10.1.0.0/31"), Peer: netip.MustParsePrefix("10.1.0.1/31")}}
		for _, size := range []int{32, 16} {
			p := make([]byte, size)
			if _, err = rand.Read(p); err != nil {
				panic("fixture randomness")
			}
			offer, err := pairing.NewQuickOffer(l, p)
			clear(p)
			if err != nil {
				panic("fixture offer")
			}
			raw, err := offer.EncodeSetupLink()
			if err != nil {
				panic("fixture encode")
			}
			name := string(mode)
			if size != 32 {
				name += "-legacy"
			}
			f, err := os.OpenFile(filepath.Join(os.Args[1], name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				panic("fixture open")
			}
			_, err = f.WriteString(raw + "\n")
			closeErr := f.Close()
			if err != nil || closeErr != nil {
				panic("fixture write")
			}
		}
	}
}
