package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestConnectionCarrierFormAndTemplate(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{protocol.STLModeWSS, protocol.STLModeQUIC, protocol.STLModeMASQUE} {
		for _, creator := range []string{"a", "b"} {
			for _, listener := range []string{"a", "b"} {
				t.Run(mode+"/"+creator+"/"+listener, func(t *testing.T) {
					v := connectionFixtureForm()
					v.Set("mode", mode)
					v.Set("creator_side", creator)
					v.Set("carrier_listener_side", listener)
					v.Set("carrier_port", "1443")
					v.Set("carrier_tls_server_name", "fixture.invalid")
					v.Set("carrier_forward_udp_port", "51900")
					v.Set("udp_port_a", "51820")
					v.Set("udp_port_b", "51821")
					v.Set("keepalive_a", "12")
					v.Set("keepalive_b", "24")
					if mode == protocol.STLModeMASQUE {
						v.Set("prefix_a", "10.211.0.1/32")
						v.Set("prefix_b", "10.211.0.2/32")
						v.Set("carrier_transport", "h3")
						v.Set("carrier_public_tls", "true")
						v.Set("carrier_server_trust", "system")
						v.Set("carrier_certificate_generation", "cert-"+strings.Repeat("a", 64))
						v.Set("carrier_certificate_validity_days", "120")
						v.Set("mtu_mode", "manual")
						v.Set("mtu_bytes", "1320")
					} else if mode == protocol.STLModeQUIC {
						v.Set("carrier_public_http3", "false")
						v.Set("carrier_obfuscation", "salamander")
					} else {
						v.Set("carrier_public_tls", "false")
					}
					d, err := connectionFormDraft(v)
					if err != nil || len(d.QuickPairings) != 1 || len(d.Connectivity) != 0 || len(d.Transfer) != 2 {
						t.Fatalf("invalid compiled workflow: %v", err)
					}
					q := d.QuickPairings[0]
					c := q.Carrier
					if c == nil || q.Handoff.Sender != v.Get("node_"+creator) || c.UnderlayLocal != v.Get("underlay_"+creator) {
						t.Fatal("creator direction")
					}
					local, err := q.Reservation(q.Handoff.Sender)
					if err != nil {
						t.Fatal(err)
					}
					other, err := q.Reservation(q.Handoff.Recipient)
					if err != nil {
						t.Fatal(err)
					}
					for _, endpoint := range []struct {
						node     string
						resource protocol.Resource
					}{{q.Handoff.Sender, local}, {q.Handoff.Recipient, other}} {
						want := "dial"
						if endpoint.node == v.Get("node_"+listener) {
							want = "listen"
						}
						l := endpoint.resource.Link
						switch mode {
						case protocol.STLModeWSS:
							if l.Carrier.WSS.Role != want || l.Carrier.WSS.TCPPort != 1443 || (l.Carrier.WSS.ForwardUDPPort == 51900) != (want == "dial") || l.Carrier.WSS.PublicTLS == nil || *l.Carrier.WSS.PublicTLS {
								t.Fatal("WSS options lost")
							}
						case protocol.STLModeQUIC:
							if l.Carrier.QUIC.Role != want || l.Carrier.QUIC.UDPPort != 1443 || (l.Carrier.QUIC.ForwardUDPPort == 51900) != (want == "dial") || l.Carrier.QUIC.PublicHTTP3 == nil || *l.Carrier.QUIC.PublicHTTP3 || l.Carrier.QUIC.Obfuscation != "salamander" {
								t.Fatal("QUIC options lost")
							}
						case protocol.STLModeMASQUE:
							if l.Carrier.MASQUE.Role != want || l.Carrier.MASQUE.Transport != "h3" || l.Carrier.MASQUE.UDPPort != 1443 || l.Carrier.MASQUE.TCPPort != 0 || c.ListenerCertificateGeneration != v.Get("carrier_certificate_generation") || c.CertificateValidityDays != 120 || c.MTU == nil || c.MTU.Bytes != 1320 {
								t.Fatal("MASQUE options lost")
							}
						}
						if mode != protocol.STLModeMASQUE {
							port := uint16(51820)
							keepalive := uint16(12)
							if endpoint.node == v.Get("node_b") {
								port = 51821
								keepalive = 24
							}
							if l.WireGuard.ListenPort != port || l.WireGuard.LocalKeepalive != keepalive {
								t.Fatal("per-node WireGuard inputs reversed")
							}
						}
					}
					for _, lang := range []string{"en", "fa"} {
						page := panelPage{Page: "connection_new", Lang: lang, CSRF: "fixture", Ops: &panelOperations{ConnectionDraft: newPanelConnectionDraft(v)}}
						var out bytes.Buffer
						if err := tpl.ExecuteTemplate(&out, "panel.html", page); err != nil {
							t.Fatal(lang, err)
						}
						html := out.String()
						for _, f := range connectionCarrierFields(mode) {
							if strings.Count(html, `name="`+f.Key+`"`) != 1 {
								t.Fatal(lang, "missing or duplicated", f.Key)
							}
						}
						if strings.Contains(html, `name="routed_prefixes_a"`) || strings.Contains(html, `name="gre_key"`) {
							t.Fatal("unrelated options")
						}
						if (mode == protocol.STLModeMASQUE) != strings.Contains(html, `name="mtu_mode"`) {
							t.Fatal("MTU not scoped to supported native mode")
						}
						if !strings.Contains(html, `value="`+listener+`" selected`) {
							t.Fatal("listener choice lost")
						}
					}
					v.Set("transfer", "none")
					only, err := connectionFormDraft(v)
					if err != nil || len(only.QuickPairings) != 1 || len(only.Transfer) != 0 {
						t.Fatal("standalone workflow", err)
					}
					if mode == protocol.STLModeMASQUE {
						v.Del("carrier_certificate_generation")
						if _, err = connectionFormDraft(v); err == nil {
							t.Fatal("missing system trust selection accepted")
						}
					}
				})
			}
		}
	}
}

func TestConnectionSpoofPairing(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, creator := range []string{"a", "b"} {
		v := connectionFixtureForm()
		v.Set("mode", "spoof")
		v.Set("creator_side", creator)
		v.Set("prefix_a", "10.211.0.1/32")
		v.Set("prefix_b", "10.211.0.2/32")
		v.Set("udp_port_a", "51820")
		v.Set("udp_port_b", "51821")
		v.Set("spoof_alternates_a", "192.0.2.10:443")
		d, err := connectionFormDraft(v)
		if err != nil || len(d.QuickPairings) != 1 {
			t.Fatal("pair compilation", err)
		}
		q := d.QuickPairings[0]
		if q.Validate() != nil || q.Handoff.Sender != v.Get("node_"+creator) || q.Carrier.Spoof.EffectiveOuter() != "auto" {
			t.Fatal("unexpected selection")
		}
		for _, side := range []string{"a", "b"} {
			r, err := q.Reservation(v.Get("node_" + side))
			if err != nil {
				t.Fatal(err)
			}
			s := r.Link.Carrier.Spoof
			if r.Link.UnderlayLocal != v.Get("underlay_"+side) || (side == "a") != (s.ListenPort == 51820 && s.LocalAlternates == "192.0.2.10:443") || (side == creator) != (s.Role == "creator") {
				t.Fatal("endpoint mismatch")
			}
		}
		for _, lang := range []string{"en", "fa"} {
			page := panelPage{Page: "connection_new", Lang: lang, CSRF: "fixture", Ops: &panelOperations{ConnectionDraft: newPanelConnectionDraft(v)}}
			var out bytes.Buffer
			if err := tpl.ExecuteTemplate(&out, "panel.html", page); err != nil {
				t.Fatal(err)
			}
			html := out.String()
			if !strings.Contains(html, "Setup Code") || strings.Contains(html, `name="carrier_listener_side"`) {
				t.Fatal("unexpected controls")
			}
			for _, f := range connectionCarrierFields("spoof") {
				if strings.Count(html, `name="`+f.Key+`"`) != 1 {
					t.Fatal("missing or duplicated", f.Key)
				}
			}
		}
		v.Set("spoof_alternates_a", "not-an-endpoint")
		if _, err = connectionFormDraft(v); err == nil {
			t.Fatal("malformed endpoint accepted")
		}
	}
}
