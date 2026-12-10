package main

import "testing"

func TestHostPanelInitialIPSelection(t *testing.T) {
	for _, tc := range []struct{ ip, origin, certificate, want string }{
		{"192.0.2.7", "", "", "192.0.2.7"},
		{"192.0.2.7", "https://192.0.2.7:8443", "", "192.0.2.7"},
		{"2001:db8::7", "https://[2001:db8::7]:8443", "", "2001:db8::7"},
		{"192.0.2.7", "https://panel.example.test", "", ""},
		{"192.0.2.7", "https://panel.example.test", "/selected/cert.pem", ""},
	} {
		if got := hostPanelInitialIP(controllerHostSelection{IP: tc.ip, PanelURL: tc.origin, Certificate: tc.certificate}); got != tc.want {
			t.Errorf("selected %q, want %q", got, tc.want)
		}
	}
}

func TestHostAutomaticTLSSelection(t *testing.T) {
	for _, tc := range []struct {
		name                string
		selection           controllerHostSelection
		wantURL, wantListen string
		fail                bool
	}{
		{"ordinary IP", controllerHostSelection{IP: "192.0.2.7"}, "", "", false},
		{"automatic", controllerHostSelection{ACMEDomain: "Panel.example.test", AcceptACMETerms: true}, "https://panel.example.test", ":443", false},
		{"selected local forwarding", controllerHostSelection{ACMEDomain: "panel.example.test", AcceptACMETerms: true, PanelListen: "127.0.0.1:8443", PanelURL: "https://panel.example.test:443"}, "https://panel.example.test:443", "127.0.0.1:8443", false},
		{"terms missing", controllerHostSelection{ACMEDomain: "panel.example.test"}, "", "", true},
		{"IP not domain", controllerHostSelection{ACMEDomain: "192.0.2.7", AcceptACMETerms: true}, "", "", true},
		{"conflicting certificate", controllerHostSelection{ACMEDomain: "panel.example.test", AcceptACMETerms: true, Certificate: "/cert", Key: "/key"}, "", "", true},
		{"different domain", controllerHostSelection{ACMEDomain: "panel.example.test", AcceptACMETerms: true, PanelURL: "https://other.example.test"}, "", "", true},
		{"different public port", controllerHostSelection{ACMEDomain: "panel.example.test", AcceptACMETerms: true, PanelURL: "https://panel.example.test:8443"}, "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.selection
			err := selectHostACME(&p)
			if (err != nil) != tc.fail {
				t.Fatalf("selection error %v", err)
			}
			if tc.fail {
				return
			}
			if p.PanelURL != tc.wantURL || p.PanelListen != tc.wantListen {
				t.Fatalf("unexpected endpoints: %#v", p)
			}
			if p.ACMEDomain != "" && hostPanelInitialIP(p) != "" {
				t.Fatal("automatic domain TLS was replaced by IP TLS")
			}
		})
	}
}

func TestHostAutomaticTLSLowPortCapability(t *testing.T) {
	for _, tc := range []struct {
		domain, listen string
		want           bool
	}{
		{"panel.example.test", ":443", true},
		{"panel.example.test", ":8443", false},
		{"panel.example.test", ":0", false},
		{"panel.example.test", "invalid", false},
		{"", ":443", false},
	} {
		if got := hostACMELowPort(tc.domain, tc.listen); got != tc.want {
			t.Errorf("%q %q: %v want %v", tc.domain, tc.listen, got, tc.want)
		}
	}
}
