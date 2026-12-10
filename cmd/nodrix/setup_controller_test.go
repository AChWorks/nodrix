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
