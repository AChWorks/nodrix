package engine

import "testing"

func TestSTLDependentRoutePreflight(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		ok        bool
	}{
		{"absent", "[]", true},
		{"kernel connected", `[{"dst":"10.231.41.0/30","protocol":"2"},{"dst":"10.231.41.1","protocol":"2"}]`, true},
		{"kernel IPv6", `[{"dst":"fe80::/64","protocol":"2"},{"dst":"ff00::/8","protocol":"2"}]`, true},
		{"external static", `[{"dst":"10.231.43.2","protocol":"4"}]`, false},
		{"dynamic", `[{"dst":"10.231.43.2","protocol":"186"}]`, false},
		{"unknown", `[{"dst":"10.231.43.2"}]`, false},
		{"malformed", "not-json", false},
		{"null", "null", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := preflightRoutes([]byte(tc.raw)); (err == nil) != tc.ok {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}
