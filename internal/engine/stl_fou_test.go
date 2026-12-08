package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestLegacyGREFouPublicConfigurationReadback(t *testing.T) {
	status, k, v := nativeEvidenceFixture(t, "gre", "")
	v.Link.Backend = protocol.STLModeGREFou
	v.Link.UDPPort = 55347
	status.Link.Encapsulation = "fou"
	status.Gre.Encapsulation = json.RawMessage(`"fou"`)
	k.Info.Data.Encap = &kernelTunnelEncapsulation{Type: "fou", Sport: 55347, Dport: 55347}
	if o := nativeLinkObservation(status, &k, v, "digest"); !o.Exact || !o.Owned || o.PassiveLink == nil {
		t.Fatal(o)
	}
	// The alias-selected kernel row and verified public native configuration
	// establish ownership even if the optional telemetry correlation is
	// unavailable. Never attach counters to an uncorrelated interface.
	for _, tc := range []struct {
		name   string
		change func(*stlResult, *kernelLink)
	}{
		{"missing status projection", func(s *stlResult, k *kernelLink) { s.Gre = stlNativeStatus{} }},
		{"missing kernel index", func(s *stlResult, k *kernelLink) { k.Index = nil }},
		{"stale telemetry index", func(s *stlResult, k *kernelLink) { s.Gre.IfIndex = json.RawMessage("7") }},
		{"stale telemetry name", func(s *stlResult, k *kernelLink) { s.Gre.Interface = "other" }},
		{"missing telemetry encapsulation", func(s *stlResult, k *kernelLink) { s.Gre.Encapsulation = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c := status, k
			tc.change(&s, &c)
			o := nativeLinkObservation(s, &c, v, "digest")
			if !o.Present || !o.Exact || !o.Owned || o.PassiveLink != nil || o.ThroughputRevision != "" {
				t.Fatalf("optional telemetry altered legacy FOU ownership: %+v", o)
			}
		})
	}
	for _, e := range []*kernelTunnelEncapsulation{nil, {Type: "gue", Sport: 55347, Dport: 55347}, {Type: "fou", Sport: 0, Dport: 55347}, {Type: "fou", Sport: 55348, Dport: 55348}} {
		k.Info.Data.Encap = e
		if o := nativeLinkObservation(status, &k, v, "digest"); o.Exact || o.Owned || o.PassiveLink != nil {
			t.Fatal("incorrect native encapsulation admitted", o)
		}
	}
}

// The legacy inspection path must retain the previous actual FOU receive
// tuple check without making optional counter telemetry an ownership gate.
func TestLegacyGREFouReceiverReadback(t *testing.T) {
	status, k, v := nativeEvidenceFixture(t, "gre", "")
	v.Link.Backend, v.Link.UDPPort = protocol.STLModeGREFou, 55347
	status.Link.Encapsulation = "fou"
	status.Gre.Encapsulation = json.RawMessage(`"fou"`)
	k.Info.Data.Encap = &kernelTunnelEncapsulation{Type: "fou", Sport: 55347, Dport: 55347}
	const good = `{"port":55347,"ipproto":47,"local":"192.0.2.1","peer":"192.0.2.2","peer_port":55347,"dev":"eth0"}`
	for _, tc := range []struct {
		name, inventory                                                  string
		exact, owned, missingMetrics, wrongRoute, commandFailed, wantErr bool
	}{
		{name: "exact", inventory: "[" + good + "]", exact: true, owned: true},
		{name: "exact without metrics", inventory: "[" + good + "]", exact: true, owned: true, missingMetrics: true},
		{name: "missing", inventory: "[]", owned: true},
		{name: "unrelated port", inventory: `[{"port":1234,"gue":true}]`, owned: true},
		{name: "foreign", inventory: "[" + strings.Replace(good, "192.0.2.1", "192.0.2.3", 1) + "]"},
		{name: "duplicate", inventory: "[" + good + "," + good + "]"},
		{name: "wildcard", inventory: `[{"port":55347,"ipproto":47}]`},
		{name: "wrong protocol", inventory: "[" + strings.Replace(good, `"ipproto":47`, `"ipproto":4`, 1) + "]"},
		{name: "invalid inventory", inventory: "null", wantErr: true},
		{name: "wrong route source", wrongRoute: true, wantErr: true},
		{name: "command failed", commandFailed: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := status
			if tc.missingMetrics {
				s.Gre = stlNativeStatus{}
			}
			calls := 0
			run := func(_ context.Context, args ...string) ([]byte, error) {
				calls++
				switch strings.Join(args, " ") {
				case "-4 -json route get 192.0.2.2 from 192.0.2.1":
					if tc.wrongRoute {
						return []byte(`[{"from":"192.0.2.9","dev":"eth0"}]`), nil
					}
					return []byte(`[{"from":"192.0.2.1","dev":"eth0"}]`), nil
				case "-json fou show":
					if tc.wrongRoute {
						t.Fatal("read receiver after incorrect route")
					}
					if tc.commandFailed {
						return nil, errors.New("read failed")
					}
					return []byte(tc.inventory), nil
				default:
					t.Fatalf("unexpected native command: %v", args)
					return nil, nil
				}
			}
			o, err := legacySTLObservation(context.Background(), s, &k, v, "digest", run)
			if (err != nil) != tc.wantErr {
				t.Fatalf("unexpected error: %v, observation: %+v", err, o)
			}
			if o.Exact != tc.exact || o.Owned != tc.owned || (!tc.wantErr && !o.Present) {
				t.Fatalf("wrong receive ownership: %+v", o)
			}
			if (o.PassiveLink != nil) != (tc.exact && !tc.missingMetrics) {
				t.Fatalf("wrong optional telemetry: %+v", o)
			}
			wantCalls := 2
			if tc.wrongRoute {
				wantCalls = 1
			}
			if calls != wantCalls {
				t.Fatalf("read %d times, want %d", calls, wantCalls)
			}
		})
	}
}
