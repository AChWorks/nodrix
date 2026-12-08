package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// Drive the same public resolver used by Registry and RouteBinding for
// admission and readback. No privileged native state or real peers.
func TestSTLRouteAttachmentReadback(t *testing.T) {
	const good = `{"port":55347,"ipproto":47,"local":"192.0.2.1","peer":"192.0.2.2","peer_port":55347,"dev":"eth0"}`
	readFailed := errors.New("native readback unavailable")
	for _, tc := range []struct {
		name, backend, encap, inventory                                                                string
		legacy, modern, want, wrongKind, wrongEncap, missingMetrics, wrongIndex, duplicate, wrongRoute bool
		missingProjection, absentAlias, statusFailure, unknownLease                                    bool
		intentErr, statusErr, kernelErr, fouErr                                                        error
		intentCalls, routeCalls, fouCalls                                                              int
	}{
		{legacy: true, name: "legacy FOU exact", backend: "gre", encap: "fou", inventory: "[" + good + "]", want: true, intentCalls: 1, routeCalls: 1, fouCalls: 1},
		{legacy: true, name: "legacy FOU no counters", backend: "gre", encap: "fou", inventory: "[" + good + "]", missingMetrics: true, want: true, intentCalls: 1, routeCalls: 1, fouCalls: 1},
		{legacy: true, name: "legacy FOU missing", backend: "gre", encap: "fou", inventory: "[]", intentCalls: 1, routeCalls: 1, fouCalls: 1},
		{legacy: true, name: "legacy FOU conflict", backend: "gre", encap: "fou", inventory: "[" + strings.Replace(good, "192.0.2.1", "192.0.2.3", 1) + "]", intentCalls: 1, routeCalls: 1, fouCalls: 1},
		{legacy: true, name: "legacy FOU duplicate tuple", backend: "gre", encap: "fou", inventory: "[" + good + "," + good + "]", intentCalls: 1, routeCalls: 1, fouCalls: 1},
		{legacy: true, name: "legacy FOU malformed inventory", backend: "gre", encap: "fou", inventory: "null", intentCalls: 1, routeCalls: 1, fouCalls: 1},
		{legacy: true, name: "legacy FOU unavailable", backend: "gre", encap: "fou", fouErr: readFailed, intentCalls: 1, routeCalls: 1, fouCalls: 1},
		{legacy: true, name: "legacy FOU wrong underlay source", backend: "gre", encap: "fou", wrongRoute: true, intentCalls: 1, routeCalls: 1},
		{legacy: true, name: "legacy FOU wrong kind", backend: "gre", encap: "fou", wrongKind: true, intentCalls: 1},
		{legacy: true, name: "legacy FOU wrong encapsulation", backend: "gre", encap: "fou", wrongEncap: true, intentCalls: 1},
		{legacy: true, name: "legacy FOU wrong interface index", backend: "gre", encap: "fou", wrongIndex: true, intentCalls: 1},
		{legacy: true, name: "legacy FOU duplicate interface", backend: "gre", encap: "fou", duplicate: true, intentCalls: 1},
		{legacy: true, name: "legacy GRE native", backend: "gre", encap: "native", want: true, intentCalls: 1},
		{legacy: true, name: "legacy IPIP native", backend: "ipip", encap: "native", want: true, intentCalls: 1},
		{legacy: true, name: "legacy native GRE minimal identity", backend: "gre", encap: "native", missingProjection: true, want: true, intentCalls: 1},
		{legacy: true, name: "legacy native IPIP minimal identity", backend: "ipip", encap: "native", missingProjection: true, want: true, intentCalls: 1},
		{legacy: true, name: "legacy FOU no attachment identity", backend: "gre", encap: "fou", missingProjection: true, intentCalls: 1},
		{legacy: true, name: "legacy FOU absent alias", backend: "gre", encap: "fou", absentAlias: true, intentCalls: 1},
		{legacy: true, name: "legacy GRE native wrong kind", backend: "gre", encap: "native", wrongKind: true, intentCalls: 1},
		{legacy: true, name: "legacy IPIP native wrong encapsulation", backend: "ipip", encap: "native", wrongEncap: true, intentCalls: 1},
		{legacy: true, name: "legacy kernel unavailable", backend: "gre", encap: "native", kernelErr: readFailed, intentCalls: 1},
		{name: "modern FOU receiver exact", backend: "gre", encap: "fou", modern: true, inventory: "[" + good + "]", want: true, routeCalls: 1, fouCalls: 1},
		{name: "modern FOU receiver missing despite lease", backend: "gre", encap: "fou", modern: true, inventory: "[]", routeCalls: 1, fouCalls: 1},
		{name: "modern FOU receiver conflicting despite lease", backend: "gre", encap: "fou", modern: true, inventory: "[" + strings.Replace(good, "192.0.2.1", "192.0.2.3", 1) + "]", routeCalls: 1, fouCalls: 1},
		{name: "modern FOU receiver read failed", backend: "gre", encap: "fou", modern: true, fouErr: readFailed, routeCalls: 1, fouCalls: 1},
		{name: "modern FOU wrong interface index", backend: "gre", encap: "fou", modern: true, wrongIndex: true},
		{name: "modern FOU status error", backend: "gre", encap: "fou", modern: true, statusErr: readFailed},
		{name: "modern FOU reported failure", backend: "gre", encap: "fou", modern: true, statusFailure: true},
		{name: "modern GRE GUE unchanged", backend: "gre", encap: "gue", modern: true, want: true},
		{name: "unknown lease cannot silently downgrade", backend: "gre", encap: "fou", unknownLease: true, intentErr: errSTLIntentUnavailable, intentCalls: 1},
		{name: "intent supported but status lacks lease metadata", backend: "gre", encap: "fou", inventory: "[" + good + "]", want: true, intentCalls: 1, routeCalls: 1, fouCalls: 1},
		{name: "modern intent error without lease metadata", backend: "gre", encap: "fou", intentErr: readFailed, intentCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, k, v := nativeEvidenceFixture(t, tc.backend, `{"rx":{"bytes":100},"tx":{"bytes":200}}`)
			status.MachineDecoded = true
			status.Link.Encapsulation = tc.encap
			if tc.encap == "fou" {
				status.Gre.Encapsulation = json.RawMessage(`"fou"`)
				k.Info.Data.Encap = &kernelTunnelEncapsulation{Type: "fou", Sport: 55347, Dport: 55347}
			}
			if tc.modern {
				status.SavedConsistency = "canonical_link_lease"
				status.Link.ProviderIdentity = stlProviderIdentity{Incarnation: providerIncarnation, Revision: providerRevision}
				status.Link.DesiredLifecycle = "active"
				status.LocalActivation = &stlLocalActivation{State: "up", IfIndex: 6}
			}
			if tc.unknownLease {
				status.SavedConsistency = "unknown"
			}
			if tc.statusFailure {
				status.Error.Code = "inspect_failed"
			}
			if tc.missingProjection {
				status.Gre, status.IPIP = stlNativeStatus{}, stlNativeStatus{}
				k.Index = nil
			}
			if tc.absentAlias {
				k.Alias = ""
			}
			if tc.wrongKind {
				k.Info.Kind = "other"
			}
			if tc.wrongEncap {
				k.Info.Data.Encap = &kernelTunnelEncapsulation{Type: "gue", Sport: 55347, Dport: 55347}
			}
			if tc.wrongIndex {
				k.Index = json.RawMessage("7")
			}
			if tc.missingMetrics {
				k.Stats64 = nil
				k.MTU = nil
				k.Flags = nil
				k.OperState = nil
			}
			intentCalls, routeCalls, fouCalls := 0, 0, 0
			s := STL{nativeReads: &stlNativeReadback{
				status: func(_ context.Context, id string) (stlResult, error) {
					if id != v.Instance {
						t.Fatal("wrong status selection", id)
					}
					return status, tc.statusErr
				},
				intent: func(_ context.Context, id string) (stlSavedIntent, error) {
					intentCalls++
					if id != v.Instance {
						t.Fatal("wrong intent selection", id)
					}
					if tc.legacy {
						return stlSavedIntent{}, errSTLIntentUnavailable
					}
					if tc.intentErr != nil {
						return stlSavedIntent{}, tc.intentErr
					}
					// A provider that understands the intent contract must
					// retain the modern resolution even without lease metadata.
					return stlSavedIntent{Schema: 1, ID: id, State: "committed",
						Link: &stlSavedLink{stlLink: status.Link, UnderlayLocal: v.Link.UnderlayLocal,
							UnderlayPeer: v.Link.UnderlayPeer, GRE: &stlSavedGRE{UDPPort: 55347}}}, nil
				},
				kernel: func(_ context.Context, withStats bool) ([]kernelLink, error) {
					if tc.statusErr != nil || tc.statusFailure || tc.intentErr != nil {
						t.Fatal("kernel read after failed provider observation")
					}
					if withStats {
						t.Fatal("route attachment requested telemetry")
					}
					if tc.duplicate {
						return []kernelLink{k, k}, nil
					}
					return []kernelLink{k}, tc.kernelErr
				},
				ip: func(_ context.Context, args ...string) ([]byte, error) {
					switch strings.Join(args, " ") {
					case "-4 -json route get 192.0.2.2 from 192.0.2.1":
						routeCalls++
						if tc.wrongRoute {
							return []byte(`[{"from":"192.0.2.9","dev":"eth0"}]`), nil
						}
						return []byte(`[{"from":"192.0.2.1","dev":"eth0"}]`), nil
					case "-json fou show":
						fouCalls++
						return []byte(tc.inventory), tc.fouErr
					default:
						t.Fatalf("unexpected IP read: %v", args)
						return nil, nil
					}
				},
			}}
			for _, resolver := range []struct {
				name string
				call func() (string, error)
			}{
				{"attachment", func() (string, error) { return s.ResolveRouteAttachment(context.Background(), v.Instance) }},
				{"destination", func() (string, error) { return s.ResolveRouteDestination(context.Background(), v.Instance, "10.1.0.2") }},
			} {
				intentCalls, routeCalls, fouCalls = 0, 0, 0
				got, err := resolver.call()
				if tc.want && (err != nil || got != k.Name) || !tc.want && (err == nil || got != "") {
					t.Fatalf("%s=%q err=%v want=%v", resolver.name, got, err, tc.want)
				}
				for _, expected := range []error{tc.statusErr, tc.intentErr, tc.kernelErr, tc.fouErr} {
					if expected != nil && !errors.Is(err, expected) {
						t.Fatalf("%s did not propagate %v: %v", resolver.name, expected, err)
					}
				}
				if intentCalls != tc.intentCalls || routeCalls != tc.routeCalls || fouCalls != tc.fouCalls {
					t.Fatalf("%s reads intent/route/FOU=%d/%d/%d, want %d/%d/%d", resolver.name, intentCalls, routeCalls, fouCalls, tc.intentCalls, tc.routeCalls, tc.fouCalls)
				}
			}
		})
	}
	// Invalid IDs must fail before any native read.
	if _, err := (STL{nativeReads: &stlNativeReadback{}}).ResolveRouteAttachment(context.Background(), "invalid"); err == nil {
		t.Fatal("invalid identity admitted")
	}
}
