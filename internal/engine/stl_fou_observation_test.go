package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// The released modern status contract can successfully describe the exact
// owned GRE interface while the receive mapping is missing. A saved-intent
// lease is not a receive-tuple witness. Exercise both public readbacks
// without requiring optional telemetry or mutating real native resources.
func TestModernGREFouObservationAndLifecycle(t *testing.T) {
	const good = `{"port":55347,"ipproto":47,"local":"192.0.2.1","peer":"192.0.2.2","peer_port":55347,"dev":"eth0"}`
	readFailed := errors.New("receiver inventory unavailable")
	for _, tc := range []struct {
		name, inventory                             string
		exact, owned, missingMetrics, paused, plain bool
		readErr                                     error
		wantLifecycle                               string
		wantFOU                                     int
	}{
		{name: "exact receiver", inventory: "[" + good + "]", exact: true, owned: true, wantLifecycle: protocol.InstanceActive, wantFOU: 1},
		{name: "exact without optional telemetry", inventory: "[" + good + "]", exact: true, owned: true, missingMetrics: true, wantLifecycle: protocol.InstanceActive, wantFOU: 1},
		{name: "missing receiver", inventory: "[]", owned: true, wantLifecycle: protocol.InstanceDrifted, wantFOU: 1},
		{name: "foreign receiver", inventory: "[" + strings.Replace(good, "192.0.2.1", "192.0.2.3", 1) + "]", wantLifecycle: protocol.InstanceDrifted, wantFOU: 1},
		{name: "readback unavailable", readErr: readFailed, wantFOU: 1},
		{name: "intentionally paused", owned: true, paused: true, wantLifecycle: protocol.InstanceStopped},
		{name: "unencapsulated GRE unchanged", plain: true, exact: true, owned: true, wantLifecycle: protocol.InstanceActive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, k, v := nativeEvidenceFixture(t, "gre", "")
			status.MachineDecoded = true
			status.SavedConsistency = "canonical_link_lease"
			status.Link.ProviderIdentity = stlProviderIdentity{Incarnation: providerIncarnation, Revision: providerRevision}
			status.Link.DesiredLifecycle = "active"
			status.LocalActivation = &stlLocalActivation{State: "up", IfIndex: 6}
			if !tc.plain {
				v.Link.Backend, v.Link.UDPPort = protocol.STLModeGREFou, 55347
				status.Link.Encapsulation = "fou"
				status.Gre.Encapsulation = json.RawMessage(`"fou"`)
				k.Info.Data.Encap = &kernelTunnelEncapsulation{Type: "fou", Sport: 55347, Dport: 55347}
			}
			if tc.paused {
				status.Link.DesiredLifecycle = "paused"
				status.LocalActivation.State = "down"
				status.Verified = false
			}
			i := stlSavedIntent{Schema: 1, ID: v.Instance, State: "committed", Link: &stlSavedLink{
				stlLink: status.Link, UnderlayLocal: v.Link.UnderlayLocal, UnderlayPeer: v.Link.UnderlayPeer,
				GRE: &stlSavedGRE{UDPPort: v.Link.UDPPort},
			}}
			calls := 0
			s := STL{nativeReads: &stlNativeReadback{
				status: func(_ context.Context, id string) (stlResult, error) {
					if id != v.Instance {
						t.Fatal("unexpected status identity")
					}
					return status, nil
				},
				intent: func(_ context.Context, id string) (stlSavedIntent, error) {
					if id != v.Instance {
						t.Fatal("unexpected saved identity")
					}
					return i, nil
				},
				kernel: func(_ context.Context, withStats bool) ([]kernelLink, error) {
					if !withStats {
						t.Fatal("unexpected identity query")
					}
					if tc.missingMetrics {
						return nil, errors.New("optional telemetry unavailable")
					}
					return []kernelLink{k}, nil
				},
				ip: func(_ context.Context, args ...string) ([]byte, error) {
					switch strings.Join(args, " ") {
					case "-4 -json route get 192.0.2.2 from 192.0.2.1":
						return []byte(`[{"from":"192.0.2.1","dev":"eth0"}]`), nil
					case "-json fou show":
						calls++
						return []byte(tc.inventory), tc.readErr
					default:
						t.Fatalf("unexpected native read: %v", args)
						return nil, nil
					}
				},
			}}
			o, err := s.Inspect(context.Background(), v)
			if tc.readErr != nil {
				if !errors.Is(err, tc.readErr) {
					t.Fatalf("inspect ignored native failure: %+v %v", o, err)
				}
			} else if err != nil || !o.Present || o.Exact != tc.exact || o.Owned != tc.owned || (o.PassiveLink != nil) != (tc.exact && !tc.missingMetrics) {
				t.Fatalf("inspection=%+v err=%v", o, err)
			}
			if calls != tc.wantFOU {
				t.Fatalf("inspect receiver reads %d want %d", calls, tc.wantFOU)
			}
			calls = 0
			lifecycle, err := s.ObserveInstance(context.Background(), v)
			if tc.readErr != nil {
				if !errors.Is(err, tc.readErr) {
					t.Fatalf("lifecycle ignored native failure: %+v %v", lifecycle, err)
				}
			} else if err != nil || lifecycle.State != tc.wantLifecycle || !lifecycle.Owned {
				t.Fatalf("lifecycle=%+v err=%v want %s", lifecycle, err, tc.wantLifecycle)
			}
			if calls != tc.wantFOU {
				t.Fatalf("lifecycle receiver reads %d want %d", calls, tc.wantFOU)
			}
		})
	}
}
