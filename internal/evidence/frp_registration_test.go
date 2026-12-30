package evidence

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestFRPRegistrationAssessment(t *testing.T) {
	v := protocol.Resource{Engine: "frp", Instance: "client", FRP: &protocol.FRP{Credential: "local-token", Client: &protocol.FRPClient{Server: "127.0.0.1:7000", User: "user", ClientID: "client-id", Proxies: []protocol.FRPProxy{{Name: "web", Protocol: "tcp", Backend: "127.0.0.1:8080", RemotePort: 0}}}}}
	raw, _ := json.Marshal(v)
	server := RuntimeExpectation{Node: "server-node", Epoch: "epoch", Resource: "frp:server", SpecSHA256: protocol.Digest([]byte("server")), Fence: 3, FRPRole: "server"}
	client := RuntimeExpectation{Node: "client-node", Epoch: server.Epoch, Resource: v.Key(), SpecSHA256: protocol.Digest(raw), Fence: 7, FRPRole: "client"}
	v.FRP.Client.Proxies[0].Options.Enabled = new(false)
	disabled, _ := json.Marshal(v)
	stale := client
	stale.SpecSHA256 = protocol.Digest(disabled)
	if _, err := AssessFRPProxyRegistration(ManagedFRPEvidence{}, server, stale, v, "web"); err == nil {
		t.Fatal("disabled proxy selectable")
	}
	v.FRP.Client.Proxies[0].Options.Enabled = nil
	pid, port, fence := 123, uint16(8001), int64(3)
	for _, tc := range []struct {
		name, want string
		change     func(*ManagedFRPEvidence)
	}{
		{"matched", "matched", func(s *ManagedFRPEvidence) {}},
		{"partial", "unavailable", func(s *ManagedFRPEvidence) {
			s.Reading.Registration.State = "partial"
			s.Reading.Registration.Reason = "changed"
		}},
		{"wrong revision", "unavailable", func(s *ManagedFRPEvidence) { s.SpecSHA256 = protocol.Digest([]byte("wrong")) }},
		{"foreign", "ambiguous", func(s *ManagedFRPEvidence) { s.Reading.Registration.Proxies[0].ClientID = "other" }},
		{"offline", "historical", func(s *ManagedFRPEvidence) {
			s.Reading.Registration.Clients[0].Online = false
			s.Reading.Registration.Clients[0].RunID = ""
			s.Reading.Registration.Proxies[0].Phase = "offline"
			s.Reading.Registration.Proxies[0].RemotePort = nil
		}},
		{"missing", "not_observed", func(s *ManagedFRPEvidence) { s.Reading.Registration.Proxies = []engine.FRPRegisteredProxy{} }},
		{"implicit", "ambiguous", func(s *ManagedFRPEvidence) { s.Reading.Registration.Clients[0].RunID = "client-id" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			s := ManagedFRPEvidence{TelemetryIdentity: TelemetryIdentity{Node: server.Node, Epoch: server.Epoch, Resource: server.Resource, StartedAt: now, ObservedAt: now}, Fence: &fence, SpecSHA256: server.SpecSHA256, PeerState: "unmeasured", ServiceState: "unmeasured", Reading: &engine.FRPRuntimeReading{Role: "server", ConfigurationState: "verified", ProcessState: "verified", MainPID: &pid, Registration: &engine.FRPRegistrationReading{Source: engine.FRPRegistrationSource, State: "observed", Listener: engine.ListenerEvidence{State: "verified", OwnedMatch: true}, Clients: []engine.FRPRegisteredClient{{Key: "user.client-id", User: "user", ClientID: "client-id", RunID: "run-id", Online: true}}, Proxies: []engine.FRPRegisteredProxy{{Name: "user.web", User: "user", ClientID: "client-id", Protocol: "tcp", Phase: "online", RemotePort: &port}}}}}
			if tc.name == "matched" {
				client := client
				proxy := &v.FRP.Client.Proxies[0]
				old := *proxy
				proxy.Protocol = "https"
				proxy.Route = &protocol.FRPRoute{Subdomain: "web"}
				data, _ := json.Marshal(v)
				client.SpecSHA256 = protocol.Digest(data)
				row := &s.Reading.Registration.Proxies[0]
				before := *row
				row.Protocol = "https"
				row.RemotePort = nil
				for digest, want := range map[string]string{proxy.Route.Digest(): "matched", "": "ambiguous", protocol.Digest(nil): "ambiguous"} {
					row.RouteSHA256 = digest
					got, err := AssessFRPProxyRegistration(s, server, client, v, "web")
					if err != nil || got.State != want || got.RemotePort != nil {
						t.Fatal(got, err)
					}
				}
				*row = before
				*proxy = old
			}
			tc.change(&s)
			got, err := AssessFRPProxyRegistration(s, server, client, v, "web")
			if err != nil || got.State != tc.want || got.PeerState != "unmeasured" || got.ServiceState != "unmeasured" || (got.RemotePort != nil) != (tc.want == "matched") {
				t.Fatalf("state=%+v error=%v", got, err)
			}
		})
	}
}
