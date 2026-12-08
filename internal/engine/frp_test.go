package engine

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestFRPProjectionClaims(t *testing.T) {
	server := protocol.Resource{Engine: "frp", Instance: "srv", FRP: &protocol.FRP{Credential: "token", Server: &protocol.FRPServer{Control: "127.0.0.1:7000", ProxyBind: "127.0.0.2", AllowPorts: []protocol.FRPPortRange{{Start: 9000, End: 9100}, {Start: 65535, End: 65535}}, ForceTLS: true}}}
	d, err := frpDefinition(server)
	if err != nil || d.Server.BindPort != 7000 || d.Server.ProxyBindAddr != "127.0.0.2" || d.Server.AllowPorts[0] != (frpPortRange{Start: 9000, End: 9100}) || d.Server.AllowPorts[1].Single != 65535 {
		t.Fatal("native mapping", d, err)
	}
	want := []string{"tcp:127.0.0.1:7000", "tcp-range:127.0.0.2:9000-9100", "udp-range:127.0.0.2:9000-9100", "tcp:127.0.0.2:65535", "udp:127.0.0.2:65535"}
	if got := (FRP{}).Claims(server); !reflect.DeepEqual(got, want) {
		t.Fatal("compact claims", got)
	}
	server.FRP.Server.AllowPorts = nil
	if got := (FRP{}).Claims(server); !reflect.DeepEqual(got, want[:1]) {
		t.Fatal("unreserved server acquired proxy claims", got)
	}
	client := protocol.Resource{Engine: "frp", Instance: "cli", FRP: &protocol.FRP{Credential: "token", Client: &protocol.FRPClient{Server: "[2001:db8::1]:7000", Source: "10.8.1.1", EnableTLS: true, ServerName: "fixture.invalid", Proxies: []protocol.FRPProxy{{Name: "literal-{{name}}", Protocol: "udp", Backend: "127.0.0.1:53", RemotePort: 0}}}}}
	d, err = frpDefinition(client)
	if err != nil || d.Client.ServerAddr != "2001:db8::1" || d.Client.LoginFailExit != nil || d.Client.Proxies[0].RemotePort != 0 || d.Client.Transport.ConnectServerLocalIP != "10.8.1.1" {
		t.Fatal("native client projection", err)
	}
	raw, _, err := d.render(t.TempDir())
	if err != nil || strings.Contains(string(raw), "{{") || strings.Contains(string(raw), "loginFailExit") {
		t.Fatal("literal native projection failed", err)
	}
	var native frpClientConfig
	if err = json.Unmarshal(raw, &native); err != nil || native.Proxies[0].Name != client.FRP.Client.Proxies[0].Name {
		t.Fatal("native intent lost", err)
	}
	if got := (FRP{}).Claims(client); len(got) != 0 {
		t.Fatal("client acquired server claims", got)
	}
	if err = (FRP{}).Ensure(context.Background(), client); err == nil || !IsNoEffect(err) {
		t.Fatal("unconfigured role admitted effect", err)
	}
}
func TestFRPBindIntervalOverlap(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"tcp-range:127.0.0.1:1-65535", "tcp:127.0.0.1:65535", true},
		{"tcp-range:127.0.0.1:9000-9100", "tcp-range:127.0.0.1:9100-9200", true},
		{"tcp-range:127.0.0.1:9000-9100", "tcp-range:127.0.0.1:9101-9200", false},
		{"tcp-range:127.0.0.1:9000-9100", "tcp:127.0.0.2:9000", false},
		{"tcp-range:[::]:9000-9100", "tcp:127.0.0.2:9100", true},
		{"tcp-range:[::]:9000-9100", "udp:127.0.0.2:9100", false},
		{"udp-range:[2001:db8::1]:9000-9100", "udp:[::]:9099", true},
		{"udp-range:[::ffff:127.0.0.1]:9000-9100", "udp:127.0.0.1:9099", true},
		{"udp-range:[::]:0-9100", "udp:127.0.0.1:9099", false},
	} {
		if got := BindClaimsOverlap(tc.a, tc.b); got != tc.want || BindClaimsOverlap(tc.b, tc.a) != tc.want {
			t.Fatal(tc, got)
		}
	}
}

func TestFRPObservedListenersNotClaims(t *testing.T) {
	raw := "tcp LISTEN 0 128 127.0.0.1:7000 0.0.0.0:* users:((\"frps\",pid=123,fd=3))\n" +
		"tcp LISTEN 0 128 127.0.0.2:8000 0.0.0.0:* users:((\"frps\",pid=123,fd=4))\n" +
		"udp UNCONN 0 0 127.0.0.2:8001 0.0.0.0:* users:((\"frps\",pid=123,fd=5))\n" +
		"tcp LISTEN 0 128 127.0.0.2:9000 0.0.0.0:* users:((\"frps\",pid=123,fd=6))\n" +
		"tcp LISTEN 0 128 127.0.0.2:8002 0.0.0.0:* users:((\"other\",pid=456,fd=7))\n" +
		"udp UNCONN 0 0 127.0.0.2:8003 0.0.0.0:* users:((\"frps\",pid=123,fd=8),(\"other\",pid=456,fd=9))\n" +
		"tcp LISTEN 0 128 127.0.0.2:8004 0.0.0.0:*\n"
	r := readFRPSockets(raw, "tcp:127.0.0.1:7000", 123, []string{"tcp-range:127.0.0.2:8000-8005", "udp-range:127.0.0.2:8000-8005"}, true)
	if !r.Complete || r.Control.State != "verified" || len(r.Observed) != 3 {
		t.Fatal(r)
	}
	for _, s := range r.Observed {
		if s.Reserved != (s.Bind != "tcp:127.0.0.2:9000") {
			t.Fatal(s)
		}
	}
	unreserved := readFRPSockets(raw, "tcp:127.0.0.1:7000", 123, nil, true)
	for _, s := range unreserved.Observed {
		if s.Reserved {
			t.Fatal("native socket became a reservation", s)
		}
	}
	partial := readFRPSockets(raw+"broken\n", "tcp:127.0.0.1:7000", 123, nil, true)
	if ok, _ := frpSocketReadiness(partial); ok {
		t.Fatal("partial inventory qualified")
	}
}
