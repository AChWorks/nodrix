package agent

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func relayFixtureListener(t *testing.T) net.Listener {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func TestManagedRelayJournal(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "relay.db")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "opaque:"+r.Host) }))
	defer server.Close()
	target, err := protocol.RelayTarget(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	var j *Journal
	start := func() error {
		t.Helper()
		var err error
		j, err = Open(ctx, path, "node", "epoch", nil)
		if err != nil {
			t.Fatal(err)
		}
		return j.StartManagedRelays(ctx, server.URL, time.Second, time.Second)
	}
	if err = start(); err != nil {
		t.Fatal(err)
	}
	defer func() { j.Close() }()
	management, enrollment := relayFixtureListener(t), relayFixtureListener(t)
	bind := management.Addr().String()
	enroll := enrollment.Addr().String()
	spec := protocol.ManagedRelay{Method: protocol.RelayTCP, Management: protocol.RelayEndpoint{Listen: bind, Address: bind, Target: target}, Enrollment: &protocol.RelayEndpoint{Listen: enroll, Address: enroll, Target: target}}
	resource := protocol.Resource{Engine: "relay", Instance: "hub", Relay: &spec}
	command := func(id, action string, v protocol.Resource) protocol.Command {
		return protocol.Command{ID: id, Node: "node", Epoch: "epoch", Actor: "panel-owner:test", Version: protocol.CommandManagedRelayVersion, Action: action, Resource: v}
	}
	execute := func(id, action, state string, v protocol.Resource) protocol.Receipt {
		t.Helper()
		cmd := command(id, action, v)
		r, e := j.Execute(ctx, cmd, "remote", nil)
		if e != nil || r.State != state || r.ValidateFor(cmd, "remote") != nil {
			t.Fatalf("%s: %+v %v", id, r, e)
		}
		return r
	}
	checkTLS := func(addr string) {
		t.Helper()
		tr, e := ManagementRouteTransport(server.Client().Transport.(*http.Transport), addr)
		if e != nil {
			t.Fatal(e)
		}
		defer tr.CloseIdleConnections()
		res, e := (&http.Client{Transport: tr, Timeout: 2 * time.Second}).Get(server.URL)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		raw, e := io.ReadAll(res.Body)
		if e != nil || string(raw) != "opaque:"+target || res.TLS == nil || len(res.TLS.VerifiedChains) == 0 {
			t.Fatal(string(raw), e)
		}
	}
	if _, err = j.Execute(ctx, command("local", "ensure", resource), "local", nil); err == nil {
		t.Fatal("unreviewed local target admitted")
	}
	wrong := spec
	wrong.Management.Target = "elsewhere.invalid:443"
	execute("wrong-target", "ensure", "rejected", protocol.Resource{Engine: "relay", Instance: "hub", Relay: &wrong})
	management.Close()
	execute("foreign", "ensure", "rejected", resource)
	// The second bind failed, so the first must also have been released.
	other, e := net.Listen("tcp", bind)
	if e != nil {
		t.Fatal("partial bind leaked", e)
	}
	other.Close()
	if c, e := net.DialTimeout("tcp", enroll, time.Second); e != nil {
		t.Fatal("foreign socket closed", e)
	} else {
		c.Close()
	}
	enrollment.Close()
	first := execute("enable", "ensure", "verified", resource)
	if !first.Equal(execute("enable", "ensure", "verified", resource)) {
		t.Fatal("replay changed receipt")
	}
	if !strings.Contains(execute("collision", "ensure", "rejected", protocol.Resource{Engine: "relay", Instance: "conflict", Relay: &spec}).Detail, "claim") {
		t.Fatal("missing durable claims")
	}
	checkTLS(bind)
	checkTLS(enroll)
	j.Close()
	if err = start(); err != nil {
		t.Fatal(err)
	}
	if j.relay.Ready()["hub"] != spec.Fingerprint() {
		t.Fatal("missing restarted listener evidence")
	}
	checkTLS(bind)
	j.Close()
	foreign, e := net.Listen("tcp", enroll)
	if e != nil {
		t.Fatal(e)
	}
	defer foreign.Close()
	if err = start(); err == nil || len(j.relay.Ready()) != 0 {
		t.Fatal("restart ignored occupied listener")
	}
	foreign.Close()
	execute("retry", "ensure", "verified", resource)
	checkTLS(enroll)
	execute("drift", "remove", "rejected", protocol.Resource{Engine: "relay", Instance: "hub", Relay: &wrong})
	checkTLS(bind)
	idle, e := net.DialTimeout("tcp", bind, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer idle.Close()
	execute("remove", "remove", "verified", resource)
	idle.SetReadDeadline(time.Now().Add(time.Second))
	if _, e = idle.Read(make([]byte, 1)); e == nil {
		t.Fatal("active stream retained")
	} else if n, ok := e.(net.Error); ok && n.Timeout() {
		t.Fatal("active stream not closed")
	}
	j.Close()
	if err = start(); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{bind, enroll} {
		l, e := net.Listen("tcp", addr)
		if e != nil {
			t.Fatal("removed listener restored", e)
		}
		l.Close()
	}
	var count int
	if err = j.db.QueryRow("SELECT count(*) FROM claims").Scan(&count); err != nil || count != 0 {
		t.Fatal("claims leaked", count, err)
	}
}
