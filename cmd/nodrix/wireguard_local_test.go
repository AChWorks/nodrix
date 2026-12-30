package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func publicWireGuardFixture() protocol.Resource {
	key := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	return protocol.Resource{Engine: "stl", Instance: "lnk_11111111111111111111111111111111", Link: &protocol.Link{
		Backend: protocol.STLModeWireGuard, Local: "10.1.0.1/30", Peer: "10.1.0.2/30", UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2",
		WireGuard: &protocol.WireGuardLink{LocalPublicKey: key(1), PeerPublicKey: key(2), ListenPort: 51820, PeerPort: 51821},
	}}
}

func TestWireGuardLocalExactOperationAndReceipt(t *testing.T) {
	testProtectedLocalExactOperationAndReceipt(t, runWireGuardLocal, publicWireGuardFixture(), publicIPsecFixture(protocol.STLModeIPsecESP))
}

func publicIPsecFixture(mode string) protocol.Resource {
	return protocol.Resource{Engine: "stl", Instance: "lnk_11111111111111111111111111111111", Link: &protocol.Link{
		Backend: mode, Local: "10.1.0.0/31", Peer: "10.1.0.1/31", UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2",
		IPsec: &protocol.STLIPsecLink{ProviderIncarnation: "i1:11111111111111111111111111111111"},
	}}
}

func TestIPsecLocalExactOperationAndReceipt(t *testing.T) {
	for _, mode := range []string{protocol.STLModeIPsecESP, protocol.STLModeIPsecNATT} {
		t.Run(mode, func(t *testing.T) {
			testProtectedLocalExactOperationAndReceipt(t, runIPsecLocal, publicIPsecFixture(mode), publicWireGuardFixture())
		})
	}
}

func TestCarrierLocalExactOperationAndReceipt(t *testing.T) {
	for _, mode := range []string{"wss", "quic", "masque", "spoof"} {
		t.Run(mode, func(t *testing.T) {
			v := publicWireGuardFixture()
			v.Link.Carrier = &protocol.STLCarrierLink{ProviderIncarnation: "i1:11111111111111111111111111111111", Interface: "stl-carrier"}
			f := false
			switch mode {
			case "wss":
				v.Link.Backend = protocol.STLModeWSS
				v.Link.Carrier.WSS = &protocol.STLWSSConfig{Role: "listen", TCPPort: 443, PublicTLS: &f}
			case "quic":
				v.Link.Backend = protocol.STLModeQUIC
				v.Link.Carrier.QUIC = &protocol.STLQUICConfig{Role: "dial", UDPPort: 443, ForwardUDPPort: 51900, PublicHTTP3: &f}
			case "spoof":
				v.Link.Backend = protocol.STLModeSpoof
				v.Link.WireGuard = nil
				v.Link.Local, v.Link.Peer = "10.1.0.1/32", "10.1.0.2/32"
				v.Link.Carrier.Spoof = &protocol.STLSpoofConfig{Role: "creator", ListenPort: 51000, PeerPort: 51001, OuterProtocol: "udp", LocalPublicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"}
			case "masque":
				v.Link.Backend = protocol.STLModeMASQUE
				v.Link.WireGuard = nil
				v.Link.Local, v.Link.Peer = "10.1.0.1/32", "10.1.0.2/32"
				v.Link.Carrier.MASQUE = &protocol.STLMASQUEConfig{Role: "listen", Transport: "h2", TCPPort: 443, PublicTLS: &f}
			}
			run := func(ctx context.Context, args []string, out, stderr io.Writer) error {
				return runCarrierLocal(ctx, append([]string{"-mode", mode}, args...), out, stderr)
			}
			testProtectedLocalExactOperationAndReceipt(t, run, v, publicWireGuardFixture())
		})
	}
}

func testProtectedLocalExactOperationAndReceipt(t *testing.T, run func(context.Context, []string, io.Writer, io.Writer) error, v, foreign protocol.Resource) {
	t.Helper()
	dir := t.TempDir()
	socket := filepath.Join(dir, "socket")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	calls := make(chan protocol.Command, 8)
	replies := make(chan string, 8)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/operations/selected" || r.Method != "POST" {
			t.Error("unexpected request", r.Method, r.URL.Path)
		}
		var c protocol.Command
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			t.Error(err)
			return
		}
		calls <- c
		var mode string
		select {
		case mode = <-replies:
		default:
			t.Error("unexpected operation", c.Action)
			http.Error(w, "unexpected operation", http.StatusBadRequest)
			return
		}
		receipt := protocol.NewReceipt(c, "verified", "fixture")
		receipt.Observed = "present"
		receipt.LocalAuthority = true
		if c.Action == "takeover" || c.Action == "release" {
			receipt.CurrentFence = c.Fence + 1
			receipt.LocalAuthority = c.Action == "takeover"
		}
		switch mode {
		case "denied":
			http.Error(w, "denied", http.StatusForbidden)
			return
		case "rejected":
			receipt.State = "rejected"
			receipt.Observed = ""
		case "wrong":
			receipt.Node = "other-node"
		case "missing":
			receipt.Observed = ""
		}
		json.NewEncoder(w).Encode(receipt)
	})}
	defer srv.Close()
	go srv.Serve(listener)
	cfg := agentConfig{Node: "fixture-node", Epoch: "fixture-epoch", Socket: socket}
	file := func(name string, value any) string {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	configPath := file("agent.json", map[string]string{"node": cfg.Node, "epoch": cfg.Epoch, "socket": cfg.Socket})
	resourcePath := file("public.json", v)
	args := []string{"-config", configPath, "-action", "adopt", "-resource", resourcePath, "-operation", "fixture-adopt", "-fence", "1"}
	for _, mode := range []string{"verified", "verified", "rejected", "wrong", "missing", "denied"} {
		replies <- mode
		var out bytes.Buffer
		err = run(context.Background(), args, &out, io.Discard)
		if (err == nil) != (mode == "verified") {
			t.Fatal(mode, out.String(), err)
		}
		c := <-calls
		if c.Action != "adopt" || c.ID != "fixture-adopt" || c.Fence != 1 || c.Node != cfg.Node || c.Epoch != cfg.Epoch || !reflect.DeepEqual(c.Resource, v) || c.Validate() != nil || c.Version != c.WireVersion() {
			t.Fatal(c)
		}
		if mode == "verified" || mode == "rejected" {
			var r protocol.Receipt
			if json.Unmarshal(out.Bytes(), &r) != nil || r.ValidateFor(c, "local") != nil || r.State != mode {
				t.Fatal(out.String())
			}
		}
		if mode == "wrong" && out.Len() != 0 {
			t.Fatal("unbound receipt emitted")
		}
	}
	for _, bad := range [][]string{
		append(append([]string{}, args...), "-handoff", resourcePath),
		append(append([]string{}, args[:len(args)-2]...), "-fence", "-1"),
		append(append([]string{}, args[:len(args)-4]...), "-operation", ""),
		{"-config", configPath, "-action", "import", "-handoff", resourcePath},
		{"-config", configPath, "-action", "observe", "-link", "foreign"},
		{"-config", configPath, "-action", "create", "-request", resourcePath, "-handoff", "relative"},
	} {
		if err := run(context.Background(), bad, io.Discard, io.Discard); err == nil {
			t.Fatal("invalid input accepted", bad)
		}
	}
	select {
	case c := <-calls:
		t.Fatal("invalid input contacted socket", c)
	default:
	}
	// A different protected mode must not be sent to the Agent.
	other := file("foreign.json", foreign)
	foreignArgs := append([]string{}, args...)
	foreignArgs[5] = other
	if err := run(context.Background(), foreignArgs, io.Discard, io.Discard); err == nil {
		t.Fatal("wrong protected resource admitted")
	}
	select {
	case c := <-calls:
		t.Fatal("wrong mode contacted socket", c)
	default:
	}
	// Every exact ownership action uses the same selected-node route.
	for _, action := range []string{"takeover", "release"} {
		exactArgs := append([]string{}, args...)
		exactArgs[3] = action
		exactArgs[7] = "fixture-" + action
		replies <- "verified"
		if err := run(context.Background(), exactArgs, io.Discard, io.Discard); err != nil {
			t.Fatal(action, err)
		}
		if c := <-calls; c.Action != action || !reflect.DeepEqual(c.Resource, v) || c.Version != c.WireVersion() {
			t.Fatal(c)
		}
	}
	if err := os.WriteFile(resourcePath, []byte(`{"private_key":"fixture","psk":"fixture"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), args, io.Discard, io.Discard); err == nil {
		t.Fatal("unknown private field admitted")
	}
}

func TestIPsecLocalRejectsInapplicableSelection(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(configPath, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	offer := filepath.Join(dir, "offer")
	review := filepath.Join(dir, "review")
	for _, args := range [][]string{
		{"-action", "resume", "-handoff", offer, "-review", review},
		{"-action", "retire", "-link", "lnk_11111111111111111111111111111111"},
		{"-action", "activate-staged", "-link", "lnk_11111111111111111111111111111111", "-review", review, "-handoff", offer},
		{"-action", "connect", "-link", "lnk_11111111111111111111111111111111"},
		{"-action", "status", "-resource", "relative"},
		{"-action", "create", "-request", review, "-handoff", offer, "-fence", "0"},
	} {
		args = append([]string{"-config", configPath}, args...)
		var out bytes.Buffer
		if err := runIPsecLocal(context.Background(), args, &out, io.Discard); err == nil || out.Len() != 0 {
			t.Fatal("inapplicable action accepted", args, out.String(), err)
		}
	}
}

func TestCarrierLocalSelectionRejectsUnsupportedCombinations(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(cfg, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	offer, review := filepath.Join(dir, "offer"), filepath.Join(dir, "review")
	for _, args := range [][]string{
		{"-mode", "unknown", "-action", "preview", "-handoff", offer},
		{"-mode", "quic", "-action", "reconcile-vacant", "-link", "lnk_11111111111111111111111111111111", "-review", review},
		{"-mode", "wss", "-action", "retire", "-link", "lnk_11111111111111111111111111111111"},
		{"-mode", "spoof", "-action", "retire", "-link", "lnk_11111111111111111111111111111111", "-review", review, "-handoff", offer},
		{"-mode", "spoof", "-action", "import", "-handoff", offer, "-review", review},
		{"-mode", "wss", "-action", "create", "-request", review, "-handoff", offer, "-certificate-file", "/cert"},
		{"-mode", "masque", "-action", "resume", "-handoff", offer, "-review", review, "-web-origin", "http://127.0.0.1:8080"},
		{"-mode", "quic", "-action", "status", "-resource", review},
		{"-mode", "spoof", "-action", "adopt", "-resource", review, "-handoff", offer, "-operation", "op", "-fence", "0"},
	} {
		args = append([]string{"-config", cfg}, args...)
		var out bytes.Buffer
		if err := runCarrierLocal(context.Background(), args, &out, io.Discard); err == nil || out.Len() != 0 || !strings.Contains(err.Error(), "carrier.local.arguments") {
			t.Fatal("unsupported local selection accepted", args, err)
		}
	}
}

func TestProtectedLocalRecoverySelection(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(cfg, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	const id = "lnk_11111111111111111111111111111111"
	const replacement = "lnk_22222222222222222222222222222222"
	key := publicWireGuardFixture().Link.WireGuard.LocalPublicKey
	source, output, review := filepath.Join(dir, "temporary"), filepath.Join(dir, "offer"), filepath.Join(dir, "review")
	for _, tc := range []struct {
		mode  string
		args  []string
		valid bool
	}{
		{"wireguard", []string{"-action", "recover-handoff", "-link", id, "-source", source, "-handoff", output}, true},
		{"ipsec", []string{"-action", "recover-handoff", "-link", id, "-source", source, "-handoff", output}, true},
		{"wireguard", []string{"-action", "intent", "-link", id}, true},
		{"wireguard", []string{"-action", "retire", "-link", id, "-public-key", key}, true},
		{"carrier", []string{"-mode", "wss", "-action", "replacement-plan", "-link", id}, true},
		{"carrier", []string{"-mode", "wss", "-action", "supersede", "-link", id, "-replacement", replacement, "-review", review}, true},
		{"wireguard", []string{"-action", "recover-handoff", "-link", id, "-handoff", output}, false},
		{"ipsec", []string{"-action", "recover-handoff", "-link", id, "-source", source, "-handoff", output, "-review", review}, false},
		{"wireguard", []string{"-action", "retire", "-link", id}, false},
		{"wireguard", []string{"-action", "retire", "-link", id, "-public-key", "invalid"}, false},
		{"carrier", []string{"-mode", "quic", "-action", "replacement-plan", "-link", id}, false},
		{"carrier", []string{"-mode", "wss", "-action", "supersede", "-link", id, "-replacement", replacement}, false},
		{"carrier", []string{"-mode", "wss", "-action", "replacement-plan", "-link", id, "-review", review}, false},
	} {
		var out bytes.Buffer
		err := runProtectedSTLLocal(context.Background(), tc.mode, append([]string{"-config", cfg}, tc.args...), &out, io.Discard)
		if err == nil || out.Len() != 0 {
			t.Fatal("unexpected result", tc.mode, tc.args, err)
		}
		// This fixture deliberately has no native provider: correct
		// selection reaches the ordinary missing-provider diagnostic.
		if strings.Contains(err.Error(), "selected Agent has no configured STL provider") != tc.valid {
			t.Fatal("wrong selection admission", tc.mode, tc.args, err)
		}
	}
}
