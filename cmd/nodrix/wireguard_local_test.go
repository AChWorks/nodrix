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
		mode := <-replies
		receipt := protocol.NewReceipt(c, "verified", "fixture")
		receipt.Observed = "present"
		receipt.LocalAuthority = true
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
	v := publicWireGuardFixture()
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
		err = runWireGuardLocal(context.Background(), args, &out, io.Discard)
		if (err == nil) != (mode == "verified") {
			t.Fatal(mode, out.String(), err)
		}
		c := <-calls
		if c.Action != "adopt" || c.ID != "fixture-adopt" || c.Fence != 1 || c.Node != cfg.Node || c.Epoch != cfg.Epoch || !reflect.DeepEqual(c.Resource, v) || c.Validate() != nil {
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
		if err := runWireGuardLocal(context.Background(), bad, io.Discard, io.Discard); err == nil {
			t.Fatal("invalid input accepted", bad)
		}
	}
	select {
	case c := <-calls:
		t.Fatal("invalid input contacted socket", c)
	default:
	}
	if err := os.WriteFile(resourcePath, []byte(`{"private_key":"fixture"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runWireGuardLocal(context.Background(), args, io.Discard, io.Discard); err == nil {
		t.Fatal("unknown private field admitted")
	}
}
