package agent

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Exercises real native STL and Backhaul adapters with the same Journal,
// not independent mock claims or the installed Agent database. The two
// lab guests are selected and verified separately by the lab operator.
// No fixture credential contents or native engine logs are printed.
func TestNativeSharedAddressLab(t *testing.T) {
	phase := os.Getenv("NODRIX_TEST_SHARED_PHASE")
	if phase == "" {
		t.Skip("select an authorized dedicated lab fixture")
	}
	marker, err := os.ReadFile("/root/nodrix-lab/SCOPE")
	if os.Geteuid() != 0 || err != nil || strings.TrimSpace(string(marker)) != "AChWorks/nodrix#1 dedicated lab" {
		t.Fatal("dedicated lab scope required")
	}
	dir := os.Getenv("NODRIX_TEST_SHARED_STATE")
	if filepath.Dir(dir) != "/root/nodrix-lab" || !strings.HasPrefix(filepath.Base(dir), "r1-shared-") {
		t.Fatal("explicit dedicated fixture state required")
	}
	var f struct {
		Provider       protocol.Resource   `json:"provider"`
		Services       []protocol.Resource `json:"services"`
		STLDigest      string              `json:"stl_digest"`
		BackhaulDigest string              `json:"backhaul_digest"`
		TemplateDigest string              `json:"template_digest"`
	}
	raw, err := os.ReadFile(filepath.Join(dir, "fixture.json"))
	if err != nil || json.Unmarshal(raw, &f) != nil || f.Provider.Validate() != nil || f.Provider.Link == nil || len(f.Services) != 2 ||
		!protocol.ValidDigest(f.STLDigest) || !protocol.ValidDigest(f.BackhaulDigest) || !protocol.ValidDigest(f.TemplateDigest) {
		t.Fatal("invalid selected fixture", err)
	}
	for _, s := range []string{f.Provider.Link.UnderlayLocal, f.Provider.Link.UnderlayPeer} {
		a, e := netip.ParseAddr(s)
		if e != nil || !a.IsPrivate() {
			t.Fatal("private underlay required")
		}
	}
	local, e := netip.ParsePrefix(f.Provider.Link.Local)
	if e != nil || !local.Addr().IsPrivate() {
		t.Fatal("private local overlay required")
	}
	peer, e := netip.ParsePrefix(f.Provider.Link.Peer)
	if e != nil || !peer.Addr().IsPrivate() {
		t.Fatal("private peer overlay required")
	}
	server := f.Services[0].Backhaul != nil && f.Services[0].Backhaul.Role == protocol.BackhaulServer
	for _, v := range f.Services {
		if v.Validate() != nil || v.Backhaul == nil || !strings.HasPrefix(v.Instance, "r1-shared-") || !strings.HasPrefix(v.Backhaul.Credential, "r1-shared-") {
			t.Fatal("invalid service fixture")
		}
		if server {
			if v.Backhaul.Role != protocol.BackhaulServer {
				t.Fatal("inconsistent role")
			}
			for _, s := range []string{v.Backhaul.Tunnel, v.Backhaul.Entry} {
				a, e := protocol.ParseBindEndpoint(s)
				if e != nil || a.Addr() != local.Addr() {
					t.Fatal("server must consume selected overlay IP")
				}
			}
			a, e := netip.ParseAddrPort(v.Backhaul.Backend)
			if e != nil || !a.Addr().IsLoopback() {
				t.Fatal("fixture backend must be loopback")
			}
		} else {
			a, e := netip.ParseAddrPort(v.Backhaul.Tunnel)
			if e != nil || v.Backhaul.Role != protocol.BackhaulClient || a.Addr() != peer.Addr() {
				t.Fatal("client must dial selected peer overlay")
			}
		}
	}
	u, err := user.Lookup("nodrix-backhaul")
	if err != nil {
		t.Fatal(err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		t.Fatal(err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		t.Fatal(err)
	}
	stl := engine.STL{Binary: "/usr/local/bin/stl", IP: "/usr/sbin/ip", Digest: f.STLDigest}
	backhaul := engine.Backhaul{Binary: "/usr/local/bin/backhaul", Digest: f.BackhaulDigest, Root: "/var/lib/nodrix/backhaul",
		Credentials: filepath.Join(dir, "credentials"), Systemctl: "/usr/bin/systemctl", SS: "/usr/bin/ss",
		Template: "/etc/systemd/system/nodrix-backhaul@.service", TemplateDigest: f.TemplateDigest,
		EngineUID: uid, EngineGID: gid, ObserveInterval: 100 * time.Millisecond}
	registry := engine.Registry{"stl": stl, "backhaul": backhaul}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	path := filepath.Join(dir, "journal.db")
	if phase == "create" {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("fixture journal exists")
		}
		for _, v := range append([]protocol.Resource{f.Provider}, f.Services...) {
			o, e := registry[v.Engine].Inspect(ctx, v)
			if e != nil || o.Present || !o.Exact {
				t.Fatal("fixture not absent", v.Key(), o, e)
			}
		}
	} else if _, err := os.Stat(path); err != nil {
		t.Fatal("fixture journal missing", err)
	}
	j, err := Open(ctx, path, "shared-fixture", "r1", registry)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	do := func(id, action string, v protocol.Resource, fence int64, want string) protocol.Receipt {
		t.Helper()
		c := protocol.Command{Version: protocol.Version, ID: id, Node: "shared-fixture", Epoch: "r1", Actor: "local-uid:0", Action: action, Resource: v, Fence: fence}
		r, e := j.Execute(ctx, c, "local", nil)
		if e != nil || r.State != want || !r.Match(c) {
			t.Fatal(id, r, e)
		}
		t.Log(id, r.State, r.Detail)
		return r
	}
	verified := func(v protocol.Resource, wantPresent bool) {
		t.Helper()
		o, e := registry[v.Engine].Inspect(ctx, v)
		if e != nil || !o.Exact || o.Present != wantPresent || wantPresent && !o.Owned {
			t.Fatal("native state mismatch", v.Key(), o, e)
		}
	}
	rejectRemoval := func(id string) {
		t.Helper()
		if r := do(id, "remove", f.Provider, 1, "rejected"); !strings.Contains(r.Detail, "dependent managed or unresolved resource: backhaul:") {
			t.Fatal("unexpected dependency result", r)
		}
		verified(f.Provider, true)
	}
	switch phase {
	case "create":
		for i, v := range append([]protocol.Resource{f.Provider}, f.Services...) {
			do("take-"+strconv.Itoa(i), "takeover", v, 0, "verified")
			do("ensure-"+strconv.Itoa(i), "ensure", v, 1, "verified")
			verified(v, true)
		}
		if server {
			rejectRemoval("provider-before-removal")
		}
	case "remove-first":
		verified(f.Provider, true)
		// The selected peer may already be disconnected. Native ownership,
		// not current listener readiness, is the removal precondition.
		target, err := registry[f.Services[0].Engine].Inspect(ctx, f.Services[0])
		if err != nil || !target.Present || !target.Owned {
			t.Fatal("removal target not owned", target, err)
		}
		verified(f.Services[1], true)
		do("remove-first", "remove", f.Services[0], 1, "verified")
		verified(f.Services[0], false)
		verified(f.Services[1], true)
		if server {
			rejectRemoval("provider-sibling-live")
		}
	case "remove-rest":
		verified(f.Services[0], false)
		// The last peer can also be removed first on the other guest.
		target, err := registry[f.Services[1].Engine].Inspect(ctx, f.Services[1])
		if err != nil || !target.Present || !target.Owned {
			t.Fatal("removal target not owned", target, err)
		}
		do("remove-rest", "remove", f.Services[1], 1, "verified")
		verified(f.Services[1], false)
		do("remove-provider", "remove", f.Provider, 1, "verified")
		verified(f.Provider, false)
	default:
		t.Fatal("unknown fixture phase")
	}
	t.Log("NATIVE_SHARED_ADDRESS_PASS", phase, server)
}
