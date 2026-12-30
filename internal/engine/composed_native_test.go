package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// This extends the existing two-node namespace qualification, not the
// installed systemd acceptance. Native forwarding processes are direct
// children in disposable roots; use the production renderers, private
// snapshot publisher, binary/process/listener/retirement readback.
const composedRoot = "/fixture"
const composedIP = "10.231.100.1"
const composedPeer = "10.231.100.2"
const composedFRPControl = composedIP + ":37100"
const composedBackhaulControl = composedIP + ":37200"
const composedBackhaulEntry = composedIP + ":37201"
const composedFRPBackend = "127.0.0.1:37300"
const composedBackhaulBackend = "127.0.0.1:37301"

type composedProcess struct {
	cmd            *exec.Cmd
	done           <-chan error
	binary, config string
}

func composedMark(t *testing.T, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(composedRoot, name), []byte("ready\n"), 0600); err != nil {
		t.Fatal(err)
	}
}
func composedWait(ctx context.Context, t *testing.T, condition func() bool, reason string) {
	t.Helper()
	for ctx.Err() == nil {
		if condition() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal(reason, ctx.Err())
}
func composedExists(name string) bool {
	_, err := os.Stat(filepath.Join(composedRoot, name))
	return err == nil
}
func composedStart(t *testing.T, ctx context.Context, bin, config, log string) *composedProcess {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(composedRoot, log), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, bin, "-c", config)
	cmd.Stdout, cmd.Stderr = f, f
	if err = cmd.Start(); err != nil {
		f.Close()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- errors.Join(cmd.Wait(), f.Close()); close(done) }()
	p := &composedProcess{cmd: cmd, done: done, binary: bin, config: config}
	t.Cleanup(func() { p.stop() })
	ready, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	composedWait(ready, t, func() bool {
		return verifyNativeProcess(cmd.Process.Pid, bin, config, 0, 0) == nil
	}, "actual native process invocation not verified")
	return p
}
func (p *composedProcess) stop() {
	select {
	case <-p.done:
		return
	default:
	}
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.done
	}
}
func (p *composedProcess) verify(t *testing.T) {
	t.Helper()
	if err := verifyNativeProcess(p.cmd.Process.Pid, p.binary, p.config, 0, 0); err != nil {
		t.Fatal("native process identity changed", err)
	}
}

// Distinct receiver transformations distinguish the two services. These
// are synthetic application payloads, not throughput or latency samples.
func composedReceiver(t *testing.T, addr string, tag byte) {
	t.Helper()
	tcp, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", addr)
	if err != nil {
		tcp.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { tcp.Close(); udp.Close() })
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				b := make([]byte, 64*1024)
				if _, err := io.ReadFull(c, b); err == nil {
					b[0] ^= tag
					_, _ = c.Write(b)
				}
			}()
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, peer, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			if n > 0 {
				buf[0] ^= tag
				_, _ = udp.WriteTo(buf[:n], peer)
			}
		}
	}()
}
func composedExchange(t *testing.T, ctx context.Context, network, addr string, tag byte) {
	t.Helper()
	n := 64 * 1024
	if network == "udp" {
		n = 1024
	}
	payload := make([]byte, n)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	want := bytes.Clone(payload)
	want[0] ^= tag
	composedWait(ctx, t, func() bool {
		c, err := net.DialTimeout(network+"4", addr, 300*time.Millisecond)
		if err != nil {
			return false
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if sent, err := c.Write(payload); err != nil || sent != len(payload) {
			return false
		}
		out := make([]byte, n)
		if network == "tcp" {
			_, err = io.ReadFull(c, out)
			return err == nil && bytes.Equal(out, want)
		}
		out = make([]byte, n+1)
		got, err := c.Read(out)
		return err == nil && bytes.Equal(out[:got], want)
	}, "independent "+network+" backend payload differs or unavailable")
}

type composedFRPSnapshot struct {
	identity nativeInstanceIdentity
	layout   nativeFileLayout
	config   []byte
	dir      string
}

func composedResources(side string) (protocol.Resource, protocol.Resource) {
	f := protocol.Resource{Engine: "frp", Instance: "composed-frp", FRP: &protocol.FRP{Credential: "composed-token"}}
	b := protocol.Resource{Engine: "backhaul", Instance: "composed-backhaul", Backhaul: &protocol.Backhaul{Transport: "tcp", Tunnel: composedBackhaulControl, Credential: "backhaul-token"}}
	if side == "a" {
		f.FRP.Server = &protocol.FRPServer{Control: composedFRPControl, ProxyBind: composedIP, ForceTLS: true, TLS: protocol.FRPMaterial{Certificate: "composed-certificate", Key: "composed-key"}}
		b.Backhaul.Role = "server"
		b.Backhaul.Entry = composedBackhaulEntry
		b.Backhaul.Backend = composedBackhaulBackend
		b.Backhaul.UDP = true
	} else {
		f.FRP.Client = &protocol.FRPClient{Server: composedFRPControl, Source: composedPeer, EnableTLS: true, ServerName: frpFixtureServerName, TLS: protocol.FRPMaterial{TrustedCA: "composed-certificate"},
			Proxies: []protocol.FRPProxy{{Name: "composed-tcp", Protocol: "tcp", Backend: composedFRPBackend}, {Name: "composed-udp", Protocol: "udp", Backend: composedFRPBackend}}}
		b.Backhaul.Role = "client"
	}
	return f, b
}
func composedFRPPublish(t *testing.T, v protocol.Resource, digest string) composedFRPSnapshot {
	t.Helper()
	dir := filepath.Join(composedRoot, "frp")
	d, err := frpDefinition(v)
	if err != nil {
		t.Fatal(err)
	}
	raw, refs, err := d.render(dir)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	i := nativeInstanceIdentity{Resource: v.Key(), Spec: protocol.Digest(spec), Binary: digest}
	layout := frpLayout(refs, 0)
	if err = publishFRPFiles(i, raw, refs, filepath.Join(composedRoot, "credentials"), dir, 0, 0, 0, ""); err != nil {
		t.Fatal(err)
	}
	return composedFRPSnapshot{i, layout, raw, dir}
}
func (f composedFRPSnapshot) marker(t *testing.T) *nativeInstanceMarker {
	t.Helper()
	m, err := inspectFRPFiles(f.identity, f.config, f.dir, 0, f.layout)
	if err != nil || m == nil {
		t.Fatal("exact FRP protected snapshot unavailable", err)
	}
	return m
}
func composedInventory(t *testing.T, ctx context.Context, frpPID, bhPID int) (FRPSocketReading, BackhaulListenerEvidence) {
	t.Helper()
	raw, err := exec.CommandContext(ctx, "/usr/bin/ss", "-H", "-lntup").Output()
	if err != nil {
		t.Fatal("native listener inventory", err)
	}
	reading := readFRPSockets(string(raw), []frpControlBind{{"tcp", "tcp", composedFRPControl}}, frpPID, nil, true)
	_, b := composedResources("a")
	bh, _, _ := readBackhaulListeners(string(raw), b, bhPID)
	return reading, bh
}

type composedPIDs struct{ FRP, Backhaul int }

func TestComposedNativeNode(t *testing.T) {
	phase := os.Getenv("NODRIX_COMPOSED_PHASE")
	if phase == "" {
		t.Skip("requires private two-node native namespace fixture")
	}
	side := os.Getenv("NODRIX_COMPOSED_SIDE")
	// Same private mapped-root and namespace selection as the existing
	// native link worker. Never run the fixture on an installed host.
	uidmap, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(uidmap))
	ns, err := os.Readlink("/proc/self/ns/net")
	marker, e := os.ReadFile(filepath.Join(composedRoot, "owner"))
	if err != nil || e != nil || os.Geteuid() != 0 || len(fields) != 3 || fields[0] != "0" || fields[1] == "0" || fields[2] != "1" ||
		ns != os.Getenv("NODRIX_WG_FIXTURE_NETNS") || strings.TrimSpace(string(marker)) == "" || strings.TrimSpace(string(marker)) != os.Getenv("NODRIX_WG_FIXTURE_OWNER") ||
		(side != "a" && side != "b") {
		t.Fatal("private mapped-root node fixture required")
	}
	credentials := filepath.Join(composedRoot, "credentials")
	if phase == "prepare" {
		if side != "a" {
			t.Fatal("wrong fixture provisioner")
		}
		if err = os.Mkdir(credentials, 0700); err != nil {
			t.Fatal(err)
		}
		frpFixtureMaterial(t, credentials, "composed")
		if err = os.WriteFile(filepath.Join(credentials, "backhaul-token"), []byte(rand.Text()), 0600); err != nil {
			t.Fatal(err)
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	frpBin := "/usr/local/bin/frps"
	frpDigest := os.Getenv("NODRIX_TEST_FRPS_SHA256")
	if side == "b" {
		frpBin = "/usr/local/bin/frpc"
		frpDigest = os.Getenv("NODRIX_TEST_FRPC_SHA256")
	}
	bhBin := "/usr/local/bin/backhaul"
	bhDigest := os.Getenv("NODRIX_TEST_BACKHAUL_SHA256")
	for _, a := range []struct{ path, digest string }{{frpBin, frpDigest}, {bhBin, bhDigest}} {
		if err = verifyBinary(ctx, a.path, a.digest); err != nil {
			t.Fatal("verified fixture artifact", err)
		}
	}
	f, b := composedResources(side)
	bh := Backhaul{Binary: bhBin, Digest: bhDigest, Root: composedRoot, Credentials: credentials, EngineGID: 0}
	bhDir, _ := bh.instance(b)
	frpDir := filepath.Join(composedRoot, "frp")
	if phase == "probe" || phase == "frp-absent" || phase == "backhaul-client-stopped" {
		if side != "a" {
			t.Fatal("wrong service entry node")
		}
		var pids composedPIDs
		raw, err := os.ReadFile(filepath.Join(composedRoot, "service-pids.json"))
		if err != nil || json.Unmarshal(raw, &pids) != nil {
			t.Fatal("missing fixture process identity", err)
		}
		if err = verifyNativeProcess(pids.FRP, frpBin, filepath.Join(frpDir, "config.json"), 0, 0); err != nil {
			t.Fatal(err)
		}
		if err = verifyNativeProcess(pids.Backhaul, bhBin, filepath.Join(bhDir, "config.toml"), 0, 0); err != nil {
			t.Fatal(err)
		}
		probeCtx, stop := context.WithTimeout(ctx, 35*time.Second)
		defer stop()
		var endpoints map[string]string
		composedWait(probeCtx, t, func() bool {
			fr, br := composedInventory(t, probeCtx, pids.FRP, pids.Backhaul)
			if ok, _ := frpSocketReadiness(fr); !ok || !br.Complete || br.Control.State != "verified" {
				return false
			}
			// Backhaul may retain its owned entry listeners during loss
			// of the sole client. Do not infer peer availability from them.
			if phase != "backhaul-client-stopped" && (br.EntryTCP.State != "verified" || br.EntryUDP.State != "verified") {
				return false
			}
			endpoints = map[string]string{}
			for _, o := range fr.Observed {
				n, a, ok := ParseBindClaim(o.Bind)
				if !ok || o.Scoped || o.Reserved || a.Addr() != netip.MustParseAddr(composedIP) || endpoints[n] != "" {
					return false
				}
				endpoints[n] = a.String()
			}
			if phase == "frp-absent" {
				return len(endpoints) == 0
			}
			return len(endpoints) == 2 && endpoints["tcp"] != "" && endpoints["udp"] != ""
		}, "owned native service listener evidence differs")
		for _, n := range []string{"tcp", "udp"} {
			if phase != "backhaul-client-stopped" {
				composedExchange(t, probeCtx, n, composedBackhaulEntry, 0x42)
			}
			if phase != "frp-absent" {
				composedExchange(t, probeCtx, n, endpoints[n], 0x19)
			}
		}
		switch phase {
		case "probe":
			t.Log("COMPOSED_FRP_DYNAMIC_AND_BACKHAUL_PAYLOAD_PASS verified unreserved TCP/UDP sockets, distinct receiver transformations")
		case "frp-absent":
			t.Log("COMPOSED_FRP_DISCONNECTED_BACKHAUL_UNAFFECTED_PASS")
		case "backhaul-client-stopped":
			t.Log("COMPOSED_BACKHAUL_DISCONNECTED_FRP_UNAFFECTED_PASS")
		}
		return
	}
	if phase != "serve" {
		t.Fatal("unknown fixture phase")
	}
	// Each root owns only its selected role and private configuration.
	if side == "b" {
		composedReceiver(t, composedFRPBackend, 0x19)
		composedReceiver(t, composedBackhaulBackend, 0x42)
	}
	snap := composedFRPPublish(t, f, frpDigest)
	if err = bh.publish(b, bhDir); err != nil {
		t.Fatal(err)
	}
	frpConfig := filepath.Join(snap.dir, "config.json")
	if err = exec.CommandContext(ctx, frpBin, "verify", "-c", frpConfig).Run(); err != nil {
		t.Fatal("native FRP config verification", err)
	}
	bhp := composedStart(t, ctx, bhBin, filepath.Join(bhDir, "config.toml"), "backhaul.log")
	fp := composedStart(t, ctx, frpBin, frpConfig, "frp.log")
	// Retirement of provisioning inputs is independent from the exact
	// published snapshots; both roles must remain inspectable.
	entries, err := os.ReadDir(credentials)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if err = os.Remove(filepath.Join(credentials, entry.Name())); err != nil {
			t.Fatal(err)
		}
	}
	if err = os.Remove(credentials); err != nil {
		t.Fatal(err)
	}
	snap.marker(t)
	if ok, err := bh.files(b, bhDir); err != nil || !ok {
		t.Fatal("owned Backhaul snapshot lost after provisioner retirement", err)
	}
	original := snap.marker(t)
	pids := composedPIDs{fp.cmd.Process.Pid, bhp.cmd.Process.Pid}
	raw, _ := json.Marshal(pids)
	if err = os.WriteFile(filepath.Join(composedRoot, "service-pids.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	composedMark(t, "services-ready")
	restarted, backhaulRestarted := false, false
	for ctx.Err() == nil && !composedExists("services-stop") {
		bhp.verify(t)
		fp.verify(t)
		if side == "b" && !restarted && composedExists("frp-stop") {
			fp.stop()
			composedMark(t, "frp-stopped")
			composedWait(ctx, t, func() bool { return composedExists("frp-resume") }, "explicit fixture resume not received")
			if !reflect.DeepEqual(original, snap.marker(t)) {
				t.Fatal("FRP material snapshot changed")
			}
			fp = composedStart(t, ctx, frpBin, frpConfig, "frp-resumed.log")
			restarted = true
			composedMark(t, "frp-resumed")
		}
		if side == "b" && restarted && !backhaulRestarted && composedExists("backhaul-stop") {
			bhp.stop()
			composedMark(t, "backhaul-stopped")
			composedWait(ctx, t, func() bool { return composedExists("backhaul-resume") }, "explicit Backhaul fixture resume not received")
			if ok, err := bh.files(b, bhDir); err != nil || !ok {
				t.Fatal("original Backhaul snapshot unavailable for recovery", err)
			}
			bhp = composedStart(t, ctx, bhBin, filepath.Join(bhDir, "config.toml"), "backhaul-resumed.log")
			backhaulRestarted = true
			composedMark(t, "backhaul-resumed")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if ctx.Err() != nil {
		t.Fatal(ctx.Err())
	}
	fp.stop()
	bhp.stop()
	m := snap.marker(t)
	if err = beginFRPRemoval(*m, snap.dir, 0, snap.layout); err != nil {
		t.Fatal(err)
	}
	if err = finishFRPRemoval(snap.identity, snap.dir, 0, snap.layout); err != nil {
		t.Fatal(err)
	}
	if err = confirmNativeAbsence(snap.dir, 0, syncDir); err != nil {
		t.Fatal(err)
	}
	bm, err := readNativeInstance(backhaulIdentity(b, bhDigest), bhDir, 0, backhaulFileLayout)
	if err != nil || bm == nil {
		t.Fatal("owned stopped Backhaul snapshot unavailable", err)
	}
	braw, err := json.Marshal(bm)
	if err != nil {
		t.Fatal(err)
	}
	if err = beginBackhaulRemoval(bhDir, braw, 0); err != nil {
		t.Fatal(err)
	}
	if err = finishBackhaulRemoval(b, bhDir, bhDigest, 0, os.Remove, syncDir); err != nil {
		t.Fatal(err)
	}
	if err = confirmBackhaulAbsence(bhDir, 0, syncDir); err != nil {
		t.Fatal(err)
	}
	t.Log("COMPOSED_NATIVE_SNAPSHOTS_RETIRED_PASS", side)
}
