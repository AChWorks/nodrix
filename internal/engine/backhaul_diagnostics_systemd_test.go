//go:build linux

package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/certificates"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// This installed fixture uses a separately named template derived from
// the packaged unit, a private state root, and an already-created private
// loopback-only network namespace in the dedicated Issue 1 lab guest.
// It never changes the canonical engine unit, existing instances, host
// networking or agent configuration. Native diagnostic endpoints bind
// wildcard addresses inside this namespace only.
func TestBackhaulNativeSystemdDiagnostics(t *testing.T) {
	if os.Getenv("NODRIX_TEST_BACKHAUL_DIAGNOSTICS_SYSTEMD") != "1" {
		t.Skip("requires the dedicated guest and a private network namespace")
	}
	scope, err := os.ReadFile("/root/nodrix-lab/SCOPE")
	if os.Geteuid() != 0 || err != nil || strings.TrimSpace(string(scope)) != "AChWorks/nodrix#1 dedicated lab" {
		t.Fatal("dedicated guest identity required")
	}
	ns := os.Getenv("NODRIX_TEST_BACKHAUL_NETNS")
	if filepath.Dir(ns) != "/run/netns" || !strings.HasPrefix(filepath.Base(ns), "nodrix-bh-") {
		t.Fatal("select the task-owned fixture namespace")
	}
	selected, err := os.Stat(ns)
	if err != nil {
		t.Fatal(err)
	}
	current, err := os.Stat("/proc/self/ns/net")
	if err != nil || !os.SameFile(selected, current) {
		t.Fatal("test not running in selected namespace", err)
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	loopback := false
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			loopback = iface.Flags&net.FlagUp != 0
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil || len(addrs) > 0 || iface.Flags&net.FlagUp != 0 {
			t.Fatal("namespace has non-loopback connectivity", iface.Name, err)
		}
	}
	if !loopback {
		t.Fatal("loopback not active")
	}
	raw, err := os.ReadFile(os.Getenv("NODRIX_TEST_BACKHAUL_TEMPLATE"))
	if err != nil || protocol.Digest(raw) != os.Getenv("NODRIX_TEST_BACKHAUL_TEMPLATE_SHA256") {
		t.Fatal("exact packaged template required", err)
	}
	if !strings.Contains(string(raw), "ReadWritePaths=-/var/lib/nodrix/backhaul/%i/backhaul.json") {
		t.Fatal("packaged usage-file contract missing")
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
	root, err := os.MkdirTemp("/var/lib/nodrix", "backhaul-diag-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(root)
	template := filepath.Join("/etc/systemd/system", name+"@.service")
	t.Log("FIXTURE", root, template, ns)
	if err = os.Chown(root, 0, gid); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(root, 0750); err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(raw), "/var/lib/nodrix/backhaul/", root+"/")
	text = strings.Replace(text, "[Service]\n", "[Service]\nNetworkNamespacePath="+ns+"\n", 1)
	if err = writeNativeFile(template, []byte(text), 0644, 0, 0); err != nil {
		t.Fatal(err)
	}
	cleanupTemplate := func() {
		entries, e := os.ReadDir(root)
		if e != nil || len(entries) != 0 {
			t.Errorf("retain fixture template/root for reconciliation: %s (%v)", root, e)
			return
		}
		if e = os.Remove(template); e != nil {
			t.Error(e)
			return
		}
		if out, e := exec.Command("systemctl", "daemon-reload").CombinedOutput(); e != nil {
			t.Errorf("fixture daemon reload: %v %s", e, out)
		}
		if e = os.Remove(root); e != nil {
			t.Error(e)
		}
	}
	t.Cleanup(cleanupTemplate)
	if out, e := exec.Command("systemctl", "daemon-reload").CombinedOutput(); e != nil {
		t.Fatalf("fixture daemon reload: %v %s", e, out)
	}
	credentials := t.TempDir()
	if err = os.WriteFile(filepath.Join(credentials, "fixture"), []byte("isolated-diagnostic-test-token"), 0600); err != nil {
		t.Fatal(err)
	}
	certificateStore := filepath.Join(credentials, "certificates")
	cert, key, err := certificates.SelfSigned([]string{"localhost", "127.0.0.1"}, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	generation, err := certificates.Publish(context.Background(), certificateStore, cert, key, []string{"localhost"})
	if err != nil {
		t.Fatal(err)
	}
	b := Backhaul{Binary: "/usr/local/bin/backhaul", Digest: "7f1b1439d7fe1d15ae0b376e15614fe13d8a12f6e07a90263e310ea2a9d601fb",
		Root: root, Credentials: credentials, Certificates: certificateStore, Systemctl: "/usr/bin/systemctl", Busctl: "/usr/bin/busctl", SS: "/usr/bin/ss",
		Template: template, TemplateDigest: protocol.Digest([]byte(text)), EngineUID: uid, EngineGID: gid, ObserveInterval: 100 * time.Millisecond}
	if err = verifyBinary(context.Background(), b.Binary, b.Digest); err != nil {
		t.Fatal(err)
	}
	for _, mode := range protocol.NativeBackhaulTransports() {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
			defer cancel()
			backend, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer backend.Close()
			udp, e := net.ListenPacket("udp4", backend.Addr().String())
			if e != nil {
				t.Fatal(e)
			}
			defer udp.Close()
			go func() {
				for {
					c, e := backend.Accept()
					if e != nil {
						return
					}
					go func() { defer c.Close(); _ = c.SetDeadline(time.Now().Add(5 * time.Second)); _, _ = io.Copy(c, c) }()
				}
			}()
			go func() {
				buf := make([]byte, 2048)
				for {
					n, a, e := udp.ReadFrom(buf)
					if e != nil {
						return
					}
					_, _ = udp.WriteTo(buf[:n], a)
				}
			}()
			var reserves []net.Listener
			reserve := func() uint16 {
				t.Helper()
				l, e := net.Listen("tcp4", "127.0.0.1:0")
				if e != nil {
					t.Fatal(e)
				}
				reserves = append(reserves, l)
				return uint16(l.Addr().(*net.TCPAddr).Port)
			}
			ctl, webServer, webClient := reserve(), reserve(), reserve()
			rangeStart, release := backhaulFixtureRange(t, "127.0.0.1")
			defer release()
			// This namespace has no external addresses; exercise the
			// actual upstream compact wildcard range, not an expansion.
			mapping := protocol.BackhaulMapping{Bind: strconv.Itoa(int(rangeStart)), EndPort: rangeStart + 1, Backend: backend.Addr().String()}
			addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(ctl)))
			diagnostic := mode == protocol.BackhaulWSSMux
			options := func(port uint16) protocol.BackhaulOptions {
				o := protocol.BackhaulOptions{SkipOptz: bhFixturePtr(mode != protocol.BackhaulTCPMux)}
				if diagnostic {
					o.WebPort = bhFixturePtr(port)
					o.Sniffer = bhFixturePtr(true)
					o.PPROF = bhFixturePtr(true)
				}
				return o
			}
			srv := protocol.Resource{Engine: "backhaul", Instance: "server-" + mode, Backhaul: &protocol.Backhaul{Role: protocol.BackhaulServer, Transport: mode, Tunnel: addr, Credential: "fixture",
				Native: &protocol.BackhaulNativeConfig{Mappings: []protocol.BackhaulMapping{mapping}, Options: options(webServer)}, UDP: mode == protocol.BackhaulTCP}}
			cli := protocol.Resource{Engine: "backhaul", Instance: "client-" + mode, Backhaul: &protocol.Backhaul{Role: protocol.BackhaulClient, Transport: mode, Tunnel: addr, Credential: "fixture", Native: &protocol.BackhaulNativeConfig{Options: options(webClient)}}}
			profile, _ := protocol.BackhaulProfile(mode)
			if profile.TLS {
				srv.Backhaul.TLS = &protocol.BackhaulTLS{Certificate: generation.Generation, Key: generation.Generation}
			}
			for _, l := range reserves {
				l.Close()
			}
			release()
			for _, v := range []protocol.Resource{srv, cli} {
				if err := v.Validate(); err != nil {
					t.Fatal(err)
				}
				o, e := b.Inspect(ctx, v)
				if e != nil || o.Present || !o.Exact {
					t.Fatal("fixture not absent", o, e)
				}
				t.Cleanup(func() {
					c, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					if err := b.Remove(c, v); err != nil {
						t.Errorf("fixture removal %s: %v", v.Key(), err)
					}
				})
				if e = b.Ensure(ctx, v); e != nil {
					t.Fatal("ensure", v.Key(), e)
				}
			}
			if profile.TLS {
				// Verify actual serving identity with independent trusted TLS.
				// This does not change or certify Backhaul's client verification.
				roots := x509.NewCertPool()
				if !roots.AppendCertsFromPEM(cert) {
					t.Fatal("fixture trust unavailable")
				}
				pair, e := certificates.ParsePair(cert, key)
				if e != nil {
					t.Fatal(e)
				}
				conn, e := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12})
				if e != nil {
					t.Fatal("shared generation server TLS", e)
				}
				peer := conn.ConnectionState().PeerCertificates
				conn.Close()
				if len(peer) == 0 || !bytes.Equal(peer[0].Raw, pair.Leaf.Raw) {
					t.Fatal("selected certificate not served")
				}
				t.Log("INSTALLED_SHARED_CERTIFICATE_PASS", mode, generation.Generation)
			}
			payload := bytes.Repeat([]byte("native-backhaul-fixture"), 32)
			echo := func(network, endpoint string) {
				t.Helper()
				for ctx.Err() == nil {
					c, e := net.DialTimeout(network, endpoint, 250*time.Millisecond)
					if e == nil {
						_ = c.SetDeadline(time.Now().Add(800 * time.Millisecond))
						_, e = c.Write(payload)
						got := make([]byte, len(payload))
						if e == nil {
							_, e = io.ReadFull(c, got)
						}
						c.Close()
						if e == nil && bytes.Equal(got, payload) {
							return
						}
					}
					time.Sleep(80 * time.Millisecond)
				}
				t.Fatal("payload unverified", network, endpoint)
			}
			traffic := func() {
				t.Helper()
				for port := int(rangeStart); port <= int(rangeStart)+1; port++ {
					endpoint := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
					if profile.EntryTCP {
						echo("tcp4", endpoint)
					}
					if profile.EntryUDP || srv.Backhaul.UDP {
						echo("udp4", endpoint)
					}
				}
			}
			traffic()
			if mode == protocol.BackhaulTCPMux {
				// The native optimizer is attempted, not reimplemented or
				// granted host privileges. Its failure is diagnostic.
				_, unit := b.instance(srv)
				raw, e := exec.CommandContext(ctx, "journalctl", "-u", unit, "--no-pager", "-o", "cat", "-n", "100").Output()
				if e != nil || !bytes.Contains(raw, []byte("Applying TCP optimizations")) || !bytes.Contains(raw, []byte("Failed to apply TCP tuning")) {
					t.Fatal("optimizer permission/effect evidence missing", e)
				}
				t.Log("NATIVE_OPTIMIZER_PASS attempted native tuning under existing unprivileged authority; host tuning denied; payload verified")
			}
			reading, e := b.ObserveBackhaulRuntime(ctx, srv)
			if e != nil || reading.Listeners == nil || len(reading.Listeners.Entries) == 0 {
				t.Fatal("range readback", reading, e)
			}
			for _, r := range reading.Listeners.Entries {
				if r.Listener.State != "verified" || r.Listener.ExpectedPorts != 2 || r.Listener.ObservedPorts != 2 {
					t.Fatal("range readback", r)
				}
			}
			// Explicit diagnostic option effects, actual native HTTP, and
			// persisted positive counts for both service identities.
			if diagnostic {
				client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
				get := func(port uint16, path string) []byte {
					t.Helper()
					url := fmt.Sprintf("http://127.0.0.1:%d%s", port, path)
					for ctx.Err() == nil {
						resp, e := client.Get(url)
						if e == nil {
							data, e := io.ReadAll(resp.Body)
							resp.Body.Close()
							if e == nil && resp.StatusCode == 200 && len(data) > 0 {
								return data
							}
						}
						time.Sleep(100 * time.Millisecond)
					}
					t.Fatal("native diagnostic endpoint unavailable", path)
					return nil
				}
				for _, port := range []uint16{6060, 6061} {
					if !bytes.Contains(get(port, "/debug/pprof/"), []byte("pprof")) {
						t.Fatal("native pprof unavailable")
					}
				}
				for _, port := range []uint16{webServer, webClient} {
					raw := get(port, "/stats")
					var v map[string]any
					if json.Unmarshal(raw, &v) != nil || v["tunnelStatus"] == nil {
						t.Fatal("native web stats not qualified")
					}
				}
				for _, v := range []protocol.Resource{srv, cli} {
					for ctx.Err() == nil {
						r, e := b.ObserveBackhaulRuntime(ctx, v)
						if e == nil && r.Usage != nil && r.Usage.State == "observed" && r.Usage.TotalBytes != nil && *r.Usage.TotalBytes > 0 && r.Listeners != nil && len(r.Listeners.Diagnostics) == 2 {
							for _, d := range r.Listeners.Diagnostics {
								if d.Listener.State != "verified" {
									t.Fatal("diagnostic ownership unverified", d)
								}
							}
							t.Logf("NATIVE_USAGE_PASS role=%s bytes=%d ports=%d", v.Backhaul.Role, *r.Usage.TotalBytes, *r.Usage.PortCount)
							break
						}
						time.Sleep(250 * time.Millisecond)
					}
					if ctx.Err() != nil {
						t.Fatal("native usage file did not update", v.Key())
					}
				}
			}
			// A peer disconnect intentionally restarts the native
			// transport workers (including listener shutdown/rebind), not
			// the Server systemd process. Assert actual process incarnation
			// and immutable ownership, not transient peer/socket readiness.
			dir, unit := b.instance(srv)
			sibling, e := b.unit(ctx, unit, dir)
			if e != nil || sibling["ActiveState"] != "active" || sibling["UnitFileState"] != "enabled" {
				t.Fatal(sibling, e)
			}
			pid, e := strconv.Atoi(sibling["MainPID"])
			if e != nil || pid <= 0 {
				t.Fatal("server PID", e)
			}
			start, e := peerProcessStart(pid)
			if e != nil {
				t.Fatal(e)
			}
			identity, e := nativeActivationIdentity(dir)
			if e != nil || identity == "" {
				t.Fatal("server immutable identity", e)
			}
			qualifyNativeActivation(t, ctx, b, cli, traffic, func() {
				got, e := b.unit(ctx, unit, dir)
				if e != nil || got["ActiveState"] != "active" || got["UnitFileState"] != "enabled" || got["MainPID"] != sibling["MainPID"] {
					t.Fatal("unrelated server service changed", got, e)
				}
				current, e := peerProcessStart(pid)
				if e != nil || current != start {
					t.Fatal("server process incarnation changed", e)
				}
				if e = b.pidOwns(pid, dir); e != nil {
					t.Fatal(e)
				}
				current, e = nativeActivationIdentity(dir)
				if e != nil || current != identity {
					t.Fatal("server config incarnation changed", e)
				}
				if owned, e := b.files(srv, dir); e != nil || !owned {
					t.Fatal("server configuration changed", e)
				}
			})
			// Credential sources remain in place for other cases; this
			// check specifically requires persisted usage after restart.
			if diagnostic {
				r, e := b.ObserveBackhaulRuntime(ctx, cli)
				if e != nil || r.Usage == nil || r.Usage.TotalBytes == nil || *r.Usage.TotalBytes == 0 {
					t.Fatal("usage lost on restart", r, e)
				}
				// A locally missing mutable file is not foreign immutable
				// ownership. Explicit stopped start restores only that file.
				o, e := b.ObserveInstance(ctx, cli)
				if e != nil {
					t.Fatal(e)
				}
				if e = b.ChangeInstance(ctx, cli, "stop", o); e != nil {
					t.Fatal(e)
				}
				dir, _ := b.instance(cli)
				if e = os.Remove(filepath.Join(dir, backhaulUsageName)); e != nil {
					t.Fatal(e)
				}
				o, e = b.ObserveInstance(ctx, cli)
				if e != nil || o.State != protocol.InstanceStopped || !o.Owned {
					t.Fatal("missing diagnostic file blocked owned lifecycle", o, e)
				}
				if e = b.ChangeInstance(ctx, cli, "start", o); e != nil {
					t.Fatal(e)
				}
				traffic()
				group := uint32(gid)
				if e = checkNativeMutableFile(filepath.Join(dir, backhaulUsageName), 0, &group); e != nil {
					t.Fatal("usage recovery", e)
				}
				t.Log("NATIVE_USAGE_RECOVERY_PASS missing file recreated only on explicit stopped start")
			}
			for _, v := range []protocol.Resource{cli, srv} {
				if e = b.Remove(ctx, v); e != nil {
					t.Fatal("remove", e)
				}
				o, e := b.Inspect(ctx, v)
				if e != nil || o.Present || !o.Exact {
					t.Fatal("absence unverified", o, e)
				}
			}
			if _, _, _, e = certificates.Load(certificateStore, generation.Generation, 0); e != nil {
				t.Fatal("consumer removal changed shared certificate", e)
			}
			t.Log("NATIVE_SYSTEMD_TRANSPORT_PASS", mode, "wildcard range, payload, independent activation, removal")
		})
	}
}
