package engine

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// These are fixture-only projections of the upstream v2 read API, not a
// product telemetry contract. Never retain complete native admin responses
// (which may contain arbitrary metadata) or imply ownership from an ID.
type registrationFixtureClient struct {
	Key      string
	User     string
	ClientID string
	RunID    string
	Online   bool
}
type registrationFixtureProxy struct {
	Name     string
	User     string
	ClientID string
	Spec     struct {
		Type     string
		TCP, UDP *struct{ RemotePort *uint16 }
	}
	Status struct {
		State string `json:"phase"`
	}
}

func (p registrationFixtureProxy) port() *uint16 {
	switch p.Spec.Type {
	case "tcp":
		if p.Spec.TCP != nil {
			return p.Spec.TCP.RemotePort
		}
	case "udp":
		if p.Spec.UDP != nil {
			return p.Spec.UDP.RemotePort
		}
	}
	return nil
}

type registrationFixturePage[T any] struct {
	Page, PageSize, Total int
	Items                 []T
}

func registrationFixturePages[T any](ctx context.Context, httpClient *http.Client, endpoint, password, route string) ([]T, error) {
	// Exercise upstream pagination instead of assuming all records fit in one
	// response. The test's only expected entries are its two private clients
	// and four proxies; this bound is fixture-specific, not product policy.
	var result []T
	total := -1
	for page := 1; page <= 5; page++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+route+fmt.Sprintf("?page=%d&pageSize=1", page), nil)
		if err != nil {
			return nil, err
		}
		req.SetBasicAuth("fixture-observer", password)
		resp, err := httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		var env struct {
			Code int
			Data registrationFixturePage[T]
		}
		err = json.NewDecoder(resp.Body).Decode(&env)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || env.Code != 200 {
			return nil, fmt.Errorf("registration response status %d code %d decode=%t", resp.StatusCode, env.Code, err == nil)
		}
		d := env.Data
		if d.Page != page || d.PageSize != 1 || d.Total < 0 || d.Total > 4 || len(d.Items) > 1 || (total >= 0 && total != d.Total) {
			return nil, fmt.Errorf("registration fixture page changed during observation")
		}
		total = d.Total
		result = append(result, d.Items...)
		if len(result) == total {
			return result, nil
		}
		if len(d.Items) == 0 {
			return nil, fmt.Errorf("registration fixture incomplete page")
		}
	}
	return nil, fmt.Errorf("registration fixture expected entries not fully observed")
}

func TestFRPNativeRegistrationEvidence(t *testing.T) {
	for _, release := range []string{"OLD", "NEW"} {
		t.Run(release, func(t *testing.T) {
			prefix := "NODRIX_TEST_" + release + "_"
			server, client := os.Getenv(prefix+"FRPS_BINARY"), os.Getenv(prefix+"FRPC_BINARY")
			if server == "" && client == "" {
				t.Skip("requires independently verified selected FRP release")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
			defer cancel()
			for _, item := range []struct{ bin, digest string }{{server, os.Getenv(prefix + "FRPS_SHA256")}, {client, os.Getenv(prefix + "FRPC_SHA256")}} {
				if !filepath.IsAbs(item.bin) || !protocol.ValidDigest(item.digest) {
					t.Fatal("exact FRP artifact identity required")
				}
				f, e := os.Open(item.bin)
				if e != nil {
					t.Fatal(e)
				}
				e = verifyArtifactDigest(ctx, f, item.digest)
				f.Close()
				if e != nil {
					t.Fatal(e)
				}
				out, e := exec.CommandContext(ctx, item.bin, "--version").Output()
				if e != nil {
					t.Fatal(e)
				}
				t.Logf("verified %s %s %s", filepath.Base(item.bin), strings.TrimSpace(string(out)), item.digest)
			}
			root := t.TempDir()
			sr, cr := frpFixtureMaterial(t, root, "registration")
			a, b := frpFixtureNetwork(t), frpFixtureNetwork(t)
			admin, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer admin.Close()
			adminPort := admin.Addr().(*net.TCPAddr).Port
			endpoint := "http://" + admin.Addr().String()
			password := rand.Text()
			hc := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			defer hc.CloseIdleConnections()
			write := func(label, binary string, value any) string {
				t.Helper()
				raw, e := marshalFRPLiteral(value)
				if e != nil {
					t.Fatal(e)
				}
				p := filepath.Join(root, label+".json")
				if e = os.WriteFile(p, raw, 0600); e != nil {
					t.Fatal(e)
				}
				if e = exec.CommandContext(ctx, binary, "verify", "-c", p).Run(); e != nil {
					t.Fatal("native fixture configuration verification", e)
				}
				return p
			}
			start := func(label, binary, p string) (*exec.Cmd, func()) {
				t.Helper()
				f, e := os.OpenFile(filepath.Join(root, label+".log"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
				if e != nil {
					t.Fatal(e)
				}
				c := exec.CommandContext(ctx, binary, "-c", p)
				c.Stdout, c.Stderr = f, f
				if e = c.Start(); e != nil {
					f.Close()
					t.Fatal(e)
				}
				var once sync.Once
				stop := func() { once.Do(func() { _ = c.Process.Kill(); _ = c.Wait(); _ = f.Close() }) }
				t.Cleanup(stop)
				return c, stop
			}
			s := frpServerConfig{BindAddr: a.control.Addr().String(), BindPort: a.control.Port(), ProxyBindAddr: a.entry.Addr().String(),
				Auth:       frpFileAuth(filepath.Join(root, sr.Token)),
				Transport:  frpServerTransport{TLS: frpServerTLS{Force: true, frpTLSFiles: frpTLSFiles{CertFile: filepath.Join(root, sr.Certificate), KeyFile: filepath.Join(root, sr.Key)}}},
				AllowPorts: []frpPortRange{{Single: a.entry.Port()}, {Single: b.entry.Port()}}}
			serverPath := write("server", server, struct {
				frpServerConfig
				WebServer struct {
					Addr           string
					Port           int
					User, Password string
				} `json:"webServer"`
			}{s, struct {
				Addr           string
				Port           int
				User, Password string
			}{"127.0.0.1", adminPort, "fixture-observer", password}})
			clientPath := func(label, id, user string, ep frpLoopbackEndpoints, dynamic bool) string {
				remote := ep.entry.Port()
				if dynamic {
					remote = 0
				}
				c := frpClientConfig{ServerAddr: a.control.Addr().String(), ServerPort: a.control.Port(), Auth: frpFileAuth(filepath.Join(root, cr.Token)),
					Transport: frpClientTransport{Protocol: "tcp", TLS: frpClientTLS{Enable: true, ServerName: frpFixtureServerName, frpTLSFiles: frpTLSFiles{TrustedCAFile: filepath.Join(root, cr.TrustedCA)}}},
					Proxies: []frpProxyConfig{{Name: label + "-tcp", Type: "tcp", LocalIP: ep.backend.Addr().String(), LocalPort: ep.backend.Port(), RemotePort: remote},
						{Name: label + "-udp", Type: "udp", LocalIP: ep.backend.Addr().String(), LocalPort: ep.backend.Port(), RemotePort: remote}}}
				return write(label, client, struct {
					frpClientConfig
					ClientID string `json:"clientID,omitempty"`
					User     string `json:"user,omitempty"`
				}{c, id, user})
			}
			fixed := clientPath("fixed", "fixture-fixed-id", "", a, false)
			dynamic := clientPath("dynamic", "", "fixture-user", b, true)
			a.release()
			b.release()
			admin.Close()
			sp, stopServer := start("server-process", server, serverPath)
			defer stopServer()
			var lastObservation string
			wait := func(label string, fn func() bool) {
				t.Helper()
				deadline := time.Now().Add(15 * time.Second)
				for ctx.Err() == nil && time.Now().Before(deadline) {
					if fn() {
						return
					}
					time.Sleep(100 * time.Millisecond)
				}
				// Only fixture-projected fields and known diagnostic markers,
				// never native admin bodies or complete native process logs.
				for _, name := range []string{"server-process", "fixed-process", "dynamic-process", "fixed-reconnected"} {
					if raw, err := os.ReadFile(filepath.Join(root, name+".log")); err == nil {
						log := string(raw)
						t.Logf("%s: login_success=%t login_failure=%t proxy_success=%t certificate_error=%t port_conflict=%t", name, strings.Contains(log, "login to server success"), strings.Contains(log, "login to the server failed"), strings.Contains(log, "start proxy success"), strings.Contains(log, "x509:"), strings.Contains(log, "port already used"))
					}
				}
				t.Fatalf("fixture did not converge: %s; last projected observation: %s", label, lastObservation)
			}
			wait("admin authentication", func() bool {
				r, e := hc.Get(endpoint + "/api/v2/proxies")
				if e != nil {
					return false
				}
				io.Copy(io.Discard, r.Body)
				r.Body.Close()
				return r.StatusCode == http.StatusUnauthorized
			})
			read := func() ([]registrationFixtureClient, []registrationFixtureProxy, error) {
				cl, e := registrationFixturePages[registrationFixtureClient](ctx, hc, endpoint, password, "/api/v2/clients")
				if e != nil {
					lastObservation = "clients: " + e.Error()
					return nil, nil, e
				}
				px, e := registrationFixturePages[registrationFixtureProxy](ctx, hc, endpoint, password, "/api/v2/proxies")
				if e != nil {
					lastObservation = "proxies: " + e.Error()
				} else {
					raw, _ := json.Marshal(struct {
						Clients []registrationFixtureClient
						Proxies []registrationFixtureProxy
					}{cl, px})
					lastObservation = string(raw)
				}
				return cl, px, e
			}
			wait("empty authenticated registry", func() bool { c, p, e := read(); return e == nil && len(c) == 0 && len(p) == 0 })
			_, stopA := start("fixed-process", client, fixed)
			defer stopA()
			var firstRun, dynamicRun, dynamicID string
			verify := func(cl []registrationFixtureClient, px []registrationFixtureProxy, label, user, id string, port uint16, online bool) (string, bool) {
				var row registrationFixtureClient
				found := 0
				for _, v := range cl {
					if v.User == user && (id == "" || v.ClientID == id) && v.Online == online {
						row = v
						found++
					}
				}
				// The native registry clears a disconnected client's runID;
				// the retained logical identity is not a live session.
				if found != 1 || row.ClientID == "" || row.Key == "" || (online && row.RunID == "") || (!online && row.RunID != "") {
					return "", false
				}
				names := []string{}
				for _, p := range px {
					if p.User != user || p.ClientID != row.ClientID {
						continue
					}
					if online {
						if p.Status.State != "online" || p.port() == nil || *p.port() != port {
							return "", false
						}
					} else if p.Status.State != "offline" || p.port() != nil {
						return "", false
					}
					names = append(names, p.Name+":"+p.Spec.Type)
				}
				sort.Strings(names)
				base := label
				if user != "" {
					base = user + "." + base
				}
				if len(names) != 2 || names[0] != base+"-tcp:tcp" || names[1] != base+"-udp:udp" {
					return "", false
				}
				return row.RunID, true
			}
			wait("explicit client ID and fixed named proxies", func() bool {
				cl, px, e := read()
				if e != nil {
					return false
				}
				run, ok := verify(cl, px, "fixed", "", "fixture-fixed-id", a.entry.Port(), true)
				if ok {
					firstRun = run
				}
				return ok
			})
			_, stopB := start("dynamic-process", client, dynamic)
			defer stopB()
			wait("both named clients and actual allocated ports", func() bool {
				cl, px, e := read()
				if e != nil {
					return false
				}
				run, ok := verify(cl, px, "fixed", "", "fixture-fixed-id", a.entry.Port(), true)
				dr, dok := verify(cl, px, "dynamic", "fixture-user", "", b.entry.Port(), true)
				if !ok || !dok || run != firstRun || len(px) != 4 {
					return false
				}
				for _, v := range cl {
					if v.User == "fixture-user" && v.Online {
						dynamicID = v.ClientID
					}
				}
				dynamicRun = dr
				return dynamicID != ""
			})
			ss, e := exec.LookPath("ss")
			if e != nil {
				t.Fatal(e)
			}
			checkSockets := func(fixedOnline bool) {
				t.Helper()
				wait("independently owned server sockets", func() bool {
					raw, e := exec.CommandContext(ctx, ss, "-H", "-lntup").Output()
					if e != nil {
						return false
					}
					expected := map[string]*ListenerEvidence{}
					for _, k := range []string{bindClaim("tcp", a.control.String()), bindClaim("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(adminPort))), bindClaim("tcp", a.entry.String()), bindClaim("udp", a.entry.String()), bindClaim("tcp", b.entry.String()), bindClaim("udp", b.entry.String())} {
						expected[k] = &ListenerEvidence{State: "absent"}
					}
					complete, conflict := readOwnedListeners(string(raw), expected, sp.Process.Pid)
					if !complete || conflict != "" || verifyNativeProcess(sp.Process.Pid, server, serverPath, os.Getuid(), os.Getgid()) != nil {
						return false
					}
					for k, v := range expected {
						if !fixedOnline && (k == bindClaim("tcp", a.entry.String()) || k == bindClaim("udp", a.entry.String())) {
							if v.State != "absent" {
								return false
							}
							continue
						}
						if v.State != "verified" || !v.OwnedMatch {
							return false
						}
					}
					return true
				})
			}
			checkSockets(true)
			t.Log("FRP_REGISTRATION_PAGED_ONLINE_PASS explicit fixed client ID, names, protocols, actual dynamic ports and owned sockets")
			if dynamicID != dynamicRun {
				t.Fatal("implicit identity does not match the observed runID fallback")
			}
			t.Log("FRP_REGISTRATION_IMPLICIT_ID_PASS clientID falls back to runID")
			// Preserve the independence of data-plane proof: the API alone
			// cannot establish receiver payload delivery.
			payload := make([]byte, 64*1024)
			if _, e = rand.Read(payload); e != nil {
				t.Fatal(e)
			}
			verifyNativeForwardingEcho(t, ctx, "FRP registration fixed", "4", a.entry.String(), payload)
			verifyNativeForwardingEcho(t, ctx, "FRP registration dynamic", "4", b.entry.String(), payload)
			stopA()
			wait("retained offline row differs from actual registration", func() bool {
				cl, px, e := read()
				if e != nil {
					return false
				}
				_, ok := verify(cl, px, "fixed", "", "fixture-fixed-id", a.entry.Port(), false)
				dr, dok := verify(cl, px, "dynamic", "fixture-user", dynamicID, b.entry.Port(), true)
				return ok && dok && dr == dynamicRun
			})
			checkSockets(false)
			t.Log("FRP_REGISTRATION_OFFLINE_HISTORY_PASS offline rows have no current remote port or runID; sibling stays online")
			_, stopA2 := start("fixed-reconnected", client, fixed)
			defer stopA2()
			wait("stable explicit client ID after process replacement", func() bool {
				cl, px, e := read()
				if e != nil {
					return false
				}
				run, ok := verify(cl, px, "fixed", "", "fixture-fixed-id", a.entry.Port(), true)
				dr, dok := verify(cl, px, "dynamic", "fixture-user", dynamicID, b.entry.Port(), true)
				return ok && run != firstRun && dok && dr == dynamicRun
			})
			checkSockets(true)
			verifyNativeForwardingEcho(t, ctx, "FRP registration reconnected", "4", a.entry.String(), payload)
			t.Log("FRP_REGISTRATION_RECONNECT_PASS stable clientID, distinct runID, independent sibling")
		})
	}
}
