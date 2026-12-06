package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise the real page decoder with deterministic adversarial upstream
// responses. These are synthetic registries, not a native capacity claim.
func TestFRPRegistrationMultiPageAcquisition(t *testing.T) {
	const n = frpRegistryPageSize + 3
	for _, tc := range []struct {
		name, state, reason string
	}{
		{"complete", "observed", ""},
		{"total-change", "partial", "registration_page_changed"},
		{"duplicate-client", "partial", "registration_page_changed"},
		{"short-client-page", "partial", "registration_page_incomplete"},
		{"duplicate-proxy", "partial", "registration_page_changed"},
		{"session-churn", "partial", "registration_client_snapshot_changed"},
		{"second-page-denied", "partial", "registration_authentication_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			auth := frpWebCredentials{"fixture-reader", "fixture-password"}
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := calls.Add(1)
				user, password, ok := r.BasicAuth()
				page, err := strconv.Atoi(r.URL.Query().Get("page"))
				if !ok || user != auth.User || password != auth.Password || err != nil ||
					page < 1 || page > 2 || r.URL.Query().Get("pageSize") != strconv.Itoa(frpRegistryPageSize) ||
					r.Method != http.MethodGet {
					http.Error(w, "invalid fixture request", http.StatusBadRequest)
					t.Error("unexpected page acquisition")
					return
				}
				clients := r.URL.Path == "/api/v2/clients"
				if !clients && r.URL.Path != "/api/v2/proxies" {
					t.Error("unexpected registry route")
					http.NotFound(w, r)
					return
				}
				if tc.name == "second-page-denied" && clients && page == 2 {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				total := n
				if tc.name == "total-change" && clients && page == 2 {
					total++
				}
				start := (page - 1) * frpRegistryPageSize
				end := min(start+frpRegistryPageSize, n)
				if tc.name == "short-client-page" && clients && page == 1 {
					end--
				}
				items := []map[string]any{}
				for i := start; i < end; i++ {
					k := i
					if page == 2 && i == start &&
						((clients && tc.name == "duplicate-client") || (!clients && tc.name == "duplicate-proxy")) {
						k = 0
					}
					id := fmt.Sprintf("fixture-%03d", k)
					if clients {
						run := "run-" + id
						if tc.name == "session-churn" && call >= 5 && i == 0 {
							run += "-reconnected"
						}
						items = append(items, map[string]any{"key": id, "clientID": id, "runID": run, "online": true})
					} else {
						items = append(items, map[string]any{"name": id, "clientID": id,
							"spec":   map[string]any{"type": "tcp", "tcp": map[string]any{"remotePort": 10000 + k}},
							"status": map[string]any{"phase": "online"}})
					}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 200, "data": map[string]any{
					"total": total, "page": page, "pageSize": frpRegistryPageSize, "items": items}})
			}))
			defer s.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			r := captureFRPRegistration(ctx, s.Client(), s.Listener.Addr().String(), auth,
				ListenerEvidence{State: "verified", OwnedMatch: true})
			if r.State != tc.state || r.Reason != tc.reason || r.Validate() != nil {
				t.Fatalf("state=%s reason=%s clients=%d proxies=%d", r.State, r.Reason, len(r.Clients), len(r.Proxies))
			}
			if tc.name == "complete" {
				if len(r.Clients) != n || len(r.Proxies) != n || calls.Load() != 6 ||
					r.Clients[n-1].ClientID != fmt.Sprintf("fixture-%03d", n-1) ||
					r.Proxies[n-1].RemotePort == nil || *r.Proxies[n-1].RemotePort != 10000+n-1 {
					t.Fatal("multi-page tail or bracket missing")
				}
			}
			if tc.name == "duplicate-client" || tc.name == "total-change" || tc.name == "second-page-denied" {
				if len(r.Clients) != frpRegistryPageSize || len(r.Proxies) != 0 || calls.Load() != 2 {
					t.Fatal("partial retained page or early termination differs")
				}
			}
			t.Logf("FRP_REGISTRATION_PAGINATION_PASS %s: %s, %d clients, %d proxies, %d requests", tc.name, r.State, len(r.Clients), len(r.Proxies), calls.Load())
		})
	}
}

// Real loopback TCP ownership: the test process owns the listening and
// accepted socket. The parent is a separate live process, not its owner.
// Model a stale positive listener observation before a foreign bind.
// Verify the foreign peer receives ZERO HTTP bytes (not just no successful
// request). A positive control proves ss attribution works on this host.
func TestFRPRegistrationForeignSocketNoAuthentication(t *testing.T) {
	ss, err := exec.LookPath("ss")
	if err != nil {
		t.Skip("native ss required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	auth := frpWebCredentials{"fixture-reader", "fixture-password"}
	var count atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != auth.User || p != auth.Password {
			t.Error("positive control lacks expected fixture authentication")
		}
		count.Add(1)
		fmt.Fprintf(w, `{"code":200,"data":{"total":0,"page":1,"pageSize":%d,"items":[]}}`, frpRegistryPageSize)
	}))
	defer server.Close()
	verified := ListenerEvidence{State: "verified", OwnedMatch: true}
	own := frpRegistrationHTTP(ctx, server.Listener.Addr().String(), ss, os.Getpid(), func() bool { return true })
	got := captureFRPRegistration(ctx, own, server.Listener.Addr().String(), auth, verified)
	own.CloseIdleConnections()
	if got.State != "observed" || count.Load() != 3 {
		t.Fatalf("positive native tuple control failed: %s/%s, requests=%d", got.State, got.Reason, count.Load())
	}
	foreign, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	type result struct {
		accepted bool
		bytes    int
		err      error
	}
	seen := make(chan result, 1)
	go func() {
		conn, err := foreign.Accept()
		if err != nil {
			seen <- result{err: err}
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
		var buf [1024]byte
		n, err := conn.Read(buf[:])
		seen <- result{accepted: true, bytes: n, err: err}
	}()
	parent := os.Getppid()
	start, err := peerProcessStart(parent)
	if err != nil || parent == os.Getpid() {
		t.Fatal("independent selected process unavailable", err)
	}
	identity := func() bool {
		current, err := peerProcessStart(parent)
		return err == nil && current == start
	}
	acq, stop := context.WithTimeout(ctx, 750*time.Millisecond)
	defer stop()
	wrong := frpRegistrationHTTP(acq, foreign.Addr().String(), ss, parent, identity)
	got = captureFRPRegistration(acq, wrong, foreign.Addr().String(), auth, verified)
	wrong.CloseIdleConnections()
	if got.State != "unavailable" || got.Reason != "registration_source_unavailable" ||
		len(got.Clients) != 0 || len(got.Proxies) != 0 {
		t.Fatalf("foreign socket was not refused: %s/%s", got.State, got.Reason)
	}
	select {
	case res := <-seen:
		if !res.accepted || res.bytes != 0 || !errors.Is(res.err, io.EOF) {
			t.Fatalf("foreign socket was not accepted and closed before any request bytes: accepted=%t bytes=%d err=%v", res.accepted, res.bytes, res.err)
		}
	case <-ctx.Done():
		t.Fatal("foreign connection was not independently observed")
	}
	t.Log("FRP_REGISTRATION_FOREIGN_SOCKET_PASS actual accepted foreign TCP socket, zero HTTP bytes; owned control authenticated")
}
