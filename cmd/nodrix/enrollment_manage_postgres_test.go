package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func TestLocalAgentManagementPostgres(t *testing.T) {
	for _, tc := range []struct {
		name, env, database string
		relay               bool
	}{
		{"direct", "NODRIX_TEST_LOCAL_MANAGEMENT_DSN", "nodrix_stage_b_test_local_management", false},
		{"relay", "NODRIX_TEST_LOCAL_MANAGEMENT_RELAY_DSN", "nodrix_stage_b_test_local_management_relay", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dsn := os.Getenv(tc.env)
			if dsn == "" {
				t.Skip("requires private PostgreSQL fixture")
			}
			db, err := pgx.ParseConfig(dsn)
			if err != nil || db.Database != tc.database || !filepath.IsAbs(db.Host) || db.Password != "" {
				t.Fatal("select private empty fixture database")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			conn, err := pgx.ConnectConfig(ctx, db)
			must(err)
			var count int
			must(conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count))
			must(conn.Close(ctx))
			if count != 0 {
				t.Fatal("fixture must be empty")
			}

			f := newIdentityFixture(t)
			loaded, err := loadControllerRuntime(f.controller)
			must(err)
			g := backupGenerationFor(loaded.config, loaded.material)
			store, err := controller.Open(ctx, dsn, loaded.config.Epoch)
			must(err)
			defer store.Close()
			machine := httptest.NewUnstartedServer(store.Remote(5 * time.Second))
			machine.TLS = loaded.tls.Clone()
			machine.StartTLS()
			defer machine.Close()
			_, port, err := net.SplitHostPort(machine.Listener.Addr().String())
			must(err)
			endpoint, primary := "https://localhost:"+port, ""
			relayUsed := func() bool { return true }
			if tc.relay {
				blocked, _ := independentTCPPath(t, "")
				_, port, err = net.SplitHostPort(blocked)
				must(err)
				endpoint = "https://localhost:" + port
				route, attempts := independentTCPPath(t, machine.Listener.Addr().String())
				primary = route
				relayUsed = func() bool { return attempts.Load() > 0 }
			}
			cfg := panelTestConfig(t, t.TempDir())
			cfg.Cert, cfg.Key = f.servingCert, f.servingKey
			panel := httptest.NewUnstartedServer(nil)
			defer panel.Close()
			_, port, err = net.SplitHostPort(panel.Listener.Addr().String())
			must(err)
			cfg.PublicURL = "https://localhost:" + port
			h, err := newPanel(ctx, cfg, &backupManager{store: store, current: g, requestTimeout: 5 * time.Second}, "")
			must(err)
			panel.Config.Handler = h
			pair, err := tls.LoadX509KeyPair(f.servingCert, f.servingKey)
			must(err)
			panel.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
			panel.StartTLS()
			panel.URL = cfg.PublicURL
			owner := panelClientAt(t, panel)
			owner.login()

			s := fixtureLocalManagement(t, f, "existing-local", loaded.config.Epoch, endpoint, primary)
			var original agentConfig
			must(config(s.Config, &original))
			registry, err := agentRegistry(original)
			must(err)
			j, err := agent.Open(ctx, original.Journal, original.Node, original.Epoch, registry)
			must(err)
			localOperation, localReceipt := fixtureLocalAuthority(t, j, original)
			j.Close()
			stop := startConfigAgent(t, s.Config, original.Socket)
			request, err := prepareLocalAgentManagement(ctx, s)
			must(err)
			reg := finishFixtureLocalManagement(t, f, s, request)
			seen, err := store.ObserveRegistration(ctx, original.Epoch, reg)
			must(err)
			if seen.State != "absent" {
				t.Fatal("preparation implied admission", seen)
			}
			document, err := json.Marshal(reg)
			must(err)
			owner.post("/nodes/register", url.Values{"registration_input": {"document"}, "registration_document": {string(document)}}, 303)
			seen, err = store.ObserveRegistration(ctx, original.Epoch, reg)
			must(err)
			if seen.State != "pending" {
				t.Fatal("expected pending registration", seen)
			}
			if _, err := applyLocalAgentManagement(ctx, s.Config, s.Directory); err == nil {
				t.Fatal("active executor was not excluded")
			}
			stop()
			before, err := os.Stat(original.Journal)
			must(err)
			saved, err := applyLocalAgentManagement(ctx, s.Config, s.Directory)
			must(err)
			if saved.Contact != "unverified" {
				t.Fatal("save implied contact", saved)
			}
			var managed agentConfig
			must(config(s.Config, &managed))
			key, err := os.ReadFile(managed.TLS.Key)
			must(err)
			cert, err := os.ReadFile(managed.TLS.Cert)
			must(err)
			currentPaths := configuredManagementPaths(managed)
			wait := func(later time.Time, paths protocol.ManagementPathSelection, index int) time.Time {
				t.Helper()
				deadline := time.Now().Add(8 * time.Second)
				for time.Now().Before(deadline) && ctx.Err() == nil {
					inv, e := store.Inventory(ctx, original.Node)
					if e == nil && inv.Enrolled && inv.LastRuntime != nil && inv.LastSeen != nil && inv.LastSeen.After(later) && relayUsed() &&
						inv.LastRuntime.ManagementPaths != nil && inv.LastRuntime.ManagementPaths.Fingerprint() == paths.Fingerprint() && inv.LastRuntime.ManagementPath == index {
						authority, e := store.Authority(ctx, original.Node, localOperation.Resource.Key())
						if e == nil && authority["local_authority"] == true && authority["fence"] == localReceipt.CurrentFence {
							return *inv.LastSeen
						}
					}
					time.Sleep(25 * time.Millisecond)
				}
				t.Fatal("authenticated contact not observed")
				return time.Time{}
			}
			stop = startConfigAgent(t, s.Config, original.Socket)
			first := wait(time.Time{}, currentPaths, 0)
			// A saved selection must not masquerade as the effective
			// authenticated path of the still-running Agent.
			nextPaths := currentPaths
			forward, nextAttempts := independentTCPPath(t, machine.Listener.Addr().String())
			nextIndex := 0
			nextPaths.Primary = forward
			if tc.relay {
				blocked, _ := independentTCPPath(t, "")
				nextPaths.Primary, nextPaths.Alternates, nextIndex = blocked, []string{forward}, 1
			}
			_, err = saveLocalManagementPaths(ctx, s.Config, managed, &nextPaths)
			must(err)
			last, err := store.Inventory(ctx, original.Node)
			must(err)
			if last.LastRuntime == nil || last.LastRuntime.ManagementPaths == nil || last.LastRuntime.ManagementPaths.Fingerprint() != currentPaths.Fingerprint() {
				t.Fatal("saved settings incorrectly reported as loaded")
			}
			stop()
			must(os.Remove(managed.JoinFile))
			stop = startConfigAgent(t, s.Config, original.Socket)
			wait(first, nextPaths, nextIndex)
			if nextAttempts.Load() == 0 {
				t.Fatal("selected new forwarding route was not used")
			}
			stop()
			// Read back the exact acknowledged prior-local operation and receipt
			// from the independent Controller storage, not merely contact.
			conn, err = pgx.ConnectConfig(ctx, db)
			must(err)
			var receivedCommand protocol.Command
			var receivedReceipt protocol.Receipt
			must(conn.QueryRow(ctx, "SELECT command,receipt FROM local_evidence WHERE node=$1 AND id=$2", original.Node, localOperation.ID).Scan(&receivedCommand, &receivedReceipt))
			must(conn.Close(ctx))
			if receivedCommand.Fingerprint() != localOperation.Fingerprint() || !receivedReceipt.Equal(localReceipt) {
				t.Fatal("prior local operation or authority receipt changed")
			}
			seen, err = store.ObserveRegistration(ctx, original.Epoch, reg)
			must(err)
			if seen.State != "enrolled" {
				t.Fatal("registration changed", seen)
			}
			after, err := os.Stat(original.Journal)
			must(err)
			if !os.SameFile(before, after) {
				t.Fatal("journal replaced")
			}
			keyAfter, err := os.ReadFile(managed.TLS.Key)
			must(err)
			certAfter, err := os.ReadFile(managed.TLS.Cert)
			must(err)
			if !bytes.Equal(key, keyAfter) || !bytes.Equal(cert, certAfter) {
				t.Fatal("management identity replaced")
			}
			t.Log("LOCAL_AGENT_MANAGEMENT_PASS: same local runtime configuration and journal, prior local fence/receipt accepted by Controller, explicit owner admission, authenticated contact and exact loaded route/failover after saved selection and reconnect without join secret; relay-only when selected")
		})
	}
}
