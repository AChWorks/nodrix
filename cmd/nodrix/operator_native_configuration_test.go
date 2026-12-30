package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Exercise the actual guided edit, authenticated owner Unix API and durable
// PostgreSQL admission/projection. Native receipts here are synthetic;
// this is not installed native configuration or payload qualification.
func TestNativeConfigurationOperatorPG(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_NATIVE_EDIT_TUI_DSN")
	if dsn == "" {
		t.Skip("requires dedicated private PostgreSQL native editor fixture")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_native_edit_tui" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select private empty native editor fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	must(err)
	var count int
	must(conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count))
	must(conn.Close(ctx))
	if count != 0 {
		t.Fatal("fixture not empty")
	}
	const epoch = "native-edit-tui-fixture"
	s, err := controller.Open(ctx, dsn, epoch)
	must(err)
	defer s.Close()
	owner := func(uid uint32) bool { return uid == uint32(os.Geteuid()) }
	socket := filepath.Join(t.TempDir(), "api.sock")
	srv, l, err := localapi.Listen(socket, s.LocalWithOwnerCreation(5*time.Second, owner), owner)
	must(err)
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(l) }()
	defer func() { srv.Close(); <-done }()

	no, zero := false, 0
	cases := []struct {
		name     string
		resource protocol.Resource
		stopped  bool
	}{
		{"legacy-client", protocol.Resource{Engine: "backhaul", Instance: "selected", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: "127.0.0.1:19001", Credential: "fixture-token"}}, false},
		{"legacy-server", protocol.Resource{Engine: "backhaul", Instance: "selected", Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: "127.0.0.1:19001", Entry: "127.0.0.1:19003", Backend: "127.0.0.1:19004", Credential: "fixture-token", UDP: true}}, true},
		{"native-server", protocol.Resource{Engine: "backhaul", Instance: "selected", Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: "127.0.0.1:19001", Credential: "fixture-token", Native: &protocol.BackhaulNativeConfig{Mappings: []protocol.BackhaulMapping{{Bind: "127.0.0.1:19003", EndPort: 19005, Backend: "20000"}, {Bind: "127.0.0.1:19006"}}, Options: protocol.BackhaulOptions{PPROF: &no}}}}, false},
		{"native-client", protocol.Resource{Engine: "backhaul", Instance: "selected", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: "127.0.0.1:19001", Credential: "fixture-token", Native: &protocol.BackhaulNativeConfig{Options: protocol.BackhaulOptions{PPROF: &no, RetryInterval: &zero}}}}, true},
		{"frp-server", protocol.Resource{Engine: "frp", Instance: "selected", FRP: &protocol.FRP{Credential: "fixture-token", Server: &protocol.FRPServer{Control: "127.0.0.1:19001", AllowPorts: []protocol.FRPPortRange{{Start: 19003, End: 19005}}, Registration: &protocol.FRPRegistrationConfig{Bind: "127.0.0.1:19006", Credential: "fixture-admin"}}}}, true},
		{"frp-client", protocol.Resource{Engine: "frp", Instance: "selected", FRP: &protocol.FRP{Credential: "fixture-token", Client: &protocol.FRPClient{Server: "127.0.0.1:19001", User: "fixture-user", LoginFailExit: &no, Proxies: []protocol.FRPProxy{{Name: "fixture-proxy", Protocol: "tcp", Backend: "127.0.0.1:19004", RemotePort: 0}}}}}, false},
		{"frp-empty-client", protocol.Resource{Engine: "frp", Instance: "selected", FRP: &protocol.FRP{Credential: "fixture-token", Client: &protocol.FRPClient{Server: "127.0.0.1:19001", Proxies: []protocol.FRPProxy{}}}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			source := tc.resource
			must(source.Validate())
			node := "fixture-" + tc.name
			secret, cert := strings.Repeat("native-edit-tui-", 4), protocol.Digest([]byte(node))
			must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
			inv, err := s.Inventory(ctx, node)
			must(err)
			_, err = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, Secret: secret})
			must(err)
			poll := func(id string) protocol.Command {
				t.Helper()
				p, e := s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{source.Engine}, ResourceFeatures: protocol.ResourceFeatures()})
				must(e)
				if len(p.Commands) != 1 || p.Commands[0].ID != id {
					t.Fatalf("unexpected dispatch for %s: %+v", id, p.Commands)
				}
				return p.Commands[0]
			}
			enqueue := func(id, action string, lifecycle *protocol.InstanceLifecycleSelection) protocol.Command {
				t.Helper()
				must(s.Enqueue(ctx, protocol.Command{ID: node + "-" + id, Node: node, Resource: source, Action: action, InstanceLifecycle: lifecycle}, "fixture-owner"))
				return poll(node + "-" + id)
			}
			created := enqueue("ensure", "ensure", nil)
			r := protocol.NewReceipt(created, "verified", "synthetic native effect")
			r.Observed = "present"
			must(s.AcceptReceipt(ctx, node, r))
			activation := protocol.InstanceActive
			inspect := func(id string, prior protocol.Command) (protocol.Command, protocol.Receipt) {
				t.Helper()
				sel := controller.InspectSelection{ID: node + "-" + id, Node: node, Resource: source.Key(), Source: "central", OperationID: prior.ID, Epoch: epoch, WriterGeneration: inv.WriterGeneration, Fence: prior.Fence, Lifecycle: true}
				must(s.QueueResourceInspection(ctx, sel, "fixture-owner"))
				c := poll(sel.ID)
				r := protocol.NewReceipt(c, "verified", "synthetic exact native observation")
				r.Observed, r.DesiredLifecycle, r.NativeLifecycle = "present", activation, activation
				r.LifecycleRevision = protocol.Digest([]byte(node + "-owned"))
				r.NativeInstanceIdentity = protocol.Digest([]byte(node + "-native"))
				r.NativeInstanceRevision = protocol.Digest([]byte(prior.ID + "-revision"))
				must(s.AcceptReceipt(ctx, node, r))
				return c, r
			}
			inspection, receipt := inspect("inspect", created)
			if tc.name == "native-server" || tc.name == "native-client" || tc.name == "legacy-server" || tc.name == "legacy-client" || tc.name == "frp-server" || tc.name == "frp-client" {
				testNativeConfigurationLanguageScope(t, ctx, s, inspection, receipt)
			}
			var checkStaleDraft func()
			if tc.name == "native-server" {
				checkStaleDraft = testNativeConfigurationDrafts(t, ctx, s, inspection, receipt)
				job, e := s.Job(ctx, inspection.ID)
				must(e)
				var transcript bytes.Buffer
				cancel := &operatorConsole{ctx: ctx, lang: "en", out: &transcript, in: bufio.NewReader(strings.NewReader("\n\n\n/clear\n\n\n/back\n"))}
				if _, e = cancel.guidedConfigurationTarget(job); !errors.Is(e, errConsoleBack) || !strings.Contains(transcript.String(), missingBackhaulEntry(1).message("en")) {
					t.Fatal("wrong cancellation point in retained mapping", e)
				}
			}
			if tc.stopped {
				stop, e := protocol.InstanceActionFromInspection(inspection, receipt, node+"-stop", "stop")
				must(e)
				must(s.SubmitPrepared(ctx, stop, stop.Actor))
				stop = poll(stop.ID)
				activation = protocol.InstanceStopped
				r := protocol.NewReceipt(stop, "verified", "synthetic stopped native effect")
				r.Observed, r.DesiredLifecycle, r.NativeLifecycle = "present", activation, activation
				r.LifecycleRevision, r.NativeInstanceIdentity, r.NativeInstanceRevision = receipt.LifecycleRevision, receipt.NativeInstanceIdentity, protocol.Digest([]byte(stop.ID+"-revision"))
				must(s.AcceptReceipt(ctx, node, r))
				inspection, receipt = inspect("inspect-stopped", stop)
			}

			// Independently build the expected target. Leave all other prompts
			// blank to exercise Enter retention, including zero, false and rows.
			var target protocol.Resource
			raw, e := json.Marshal(source)
			must(e)
			must(json.Unmarshal(raw, &target))
			const newEndpoint = "127.0.0.1:19002"
			args := []string{"edit", inspection.ID, newEndpoint}
			if b := source.Backhaul; b != nil {
				target.Backhaul.Tunnel = newEndpoint
				if b.Role == protocol.BackhaulServer {
					if b.Transport == protocol.BackhaulTCP {
						args = append(args, "")
					}
					if b.Native == nil {
						args = append(args, "", "")
					} else {
						args = append(args, "")
						for _, mapping := range b.Native.Mappings {
							if mapping.EndPort != 0 {
								// Clear only Entry, retain the range and destination, then repair in place.
								args = append(args, "/clear", "", "", mapping.Bind)
							} else {
								args = append(args, "", "", "")
							}
						}
					}
				}
				if b.Native != nil {
					for range connectionBackhaulFields("backhaul:"+b.Transport, b.Role) {
						args = append(args, "")
					}
				}
			} else if f := source.FRP.Server; f != nil {
				target.FRP.Server.Control = newEndpoint
				args = append(args, "", "", "", "")
				for range f.AllowPorts {
					args = append(args, "", "")
				}
			} else {
				target.FRP.Client.Server = newEndpoint
				// Explicitly clear the optional user while retaining the
				// existing login-failure false / nil distinction.
				args = append(args, "", "/clear", "", "", "", "", "", "")
				target.FRP.Client.User = ""
				for range source.FRP.Client.Proxies {
					args = append(args, "", "", "", "", "no")
				}
			}
			if source.FRP != nil {
				args = append(args, "no") // Keep the inspected advanced settings unchanged.
			}
			run := func(lang, dir, confirm string) (protocol.Command, error) {
				t.Helper()
				var out bytes.Buffer
				input := strings.Join(append(append([]string{}, args...), dir, confirm, ""), "\n")
				c := operatorConsole{ctx: ctx, in: bufio.NewReader(strings.NewReader(input)), out: &out, lang: lang, role: "controller", socket: socket}
				err := c.guidedInstance()
				if err != nil && !errors.Is(err, errConsoleBack) {
					t.Fatalf("guided edit: %v\n%s", err, out.String())
				}
				b, e := os.ReadFile(filepath.Join(dir, "command.json"))
				if e != nil {
					t.Fatalf("no retained exact preview: %v\n%s", e, out.String())
				}
				var prepared protocol.Command
				must(json.Unmarshal(b, &prepared))
				info, e := os.Stat(filepath.Join(dir, "command.json"))
				must(e)
				if info.Mode().Perm() != 0600 {
					t.Fatal("incorrect private command mode")
				}
				a := prepared.ConfigurationApplication
				if a == nil || prepared.Action != protocol.NativeConfigurationAction || prepared.Node != node || prepared.WriterGeneration != inv.WriterGeneration || prepared.Fence != inspection.Fence || !reflect.DeepEqual(prepared.Resource, source) || !reflect.DeepEqual(a.Target, target) || a.Activation != activation ||
					a.Selection.Revision != receipt.LifecycleRevision || a.Selection.NativeIdentity != receipt.NativeInstanceIdentity || a.Selection.NativeRevision != receipt.NativeInstanceRevision || a.Selection.NativeState != activation {
					t.Fatalf("edit lost exact selected configuration: %+v\nwant target %+v", prepared, target)
				}
				return prepared, err
			}
			canceled, err := run("fa", filepath.Join(t.TempDir(), "canceled"), "no")
			if !errors.Is(err, errConsoleBack) {
				t.Fatal("cancel not honored", err)
			}
			if _, e := s.Job(ctx, canceled.ID); !errors.Is(e, pgx.ErrNoRows) {
				t.Fatal("canceled preview admitted", e)
			}
			prepared, err := run("en", filepath.Join(t.TempDir(), "confirmed"), "yes")
			must(err)
			dispatched := poll(prepared.ID)
			if dispatched.Fingerprint() != prepared.Fingerprint() {
				t.Fatal("dispatch differs from exact prepared command")
			}
			effect := protocol.NewReceipt(dispatched, "verified", "synthetic exact native application")
			effect.Observed, effect.DesiredLifecycle, effect.NativeLifecycle = "present", activation, activation
			effect.LifecycleRevision = receipt.LifecycleRevision
			effect.NativeInstanceIdentity = protocol.Digest([]byte(dispatched.ID + "-native"))
			effect.NativeInstanceRevision = protocol.Digest([]byte(dispatched.ID + "-revision"))
			must(s.AcceptReceipt(ctx, node, effect))
			job, e := s.Job(ctx, prepared.ID)
			must(e)
			if job.State != "verified" || job.Receipt == nil || job.Receipt.ValidateFor(prepared, "remote") != nil {
				t.Fatal("missing exact verified receipt")
			}
			if checkStaleDraft != nil {
				checkStaleDraft()
			}
			state, e := s.Authority(ctx, node, source.Key())
			must(e)
			desired, ok := state["central_desired"].(map[string]any)
			if !ok || !reflect.DeepEqual(desired["spec"], target) || desired["operation_id"] != prepared.ID {
				t.Fatal("incorrect durable edited state", state)
			}
			// Old inspection cannot silently rebind after the verified edit.
			before, e := s.ListJobs(ctx, controller.BrowseQuery{Node: node})
			must(e)
			var out bytes.Buffer
			stale := operatorConsole{ctx: ctx, in: bufio.NewReader(strings.NewReader(strings.Join(append(append([]string{}, args...), "", "yes", ""), "\n"))), out: &out, lang: "en", role: "controller", socket: socket}
			_ = stale.guidedInstance()
			after, e := s.ListJobs(ctx, controller.BrowseQuery{Node: node})
			must(e)
			if len(before.Items) != len(after.Items) || strings.Contains(out.String(), "Submit this exact prepared operation?") {
				t.Fatal("stale edit reached confirmation or admission", out.String())
			}
		})
	}
	testConnectionMemberManagement(t, ctx, s, epoch, socket)
	t.Log("NATIVE_CONFIG_TUI_PG_PASS: exact Unix owner review, cancellation, private retained command, active/stopped admission, synthetic verified receipts, stale-selection rejection; no installed native effects")
}
