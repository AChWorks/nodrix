package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func fixtureLocalManagement(t *testing.T, f *identityFixture, node, epoch, endpoint, primary string) localAgentManagementSelection {
	t.Helper()
	config := filepath.Join(f.dir, node+".json")
	f.writeJSON(config, map[string]any{
		"node": node, "epoch": epoch, "socket": filepath.Join(f.dir, node+".sock"), "journal": filepath.Join(f.dir, node+".db"),
		"request_bytes": 1048576, "effect_timeout": "5s", "poll_interval": "100ms", "request_timeout": "2s", "parallelism": 2,
		"route_bindings": true, "logical_address_ip": "/usr/sbin/ip",
	})
	return localAgentManagementSelection{Config: config, Directory: config + ".managed-identity", Epoch: epoch,
		ControllerURL: endpoint, Primary: primary, ServerCA: f.serverCA, ClientCA: f.clientCA}
}

func finishFixtureLocalManagement(t *testing.T, f *identityFixture, s localAgentManagementSelection, req localNodeIdentityResult) protocol.NodeRegistration {
	t.Helper()
	ctx := context.Background()
	issue := f.issue(localNodeIdentityPlan{Directory: s.Directory}, req, filepath.Base(s.Config)+"-issued")
	if _, err := issueLocalNodeClient(ctx, issue); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runEnrollmentCommand(ctx, []string{"finish", "-directory", s.Directory, "-certificate", filepath.Join(issue.Directory, nodeIdentityCert)}, &out, &out); err != nil {
		t.Fatal(err, out.String())
	}
	var reg protocol.NodeRegistration
	if err := json.Unmarshal(out.Bytes(), &reg); err != nil || reg.Node == "" || reg.JoinSHA256 == "" || reg.CertificateSHA256 == "" {
		t.Fatal("registration", err, reg)
	}
	return reg
}

// A real local authority transition creates a durable fence and receipt
// without touching an actual host address or tunnel.
func fixtureLocalAuthority(t *testing.T, j *agent.Journal, c agentConfig) (protocol.Command, protocol.Receipt) {
	t.Helper()
	cmd := protocol.Command{Version: protocol.Version, ID: "prior-local-operation", Node: c.Node, Epoch: c.Epoch, Actor: "local-uid:0", Action: "takeover",
		Resource: protocol.Resource{Engine: "address", Instance: "prior-local-address", Address: &protocol.LogicalAddress{IP: "192.0.2.10"}}}
	receipt, err := j.Execute(context.Background(), cmd, "local", nil)
	if err != nil || receipt.State != "verified" || receipt.CurrentFence != 1 || !receipt.LocalAuthority {
		t.Fatal("local authority fixture", receipt, err)
	}
	return cmd, receipt
}

func TestLocalAgentManagementPreservation(t *testing.T) {
	ctx := context.Background()
	f := newIdentityFixture(t)
	s := fixtureLocalManagement(t, f, "local-existing", "fixture-epoch", "https://localhost:8443", "127.0.0.1:8443")
	s.Alternates = []string{"[::1]:9443"}
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	stat := func(path string) os.FileInfo {
		t.Helper()
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	original := read(s.Config)
	var before agentConfig
	if err := config(s.Config, &before); err != nil {
		t.Fatal(err)
	}
	wrong := s
	wrong.Epoch = "other"
	if _, err := prepareLocalAgentManagement(ctx, wrong); err == nil {
		t.Fatal("foreign epoch accepted")
	}
	f.absent(s.Directory)
	req, err := prepareLocalAgentManagement(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	retry, err := prepareLocalAgentManagement(ctx, s)
	if err != nil || retry != req {
		t.Fatal("retry changed public request", err)
	}
	if !bytes.Equal(original, read(s.Config)) {
		t.Fatal("prepare modified active config")
	}
	if _, err = applyLocalAgentManagement(ctx, s.Config, s.Directory); err == nil {
		t.Fatal("unfinalized preparation accepted")
	}
	reg := finishFixtureLocalManagement(t, f, s, req)
	if reg.Node != before.Node {
		t.Fatal(reg)
	}
	if _, err = applyLocalAgentManagement(ctx, s.Config, s.Directory); err == nil {
		t.Fatal("missing journal accepted")
	}
	f.absent(before.Journal, filepath.Join(s.Directory, previousLocalAgent))
	registry, err := agentRegistry(before)
	if err != nil {
		t.Fatal(err)
	}
	j, err := agent.Open(ctx, before.Journal, before.Node, before.Epoch, registry)
	if err != nil {
		t.Fatal(err)
	}
	operation, priorReceipt := fixtureLocalAuthority(t, j, before)
	operationsBefore, err := j.Outbox(ctx)
	if err != nil || len(operationsBefore) != 1 {
		t.Fatal("outbox fixture", err)
	}
	if _, err = applyLocalAgentManagement(ctx, s.Config, s.Directory); err == nil {
		j.Close()
		t.Fatal("live journal accepted")
	}
	j.Close()
	spool, err := agent.OpenTelemetrySpool(ctx, before.Journal, before.Node, before.Epoch, 1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	sample := evidence.ManagedLinkEvidence{Node: before.Node, Epoch: before.Epoch, Resource: "stl:lnk_11111111111111111111111111111111", StartedAt: time.Now(), ObservedAt: time.Now(), LocalState: "unknown", PeerState: "unmeasured"}
	if _, _, err := spool.Append(ctx, sample); err != nil {
		t.Fatal(err)
	}
	queuedBefore, ok, err := spool.Peek(ctx)
	if err != nil || !ok {
		t.Fatal("missing sample", err)
	}
	spoolBefore, err := spool.Stats(ctx)
	spool.Close()
	if err != nil {
		t.Fatal(err)
	}
	journalBefore, telemetryBefore := stat(before.Journal), stat(before.Journal+".telemetry")
	var fields map[string]any
	if err = json.Unmarshal(original, &fields); err != nil {
		t.Fatal(err)
	}
	fields["route_bindings"] = false
	f.writeJSON(s.Config, fields)
	if _, err = applyLocalAgentManagement(ctx, s.Config, s.Directory); err == nil {
		t.Fatal("stale settings accepted")
	}
	f.write(s.Config, original)
	var out bytes.Buffer
	if err = runEnrollmentCommand(ctx, []string{"manage-apply", "-config", s.Config}, &out, &out); err != nil {
		t.Fatal(err)
	}
	var result localAgentManagementResult
	if err = json.Unmarshal(out.Bytes(), &result); err != nil || result.State != "saved_for_next_start" || result.Contact != "unverified" {
		t.Fatal(result, err)
	}
	if !bytes.Equal(original, read(filepath.Join(s.Directory, previousLocalAgent, nodeIdentityConfig))) {
		t.Fatal("original config not retained")
	}
	var after agentConfig
	if err = config(s.Config, &after); err != nil {
		t.Fatal(err)
	}
	if after.ControllerURL != s.ControllerURL || after.ControllerDialAddress != s.Primary || !reflect.DeepEqual(after.ControllerAlternateAddresses, s.Alternates) {
		t.Fatal("route selection lost")
	}
	after.ControllerURL, after.ControllerDialAddress, after.ControllerAlternateAddresses, after.TLS, after.JoinFile = before.ControllerURL, before.ControllerDialAddress, before.ControllerAlternateAddresses, before.TLS, before.JoinFile
	if !reflect.DeepEqual(before, after) {
		t.Fatal("non-management configuration changed")
	}
	if !os.SameFile(journalBefore, stat(before.Journal)) || !os.SameFile(telemetryBefore, stat(before.Journal+".telemetry")) {
		t.Fatal("state file replaced")
	}
	spool, err = agent.OpenTelemetrySpool(ctx, before.Journal, before.Node, before.Epoch, 1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	queuedAfter, ok, err := spool.Peek(ctx)
	if err != nil || !ok || !reflect.DeepEqual(queuedBefore, queuedAfter) {
		t.Fatal("queued observation changed", err)
	}
	spoolAfter, err := spool.Stats(ctx)
	spool.Close()
	if err != nil || spoolBefore != spoolAfter {
		t.Fatal("spool state changed", err)
	}
	var managed agentConfig
	if err = config(s.Config, &managed); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(managed.JoinFile); err != nil {
		t.Fatal(err)
	}
	j, err = agent.Open(ctx, before.Journal, before.Node, before.Epoch, registry)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	operationsAfter, err := j.Outbox(ctx)
	if err != nil || !reflect.DeepEqual(operationsBefore, operationsAfter) {
		t.Fatal("prior operation/receipt changed", err)
	}
	replayedReceipt, err := j.Execute(ctx, operation, "local", nil)
	if err != nil || !replayedReceipt.Equal(priorReceipt) {
		t.Fatal("operation replay changed authority receipt", err)
	}
	if replay, e := applyLocalAgentManagement(ctx, s.Config, s.Directory); e != nil || replay != result {
		t.Fatal("exact replay requires join or stopped service", replay, e)
	}
}

func TestLocalAgentManagementRejectsForeignOrRecoveredJournal(t *testing.T) {
	ctx := context.Background()
	f := newIdentityFixture(t)
	for _, recovered := range []bool{false, true} {
		node := "local-foreign"
		if recovered {
			node = "local-recovered"
		}
		s := fixtureLocalManagement(t, f, node, "fixture-epoch", "https://localhost:8443", "")
		req, err := prepareLocalAgentManagement(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		finishFixtureLocalManagement(t, f, s, req)
		var cfg agentConfig
		if err = config(s.Config, &cfg); err != nil {
			t.Fatal(err)
		}
		actual := "other-node"
		if recovered {
			actual = cfg.Node
		}
		j, err := agent.Open(ctx, cfg.Journal, actual, cfg.Epoch, nil)
		if err != nil {
			t.Fatal(err)
		}
		j.Close()
		if recovered {
			if _, err = agent.BindWriterGeneration(ctx, cfg.Journal, cfg.Node, cfg.Epoch, "", protocol.Digest([]byte("recovered-generation"))); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = applyLocalAgentManagement(ctx, s.Config, s.Directory); err == nil {
			t.Fatal("foreign/recovered journal accepted", recovered)
		}
	}
}

func TestLocalAgentManagementTUI(t *testing.T) {
	ctx := context.Background()
	for _, lang := range []string{"en", "fa"} {
		t.Run(lang, func(t *testing.T) {
			f := newIdentityFixture(t)
			s := fixtureLocalManagement(t, f, "local-tui", "fixture-epoch", "https://localhost:8443", "")
			interact := func(lines ...string) (string, error) {
				t.Helper()
				var out bytes.Buffer
				c := operatorConsole{ctx: ctx, in: bufio.NewReader(strings.NewReader(strings.Join(lines, "\n") + "\n")), out: &out, lang: lang, role: "agent"}
				err := c.preparedAgentRecovery()
				return out.String(), err
			}
			prep := []string{"4", "prepare", s.Config, "", "", s.ControllerURL, s.ServerCA, s.ClientCA, "", "direct", "none"}
			if _, err := interact(append(prep, "no")...); err != errConsoleBack {
				t.Fatal("cancel", err)
			}
			f.absent(s.Directory)
			out, err := interact(append(prep, "yes")...)
			if err != nil || !strings.Contains(out, "CERTIFICATE REQUEST") || strings.Contains(out, "PRIVATE KEY") {
				t.Fatal("public request", err, out)
			}
			node, err := readLocalNodeIdentity(s.Directory)
			if err != nil {
				t.Fatal(err)
			}
			issue := f.issue(localNodeIdentityPlan{Directory: s.Directory}, node.result, "issued")
			if _, err := issueLocalNodeClient(ctx, issue); err != nil {
				t.Fatal(err)
			}
			out, err = interact("4", "finish", s.Config, "", filepath.Join(issue.Directory, nodeIdentityCert), "")
			if err != nil || !strings.Contains(out, "certificate_sha256") || !strings.Contains(out, "join_sha256") {
				t.Fatal("registration", err, out)
			}
			var cfg agentConfig
			if err := config(s.Config, &cfg); err != nil {
				t.Fatal(err)
			}
			stop := startConfigAgent(t, s.Config, cfg.Socket)
			stop()
			if _, err := interact("4", "apply", s.Config, "", "no"); err != errConsoleBack {
				t.Fatal("apply cancel", err)
			}
			f.absent(filepath.Join(s.Directory, previousLocalAgent))
			out, err = interact("4", "apply", s.Config, "", "yes")
			if err != nil || !strings.Contains(out, "saved_for_next_start") || !strings.Contains(out, "unverified") {
				t.Fatal("apply", err, out)
			}
		})
	}
}
