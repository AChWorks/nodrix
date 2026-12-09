package deployment

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

func TestApplicationPeerReadinessAndAuthorization(t *testing.T) {
	dir, err := os.MkdirTemp("", "ndx-ready-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "socket")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/overview":
			_ = json.NewEncoder(w).Encode(map[string]any{"epoch": "epoch-a", "as_of": time.Now().UTC(), "nodes": []any{}, "resources": []any{}, "jobs": []any{}})
		case "/v1/capabilities":
			_ = json.NewEncoder(w).Encode(map[string]any{"node": "node-a", "epoch": "epoch-a", "resource": protocol.TelemetryCapabilityResource, "state": "partial", "observed_at": time.Now().UTC(), "configured_adapters": []string{"stl"}})
		case "/denied":
			w.WriteHeader(http.StatusForbidden)
		case "/redirect":
			http.Redirect(w, r, "/v1/overview", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}
	go srv.Serve(l)
	defer srv.Close()
	a := applicationPreparation{config: applicationConfig{Node: "node-a", Epoch: "epoch-a", Socket: path}, uid: uint32(os.Getuid()), gid: uint32(os.Getgid()), role: ControllerRole, requestTimeout: time.Second}
	ctx := context.Background()
	if err = a.observeReady(ctx, os.Getpid()); err != nil {
		t.Fatal(err)
	}
	a.role = AgentRole
	if err = a.observeReady(ctx, os.Getpid()); err != nil {
		t.Fatal("optional partial discovery blocked readiness", err)
	}
	a.config.Node = "other"
	if err = a.observeReady(ctx, os.Getpid()); err == nil {
		t.Fatal("foreign node accepted")
	}
	a.config.Node = "node-a"
	if err = a.observeReady(ctx, os.Getpid()+1); err == nil {
		t.Fatal("wrong peer PID accepted")
	}
	a.uid++
	if err = a.observeReady(ctx, os.Getpid()); err == nil {
		t.Fatal("wrong peer UID accepted")
	}
	a.uid--
	var v any
	if err = selectedPeerGET(ctx, path, "/denied", os.Getpid(), a.uid, a.gid, &v); !errors.Is(err, ErrLocalReadinessDenied) {
		t.Fatal("denial not preserved", err)
	}
	if err = selectedPeerGET(ctx, path, "/redirect", os.Getpid(), a.uid, a.gid, &v); err == nil {
		t.Fatal("redirect accepted")
	}
}

func TestApplicationConfigGenerationAndPreparedDirectory(t *testing.T) {
	f := newActivationFixture(t)
	dir := filepath.Dir(f.store.directory)
	config := filepath.Join(dir, "agent.json")
	initial := map[string]any{"node": "node-a", "epoch": "epoch-a", "socket": filepath.Join(dir, "socket"), "journal": filepath.Join(dir, "db"), "effect_timeout": "1s", "private": "not logged"}
	write := func() {
		b, err := json.Marshal(initial)
		if err != nil {
			t.Fatal(err)
		}
		file(t, config, b)
	}
	write()
	r := f.runtime
	r.Config, r.UID, r.GID = config, uint32(os.Getuid()), uint32(os.Getgid())
	r.Preflight = nil
	bound, err := f.store.BindApplicationPreparation(f.ctx, r, ApplicationPreparation{BackupDirectory: dir})
	if err != nil {
		t.Fatal(err)
	}
	p := f.request("configuration-generation")
	p.Quiesce, p.Preparation = true, bound.Preparation
	if err = bound.Preflight(f.ctx, p, Observation{}); err != nil {
		t.Fatal(err)
	}
	initial["private"] = "changed"
	write()
	if err = bound.Preflight(f.ctx, p, Observation{}); err == nil {
		t.Fatal("changed configuration admitted")
	}
	rebound, err := f.store.BindApplicationPreparation(f.ctx, r, ApplicationPreparation{BackupDirectory: dir})
	if err != nil || rebound.Preparation == bound.Preparation {
		t.Fatal("config change not bound", err)
	}
	foreign := filepath.Join(dir, "unprotected")
	if err = os.Mkdir(foreign, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(foreign, 0777); err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.BindApplicationPreparation(f.ctx, r, ApplicationPreparation{BackupDirectory: foreign}); err == nil {
		t.Fatal("foreign-writable recovery directory accepted")
	}
}

func TestApplicationRechecksRetainedNativePreparation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	a := applicationPreparation{role: ControllerRole, uid: uint32(os.Getuid()), selection: ApplicationPreparation{BackupDirectory: dir}}
	path := filepath.Join(dir, "controller.zip")
	file(t, path, []byte("retained fixture archive"))
	id, err := hashPreparedFile(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	s := StatePreparation{Kind: "controller_archive", Path: path, Identity: id}
	if err = a.verifyPreparedState(ctx, s); err != nil {
		t.Fatal(err)
	}
	file(t, path, []byte("different archive bytes"))
	if err = a.verifyPreparedState(ctx, s); err == nil {
		t.Fatal("changed archive accepted")
	}
	a.role = AgentRole
	a.config.Node = "node-a"
	a.config.Epoch = "epoch-a"
	path = filepath.Join(dir, "agent")
	if err = os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	journal := []byte("selected journal bytes")
	member := filepath.Join(path, recovery.AgentJournalMember)
	file(t, member, journal)
	identity := versionBytes(journal)
	m := recovery.AgentStateManifest{Version: 1, Node: a.config.Node, Epoch: a.config.Epoch, StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC(), Components: []recovery.AgentStateComponent{{Component: recovery.Component{Name: recovery.AgentJournalMember, Bytes: uint64(identity.Bytes), SHA256: identity.SHA256}, SchemaVersion: 2}}}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	file(t, filepath.Join(path, recovery.AgentStateManifestMember), raw)
	id, err = hashAgentPreparation(ctx, path, m)
	if err != nil {
		t.Fatal(err)
	}
	s = StatePreparation{Kind: "agent_state", Path: path, Identity: id}
	if err = a.verifyPreparedState(ctx, s); err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{member + "-wal", filepath.Join(path, recovery.AgentTelemetryMember)} {
		file(t, extra, []byte("unexpected native member"))
		if err = a.verifyPreparedState(ctx, s); err == nil {
			t.Fatal("invalid retained SQLite layout accepted")
		}
		if err = os.Remove(extra); err != nil {
			t.Fatal(err)
		}
	}
	file(t, member, []byte("different journal bytes"))
	if err = a.verifyPreparedState(ctx, s); err == nil {
		t.Fatal("changed journal member accepted")
	}
	// The same deployment retention check covers the additive local
	// handoff snapshot, including files whose size can be zero.
	file(t, member, journal)
	handoff := filepath.Join(path, recovery.AgentHandoffMember)
	if err := os.Mkdir(handoff, 0700); err != nil {
		t.Fatal(err)
	}
	local := []byte("private fixture")
	private := filepath.Join(handoff, "original")
	file(t, private, local)
	file(t, filepath.Join(handoff, "empty"), nil)
	m.Version = 2
	m.LocalHandoffDirectories = []string{recovery.AgentHandoffMember}
	m.Components = append(m.Components,
		recovery.AgentStateComponent{Component: recovery.Component{Name: recovery.AgentHandoffMember + "/empty", SHA256: protocol.Digest(nil)}},
		recovery.AgentStateComponent{Component: recovery.Component{Name: recovery.AgentHandoffMember + "/original", Bytes: uint64(len(local)), SHA256: protocol.Digest(local)}})
	raw, err = json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	file(t, filepath.Join(path, recovery.AgentStateManifestMember), raw)
	s.Identity, err = hashAgentPreparation(ctx, path, m)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.verifyPreparedState(ctx, s); err != nil {
		t.Fatal(err)
	}
	file(t, private, []byte("changed fixture"))
	if err = a.verifyPreparedState(ctx, s); err == nil {
		t.Fatal("changed local handoff member accepted")
	}
}
