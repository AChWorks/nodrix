package engine

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// The fixture supervises only its own synthetic processes. Real systemd
// qualification remains separate; the migration logic itself is shared.
type migrationProcessManager struct {
	read         func() (map[string]string, error)
	stopProcess  func() error
	startProcess func() error
}

func (m migrationProcessManager) unit(context.Context, string, string) (map[string]string, error) {
	return m.read()
}
func (m migrationProcessManager) stop(context.Context, string, string) error {
	return m.stopProcess()
}
func (m migrationProcessManager) start(ctx context.Context, _ string, _ time.Duration, inspect func(context.Context) (Observation, error)) error {
	if err := m.startProcess(); err != nil {
		return err
	}
	// A real process may not have completed exec at Start return. Wait
	// for the same exact executable/config/owner evidence, not just a PID.
	ready, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		o, err := inspect(ready)
		if err != nil {
			return err
		}
		if o.Present && o.Owned && o.Exact {
			return nil
		}
		select {
		case <-ready.Done():
			return errors.New("fixture native start not verified")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// This opt-in test exercises the private snapshot transfer with actual
// retained upstream FRP releases and independent synthetic loopback
// receivers. It is not an installed systemd or Journal admission test.
func TestFRPNativeSnapshotVersionMigration(t *testing.T) {
	type artifact struct{ binary, digest string }
	type release struct{ server, client artifact }
	readRelease := func(prefix string) release {
		return release{
			artifact{os.Getenv(prefix + "FRPS_BINARY"), os.Getenv(prefix + "FRPS_SHA256")},
			artifact{os.Getenv(prefix + "FRPC_BINARY"), os.Getenv(prefix + "FRPC_SHA256")},
		}
	}
	old := readRelease("NODRIX_TEST_OLD_")
	next := readRelease("NODRIX_TEST_NEW_")
	if old == (release{}) && next == (release{}) {
		t.Skip("requires two independently verified upstream FRP releases")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	for _, a := range []artifact{old.server, old.client, next.server, next.client} {
		if !filepath.IsAbs(a.binary) || !protocol.ValidDigest(a.digest) {
			t.Fatal("exact test artifact path and digest required")
		}
		f, err := os.Open(a.binary)
		if err != nil {
			t.Fatal(err)
		}
		err = verifyArtifactDigest(ctx, f, a.digest)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		version, err := exec.CommandContext(ctx, a.binary, "--version").Output()
		if err != nil {
			t.Fatal("FRP version unavailable", err)
		}
		t.Logf("FRP artifact %s sha256=%s version=%s", filepath.Base(a.binary), a.digest, strings.TrimSpace(string(version)))
	}
	if old.server.digest == next.server.digest || old.client.digest == next.client.digest {
		t.Fatal("migration test requires distinct release artifacts for both roles")
	}
	root := t.TempDir()
	uid, gid := os.Geteuid(), os.Getegid()
	type role struct {
		id       nativeInstanceIdentity
		layout   nativeFileLayout
		dir      string
		raw      []byte
		artifact artifact
		proc     *exec.Cmd
		running  bool
		stop     func()
		original nativeInstanceMarker
	}
	type pair struct {
		endpoints frpLoopbackEndpoints
		s, c      *role
	}
	publish := func(name string, v protocol.Resource, credentials string, a artifact, retained bool) *role {
		t.Helper()
		dir := filepath.Join(root, name)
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
		id := nativeInstanceIdentity{Resource: v.Key(), Spec: protocol.Digest(spec), Binary: a.digest}
		layout := frpLayout(refs, uint32(gid))
		published := raw
		if retained {
			if v.FRP.Client == nil || v.FRP.Client.LoginFailExit != nil {
				t.Fatal("historical client fixture requires omitted intent")
			}
			var c frpClientConfig
			if err := json.Unmarshal(raw, &c); err != nil {
				t.Fatal(err)
			}
			retry := false
			c.LoginFailExit = &retry
			published, err = renderFRPClient(c)
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := publishFRPFiles(id, published, refs, credentials, dir, uid, gid, gid, ""); err != nil {
			t.Fatal(err)
		}
		m, err := inspectFRPFiles(id, raw, dir, uint32(uid), layout)
		if err != nil || m == nil {
			t.Fatal("original owned snapshot unverified", err)
		}
		return &role{id: id, layout: layout, dir: dir, raw: raw, artifact: a, original: *m}
	}
	makePair := func(name string, retained bool) pair {
		t.Helper()
		credentials := filepath.Join(root, name+"-provisioner")
		if err := os.Mkdir(credentials, 0700); err != nil {
			t.Fatal(err)
		}
		sr, cr := frpFixtureMaterial(t, credentials, name)
		e := frpFixtureNetwork(t)
		s, c := e.resources(name, sr, cr, true, false)
		p := pair{e, publish(name+"-server", s, credentials, old.server, false), publish(name+"-client", c, credentials, old.client, retained)}
		for _, ref := range []string{sr.Token, sr.Certificate, sr.Key} {
			if err := os.Remove(filepath.Join(credentials, ref)); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Remove(credentials); err != nil {
			t.Fatal(err)
		}
		e.release()
		return p
	}
	config := func(r *role) string { return filepath.Join(r.dir, r.layout.Config) }
	verifyConfig := func(r *role, a artifact) {
		t.Helper()
		if err := exec.CommandContext(ctx, a.binary, "verify", "-c", config(r)).Run(); err != nil {
			t.Fatal("selected native parser rejected retained snapshot", err)
		}
	}
	start := func(r *role) {
		t.Helper()
		verifyConfig(r, r.artifact)
		log, err := os.CreateTemp(root, "process-")
		if err != nil {
			t.Fatal(err)
		}
		proc := exec.CommandContext(ctx, r.artifact.binary, "-c", config(r))
		proc.Stdout, proc.Stderr = log, log
		if err := proc.Start(); err != nil {
			log.Close()
			t.Fatal(err)
		}
		var once sync.Once
		stop := func() {
			once.Do(func() {
				_ = proc.Process.Kill()
				_ = proc.Wait()
				_ = log.Close()
				if r.proc == proc {
					r.running = false
				}
			})
		}
		t.Cleanup(stop)
		r.proc, r.stop, r.running = proc, stop, true
	}
	ss, err := exec.LookPath("ss")
	if err != nil {
		t.Fatal(err)
	}
	verifyPair := func(label string, p pair) {
		t.Helper()
		ready, stop := context.WithTimeout(ctx, 20*time.Second)
		defer stop()
		claims := []string{
			bindClaim("tcp", p.endpoints.control.String()),
			bindClaim("tcp", p.endpoints.entry.String()),
			bindClaim("udp", p.endpoints.entry.String()),
		}
		composedWait(ready, t, func() bool {
			for _, r := range []*role{p.s, p.c} {
				if verifyNativeProcess(r.proc.Process.Pid, r.artifact.binary, config(r), uid, gid) != nil {
					return false
				}
			}
			raw, err := exec.CommandContext(ready, ss, "-H", "-lntup").Output()
			if err != nil {
				return false
			}
			expected := map[string]*ListenerEvidence{}
			for _, claim := range claims {
				expected[claim] = &ListenerEvidence{State: "absent"}
			}
			complete, conflict := readOwnedListeners(string(raw), expected, p.s.proc.Process.Pid)
			if !complete || conflict != "" {
				return false
			}
			for _, e := range expected {
				if e.State != "verified" {
					return false
				}
			}
			return true
		}, "selected native process/listener ownership unavailable")
		payload := make([]byte, 64*1024)
		if _, err := rand.Read(payload); err != nil {
			t.Fatal(err)
		}
		verifyNativeForwardingEcho(t, ready, label, "4", p.endpoints.entry.String(), payload)
	}
	waitServer := func(p pair) {
		t.Helper()
		ready, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		composedWait(ready, t, func() bool {
			if verifyNativeProcess(p.s.proc.Process.Pid, p.s.artifact.binary, config(p.s), uid, gid) != nil {
				return false
			}
			raw, err := exec.CommandContext(ready, ss, "-H", "-lntup").Output()
			if err != nil {
				return false
			}
			claim := bindClaim("tcp", p.endpoints.control.String())
			expected := map[string]*ListenerEvidence{claim: {State: "absent"}}
			complete, conflict := readOwnedListeners(string(raw), expected, p.s.proc.Process.Pid)
			return complete && conflict == "" && expected[claim].State == "verified"
		}, "selected native server control listener unavailable")
	}
	selected := makePair("migration", true)
	start(selected.s)
	waitServer(selected)
	start(selected.c)
	verifyPair("FRP initial selected", selected)
	sibling := makePair("sibling", false)
	start(sibling.s)
	waitServer(sibling)
	start(sibling.c)
	verifyPair("FRP initial sibling", sibling)
	stableServer, stableClient := sibling.s.proc.Process.Pid, sibling.c.proc.Process.Pid
	migrate := func(r *role, a artifact, unit string) {
		t.Helper()
		want := r.id
		want.Binary, want.Unit = a.digest, unit
		previous := r.id
		endpoint := func(id nativeInstanceIdentity, a artifact) nativeVersionEndpoint {
			inspect := func(context.Context) (Observation, error) {
				m, err := inspectFRPFiles(id, r.raw, r.dir, uint32(uid), r.layout)
				if err != nil || m == nil {
					return Observation{}, errors.Join(ErrForeign, err)
				}
				o := Observation{Present: true, Owned: true}
				if r.running && r.id == id && verifyNativeProcess(r.proc.Process.Pid, a.binary, config(r), uid, gid) == nil {
					o.Exact = true
				}
				return o, nil
			}
			manager := migrationProcessManager{
				read: func() (map[string]string, error) {
					if r.running && r.id == id {
						return map[string]string{"MainPID": strconv.Itoa(r.proc.Process.Pid), "ActiveState": "active", "UnitFileState": "enabled"}, nil
					}
					return map[string]string{"MainPID": "0", "ActiveState": "inactive", "UnitFileState": "disabled"}, nil
				},
				stopProcess: func() error {
					if !r.running || r.id != id {
						return ErrForeign
					}
					r.stop()
					return nil
				},
				startProcess: func() error {
					if r.running {
						return errors.New("fixture process still running")
					}
					r.id, r.artifact = id, a
					start(r)
					return nil
				},
			}
			return nativeVersionEndpoint{identity: id, dir: r.dir, unit: id.Unit, layout: r.layout,
				service: nativeUnit{ConfigName: r.layout.Config, EngineUID: uid, EngineGID: gid}, manager: manager,
				interval: time.Millisecond, inspect: inspect, validate: func(context.Context) error { verifyConfig(r, a); return nil }}
		}
		plan, err := prepareNativeVersionMigration(ctx, endpoint(r.id, r.artifact), endpoint(want, a), uint32(uid))
		if err != nil {
			t.Fatal(err)
		}
		if err := plan.apply(ctx); err != nil {
			t.Fatal(err)
		}
		m, err := inspectFRPFiles(want, r.raw, r.dir, uint32(uid), r.layout)
		if err != nil || m == nil || m.Config != r.original.Config || !reflect.DeepEqual(m.Materials, r.original.Materials) {
			t.Fatal("exact protected snapshot changed", err)
		}
		if _, err := readNativeInstance(previous, r.dir, uint32(uid), r.layout); !errors.Is(err, ErrForeign) {
			t.Fatal("prior version still accepted as owner", err)
		}
		pid := r.proc.Process.Pid
		if err := plan.apply(ctx); err != nil || r.proc.Process.Pid != pid {
			t.Fatal("exact replay restarted selected role", err)
		}
	}
	for _, step := range []struct {
		r          *role
		a          artifact
		unit, name string
	}{
		{selected.c, next.client, "frpc-next@fixture.service", "client-upgrade"},
		{selected.s, next.server, "frps-next@fixture.service", "server-upgrade"},
		{selected.s, old.server, "", "server-rollback"},
		{selected.c, old.client, "", "client-rollback"},
	} {
		peer := selected.s
		if step.r == selected.s {
			peer = selected.c
		}
		pid := peer.proc.Process.Pid
		migrate(step.r, step.a, step.unit)
		verifyPair("FRP "+step.name, selected)
		verifyPair("FRP sibling "+step.name, sibling)
		if peer.proc.Process.Pid != pid || sibling.s.proc.Process.Pid != stableServer || sibling.c.proc.Process.Pid != stableClient {
			t.Fatal("unselected process was restarted")
		}
		t.Logf("FRP_SNAPSHOT_MIGRATION_PASS step=%s sibling_processes_unchanged=true", step.name)
	}
	for _, p := range []pair{selected, sibling} {
		for _, r := range []*role{p.c, p.s} {
			r.stop()
			m, err := inspectFRPFiles(r.id, r.raw, r.dir, uint32(uid), r.layout)
			if err != nil || m == nil || !reflect.DeepEqual(*m, r.original) {
				t.Fatal("original binding not restored", err)
			}
			if err := beginFRPRemoval(*m, r.dir, uint32(uid), r.layout); err != nil {
				t.Fatal(err)
			}
			if err := finishFRPRemoval(r.id, r.dir, uint32(uid), r.layout); err != nil {
				t.Fatal(err)
			}
			if err := confirmNativeAbsence(r.dir, uint32(uid), syncDir); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Log("FRP_SNAPSHOT_MIGRATION_RETIRED_PASS")
}
