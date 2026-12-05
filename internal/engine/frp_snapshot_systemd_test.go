package engine

import (
	"context"
	"crypto/rand"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Installed qualification is opt-in and uses only explicitly staged fixture
// binaries/templates. A failed run retains its exact fixture for readback.
func FRPInstalledMigrationAdaptersForTest(t *testing.T, ctx context.Context) (base, candidate FRP, root, credentials string) {
	t.Helper()
	host := os.Getenv("NODRIX_TEST_FRP_MIGRATION_HOST")
	if host == "" {
		t.Skip("requires dedicated selected systemd lab guest and two release templates")
	}
	actual, err := os.Hostname()
	scope, scopeErr := os.ReadFile("/root/nodrix-lab/SCOPE")
	if err != nil || host != actual || os.Geteuid() != 0 || scopeErr != nil || strings.TrimSpace(string(scope)) != "AChWorks/nodrix#1 dedicated lab" {
		t.Fatal("exact root lab guest identity required")
	}
	root = os.Getenv("NODRIX_TEST_FRP_MIGRATION_ROOT")
	if !filepath.IsAbs(root) {
		t.Fatal("exact fixture instance root required")
	}
	if err := ownedDir(root); err != nil {
		t.Fatal(err)
	}
	u, err := user.Lookup(os.Getenv("NODRIX_TEST_FRP_MIGRATION_USER"))
	if err != nil {
		t.Fatal(err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || uid <= 0 {
		t.Fatal("unprivileged service UID required", err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil || gid <= 0 {
		t.Fatal("unprivileged service GID required", err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	selection := func(prefix string) NativeArtifactSelection {
		t.Helper()
		prefix = "NODRIX_TEST_FRP_MIGRATION_" + prefix + "_"
		s := NativeArtifactSelection{
			Binary: os.Getenv(prefix + "BINARY"), Digest: os.Getenv(prefix + "SHA256"),
			Template: os.Getenv(prefix + "TEMPLATE"), TemplateDigest: os.Getenv(prefix + "TEMPLATE_SHA256"),
		}
		must(s.validate())
		must(verifyBinary(ctx, s.Binary, s.Digest))
		must(s.apply(nativeUnit{}).verifyTemplate())
		return s
	}
	oldS, oldC := selection("OLD_SERVER"), selection("OLD_CLIENT")
	newS, newC := selection("NEW_SERVER"), selection("NEW_CLIENT")
	if oldS.Digest == newS.Digest || oldC.Digest == newC.Digest || oldS.Template == newS.Template || oldC.Template == newC.Template {
		t.Fatal("independently staged distinct release binaries and templates required")
	}
	credentials = filepath.Join(filepath.Dir(root), "credentials")
	runtime := func(s NativeArtifactSelection) *FRPRoleRuntime {
		return &FRPRoleRuntime{Binary: s.Binary, Digest: s.Digest, Template: s.Template, TemplateDigest: s.TemplateDigest, Root: root,
			Credentials: credentials, Systemctl: "/usr/bin/systemctl", SS: "/usr/bin/ss", EngineUID: uid, EngineGID: gid, ObserveInterval: 50 * time.Millisecond}
	}
	base = FRP{Server: runtime(oldS), Client: runtime(oldC)}
	candidate = FRP{Server: runtime(newS), Client: runtime(newC)}
	base.Server.MigrationTargets = []NativeArtifactSelection{newS}
	base.Client.MigrationTargets = []NativeArtifactSelection{newC}
	return
}

func TestFRPInstalledSnapshotVersionMigration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	base, candidate, root, credentials := FRPInstalledMigrationAdaptersForTest(t, ctx)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Mkdir(credentials, 0700))
	oldS := NativeArtifactSelection{Binary: base.Server.Binary, Digest: base.Server.Digest, Template: base.Server.Template, TemplateDigest: base.Server.TemplateDigest}
	oldC := NativeArtifactSelection{Binary: base.Client.Binary, Digest: base.Client.Digest, Template: base.Client.Template, TemplateDigest: base.Client.TemplateDigest}
	newS, newC := base.Server.MigrationTargets[0], base.Client.MigrationTargets[0]
	inspect := func(a FRP, v protocol.Resource, present, exact bool) frpLocalState {
		t.Helper()
		i, e := a.instance(v)
		must(e)
		o, s, e := i.inspect(ctx)
		if e != nil || o.Present != present || o.Exact != exact || present && !o.Owned {
			t.Fatal("native migration observation", v.Key(), o, e)
		}
		return s
	}
	type pair struct {
		s, c protocol.Resource
		n    frpLoopbackEndpoints
	}
	makePair := func(label string) pair {
		t.Helper()
		sr, cr := frpFixtureMaterial(t, credentials, label)
		n := frpFixtureNetwork(t)
		s, c := n.resources("migration-"+protocol.Digest([]byte(rand.Text()))[:16]+"-"+label, sr, cr, true, false)
		inspect(base, s, false, true)
		inspect(base, c, false, true)
		n.release()
		must(base.Ensure(ctx, s))
		must(base.Ensure(ctx, c))
		inspect(base, s, true, true)
		inspect(base, c, true, true)
		for _, ref := range []string{sr.Token, sr.Certificate, sr.Key} {
			must(os.Remove(filepath.Join(credentials, ref)))
		}
		return pair{s, c, n}
	}
	echo := func(label string, p pair) {
		t.Helper()
		ready, stop := context.WithTimeout(ctx, 25*time.Second)
		defer stop()
		payload := make([]byte, 64*1024)
		_, e := rand.Read(payload)
		must(e)
		verifyNativeForwardingEcho(t, ready, label, "4", p.n.entry.String(), payload)
	}
	selected := makePair("selected")
	echo("installed initial selected", selected)
	sibling := makePair("sibling")
	echo("installed initial sibling", sibling)
	must(os.Remove(credentials))
	siblingS, siblingC := inspect(base, sibling.s, true, true).pid, inspect(base, sibling.c, true, true).pid
	for _, step := range []struct {
		from, to    FRP
		v, peer     protocol.Resource
		peerAdapter FRP
		dest        NativeArtifactSelection
		name        string
	}{
		{base, candidate, selected.c, selected.s, base, newC, "client-upgrade"},
		{base, candidate, selected.s, selected.c, candidate, newS, "server-upgrade"},
		{candidate, base, selected.s, selected.c, candidate, oldS, "server-rollback"},
		{candidate, base, selected.c, selected.s, base, oldC, "client-rollback"},
	} {
		t.Log("installed migration step", step.name)
		oldState := inspect(step.from, step.v, true, true)
		peerPID := inspect(step.peerAdapter, step.peer, true, true).pid
		p, e := step.from.prepareVersionMigration(ctx, step.v, step.dest)
		must(e)
		must(p.apply(ctx))
		target := inspect(step.to, step.v, true, true)
		if oldState.marker == nil || target.marker == nil || oldState.marker.Config != target.marker.Config ||
			!reflect.DeepEqual(oldState.marker.Materials, target.marker.Materials) {
			t.Fatal("installed protected snapshot changed")
		}
		must(p.apply(ctx))
		if inspect(step.to, step.v, true, true).pid != target.pid {
			t.Fatal("prepared replay restarted target")
		}
		if inspect(step.peerAdapter, step.peer, true, true).pid != peerPID ||
			inspect(base, sibling.s, true, true).pid != siblingS || inspect(base, sibling.c, true, true).pid != siblingC {
			t.Fatal("unselected service process changed")
		}
		echo("installed "+step.name, selected)
		echo("installed sibling "+step.name, sibling)
		t.Log("FRP_INSTALLED_SNAPSHOT_MIGRATION_PASS", step.name)
	}
	for _, p := range []pair{selected, sibling} {
		must(base.Remove(ctx, p.c))
		must(base.Remove(ctx, p.s))
		inspect(base, p.c, false, true)
		inspect(base, p.s, false, true)
	}
	entries, e := os.ReadDir(root)
	must(e)
	if len(entries) != 0 {
		t.Fatal("fixture instance root not empty after verified retirement")
	}
	t.Log("FRP_INSTALLED_SNAPSHOT_RETIRED_PASS")
}

// The public test-only pair uses the same TLS, protected references and
// independent TCP/UDP receivers as the direct native qualification.
func FRPMigrationPairForTest(t *testing.T, credentials, label string) (server, client protocol.Resource, release func(), retireInputs func() error, echo func(context.Context, string)) {
	t.Helper()
	sr, cr := frpFixtureMaterial(t, credentials, label)
	n := frpFixtureNetwork(t)
	server, client = n.resources("journal-"+protocol.Digest([]byte(rand.Text()))[:16]+"-"+label, sr, cr, true, false)
	return server, client, n.release, func() error {
			for _, ref := range []string{sr.Token, sr.Certificate, sr.Key} {
				if err := os.Remove(filepath.Join(credentials, ref)); err != nil {
					return err
				}
			}
			return nil
		}, func(ctx context.Context, label string) {
			t.Helper()
			ready, stop := context.WithTimeout(ctx, 25*time.Second)
			defer stop()
			payload := make([]byte, 64*1024)
			if _, err := rand.Read(payload); err != nil {
				t.Fatal(err)
			}
			verifyNativeForwardingEcho(t, ready, label, "4", n.entry.String(), payload)
		}
}

func FRPMigrationPIDForTest(t *testing.T, ctx context.Context, a FRP, v protocol.Resource) int {
	t.Helper()
	i, err := a.instance(v)
	if err != nil {
		t.Fatal(err)
	}
	o, s, err := i.inspect(ctx)
	if err != nil || !o.Present || !o.Exact || !o.Owned || s.pid <= 0 {
		t.Fatal("exact installed fixture not active", o, err)
	}
	return s.pid
}
