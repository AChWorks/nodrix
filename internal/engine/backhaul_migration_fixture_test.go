//go:build linux

package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Installed-only fixture. It consumes independently staged executable and
// template digests rather than installing a release or trusting a version name.
func BackhaulInstalledMigrationAdaptersForTest(t *testing.T, ctx context.Context) (base, next Backhaul, root string) {
	t.Helper()
	const prefix = "NODRIX_TEST_BACKHAUL_MIGRATION_"
	host := os.Getenv(prefix + "HOST")
	if host == "" {
		t.Skip("requires an explicitly selected installed Backhaul lab")
	}
	actual, err := os.Hostname()
	scope, scopeErr := os.ReadFile("/root/nodrix-lab/SCOPE")
	if err != nil || host != actual || os.Geteuid() != 0 || scopeErr != nil || strings.TrimSpace(string(scope)) != "AChWorks/nodrix#1 dedicated lab" {
		t.Fatal("exact root lab guest identity required")
	}
	root = os.Getenv(prefix + "ROOT")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	if !filepath.IsAbs(root) || filepath.Base(root) != "instances" {
		t.Fatal("exact dedicated fixture instance root required")
	}
	must(ownedDir(root))
	u, err := user.Lookup(os.Getenv(prefix + "USER"))
	must(err)
	uid, err := strconv.Atoi(u.Uid)
	must(err)
	gid, err := strconv.Atoi(u.Gid)
	must(err)
	if uid <= 0 || gid <= 0 {
		t.Fatal("unprivileged service account required")
	}
	selection := func(label string) NativeArtifactSelection {
		t.Helper()
		p := prefix + label + "_"
		s := NativeArtifactSelection{Binary: os.Getenv(p + "BINARY"), Digest: os.Getenv(p + "SHA256"), Template: os.Getenv(p + "TEMPLATE"), TemplateDigest: os.Getenv(p + "TEMPLATE_SHA256")}
		must(s.validate())
		must(verifyBinary(ctx, s.Binary, s.Digest))
		must(s.apply(nativeUnit{}).verifyTemplate())
		return s
	}
	old, target := selection("OLD"), selection("NEW")
	if old.Digest == target.Digest || old.Template == target.Template {
		t.Fatal("distinct verified release binaries and templates required")
	}
	makeAdapter := func(s NativeArtifactSelection) Backhaul {
		return Backhaul{Binary: s.Binary, Digest: s.Digest, Template: s.Template, TemplateDigest: s.TemplateDigest, Root: root, Credentials: filepath.Join(filepath.Dir(root), "credentials"), Systemctl: "/usr/bin/systemctl", SS: "/usr/bin/ss", EngineUID: uid, EngineGID: gid, ObserveInterval: 100 * time.Millisecond}
	}
	base, next = makeAdapter(old), makeAdapter(target)
	base.MigrationTargets = []NativeArtifactSelection{target}
	return
}

func BackhaulMigrationPairForTest(t *testing.T, credentials, label string) (server, client protocol.Resource, release func(), echo func(context.Context, string)) {
	t.Helper()
	var material [32]byte
	if _, err := rand.Read(material[:]); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(credentials, label), []byte(hex.EncodeToString(material[:])), 0600); err != nil {
		t.Fatal(err)
	}
	n := frpFixtureNetwork(t)
	server = protocol.Resource{Engine: "backhaul", Instance: label + "-server", Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: n.control.String(), Entry: n.entry.String(), Backend: n.backend.String(), Credential: label, UDP: true}}
	client = protocol.Resource{Engine: "backhaul", Instance: label + "-client", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: n.control.String(), Credential: label}}
	return server, client, n.release, backhaulFixtureEcho(t, server)
}

func BackhaulMigrationRebindForTest(t *testing.T, server protocol.Resource) func(context.Context, string) {
	t.Helper()
	if server.Validate() != nil || server.Engine != "backhaul" || server.Backhaul.Role != "server" {
		t.Fatal("invalid retained fixture server")
	}
	fixtureEchoBackend(t, server.Backhaul.Backend)
	return backhaulFixtureEcho(t, server)
}

func backhaulFixtureEcho(t *testing.T, server protocol.Resource) func(context.Context, string) {
	t.Helper()
	return func(ctx context.Context, label string) {
		t.Helper()
		probe, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		payload := make([]byte, 64*1024)
		if _, err := rand.Read(payload); err != nil {
			t.Fatal(err)
		}
		verifyNativeForwardingEcho(t, probe, label, "4", server.Backhaul.Entry, payload)
	}
}
