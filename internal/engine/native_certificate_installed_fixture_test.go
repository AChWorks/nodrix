//go:build linux

package engine

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// InstalledCertificateRuntimeForTest selects only task-owned fixture
// templates in an explicitly isolated namespace of the existing private
// lab guest. Canonical units, provider binaries and their instances are
// not changed. Role-specific fixture service accounts are independently
// selected by the harness.
func InstalledCertificateRuntimeForTest(t *testing.T, ctx context.Context) (Registry, string, string, string) {
	t.Helper()
	if os.Getenv("NODRIX_TEST_CERTIFICATE_SYSTEMD") != "1" {
		t.Skip("requires explicitly selected isolated installed certificate lab")
	}
	scope, err := os.ReadFile("/root/nodrix-lab/SCOPE")
	if os.Geteuid() != 0 || err != nil || strings.TrimSpace(string(scope)) != "AChWorks/nodrix#1 dedicated lab" {
		t.Fatal("dedicated guest identity required")
	}
	ns := os.Getenv("NODRIX_TEST_CERTIFICATE_NETNS")
	if filepath.Dir(ns) != "/run/netns" || !strings.HasPrefix(filepath.Base(ns), "nodrix-cert-") {
		t.Fatal("select fixture namespace")
	}
	a, err := os.Stat(ns)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.Stat("/proc/self/ns/net")
	if err != nil || !os.SameFile(a, b) {
		t.Fatal("fixture namespace differs", err)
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
		addrs, e := iface.Addrs()
		if e != nil || len(addrs) > 0 || iface.Flags&net.FlagUp != 0 {
			t.Fatal("non-loopback fixture connectivity", iface.Name, e)
		}
	}
	if !loopback {
		t.Fatal("isolated loopback not active")
	}
	root, err := os.MkdirTemp("/var/lib", "nodrix-cert-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	t.Log("CERTIFICATE_FIXTURE_ROOT", root)
	credentials, store := filepath.Join(root, "credentials"), filepath.Join(root, "certificates")
	if err = os.Mkdir(credentials, 0700); err != nil {
		t.Fatal(err)
	}
	roots := []string{}
	t.Cleanup(func() {
		for _, dir := range roots {
			if _, e := os.Stat(dir); !errors.Is(e, os.ErrNotExist) {
				t.Errorf("retain unresolved fixture %s: %v", root, e)
				return
			}
		}
		// All instance roots were independently observed empty and removed.
		// This exact randomly allocated parent contains only test credentials,
		// immutable test generations and its disposable Journal.
		if e := os.RemoveAll(root); e != nil {
			t.Error(e)
		}
	})
	type selected struct {
		binary, digest, root, template, templateDigest string
		uid, gid                                       int
	}
	makeRole := func(label, canonical, canonicalRoot, canonicalBinary string) selected {
		t.Helper()
		prefix := "NODRIX_TEST_CERTIFICATE_" + strings.ToUpper(label) + "_"
		binary, digest := os.Getenv(prefix+"BINARY"), os.Getenv(prefix+"SHA256")
		if !filepath.IsAbs(binary) || !protocol.ValidDigest(digest) {
			t.Fatal("exact fixture executable selection", label)
		}
		if err := verifyBinary(ctx, binary, digest); err != nil {
			t.Fatal(err)
		}
		username := os.Getenv(prefix + "USER")
		u, err := user.Lookup(username)
		if err != nil {
			t.Fatal(err)
		}
		uid, err := strconv.Atoi(u.Uid)
		if err != nil {
			t.Fatal(err)
		}
		gid, err := strconv.Atoi(u.Gid)
		if err != nil || uid <= 0 || gid <= 0 {
			t.Fatal("unprivileged service account required", err)
		}
		dir := filepath.Join(root, label)
		if err = os.Mkdir(dir, 0750); err != nil {
			t.Fatal(err)
		}
		if err = os.Chown(dir, 0, gid); err != nil {
			t.Fatal(err)
		}
		roots = append(roots, dir)
		raw, err := os.ReadFile(filepath.Join(os.Getenv("NODRIX_TEST_CERTIFICATE_TEMPLATE_DIR"), canonical+"@.service"))
		if err != nil || protocol.Digest(raw) != os.Getenv(prefix+"TEMPLATE_SHA256") {
			t.Fatal("exact packaged template required", label, err)
		}
		text := strings.ReplaceAll(string(raw), canonicalRoot+"/", dir+"/")
		text = strings.ReplaceAll(text, canonicalBinary+" -c", binary+" -c")
		text = strings.ReplaceAll(text, "User="+canonical+"\n", "User="+u.Username+"\n")
		g, err := user.LookupGroupId(u.Gid)
		if err != nil {
			t.Fatal(err)
		}
		text = strings.ReplaceAll(text, "Group="+canonical+"\n", "Group="+g.Name+"\n")
		text = strings.Replace(text, "[Service]\n", "[Service]\nNetworkNamespacePath="+ns+"\n", 1)
		template := filepath.Join("/etc/systemd/system", filepath.Base(root)+"-"+label+"@.service")
		if err = writeNativeFile(template, []byte(text), 0644, 0, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			entries, e := os.ReadDir(dir)
			if e != nil || len(entries) != 0 {
				t.Errorf("retain unresolved role fixture %s: %v", dir, e)
				return
			}
			if e = os.Remove(template); e != nil {
				t.Error(e)
				return
			}
			if out, e := exec.Command("systemctl", "daemon-reload").CombinedOutput(); e != nil {
				t.Errorf("fixture reload %v %s", e, out)
				return
			}
			if e = os.Remove(dir); e != nil {
				t.Error(e)
			}
		})
		return selected{binary, digest, dir, template, protocol.Digest([]byte(text)), uid, gid}
	}
	bh := makeRole("backhaul", "nodrix-backhaul", "/var/lib/nodrix/backhaul", "/usr/local/bin/backhaul")
	fs := makeRole("frps", "nodrix-frp-server", "/var/lib/nodrix/frp/server", "/usr/local/bin/frps")
	fc := makeRole("frpc", "nodrix-frp-client", "/var/lib/nodrix/frp/client", "/usr/local/bin/frpc")
	if out, e := exec.Command("systemctl", "daemon-reload").CombinedOutput(); e != nil {
		t.Fatalf("fixture reload %v %s", e, out)
	}
	makeFRP := func(s selected) *FRPRoleRuntime {
		return &FRPRoleRuntime{Binary: s.binary, Digest: s.digest, Root: s.root, Credentials: credentials, Certificates: store, Systemctl: "/usr/bin/systemctl", Busctl: "/usr/bin/busctl", SS: "/usr/bin/ss", Template: s.template, TemplateDigest: s.templateDigest, EngineUID: s.uid, EngineGID: s.gid, ObserveInterval: 100 * time.Millisecond}
	}
	return Registry{"backhaul": Backhaul{Binary: bh.binary, Digest: bh.digest, Root: bh.root, Credentials: credentials, Certificates: store, Systemctl: "/usr/bin/systemctl", Busctl: "/usr/bin/busctl", SS: "/usr/bin/ss", Template: bh.template, TemplateDigest: bh.templateDigest, EngineUID: bh.uid, EngineGID: bh.gid, ObserveInterval: 100 * time.Millisecond},
		"frp": FRP{Server: makeFRP(fs), Client: makeFRP(fc)}}, root, credentials, store
}

// Actual private independent TCP/UDP receiver, plus native typed specs.
// The shared test certificates are provisioned by the enclosing fixture.
func InstalledCertificatePairForTest(t *testing.T, provider, label, token, cert, key, ca string) (server, client protocol.Resource, release func(), echo func(context.Context, string)) {
	t.Helper()
	n := frpFixtureNetwork(t)
	release = n.release
	if provider == "frp" {
		server, client = n.resources(label, frpMaterialRefs{Token: token, Certificate: cert, Key: key}, frpMaterialRefs{Token: token, TrustedCA: ca, Certificate: cert, Key: key}, true, false)
		server.FRP.Server.TLS.TrustedCA = ca
		client.FRP.Client.TLS.Certificate, client.FRP.Client.TLS.Key = cert, key
	} else {
		transport := provider
		server = protocol.Resource{Engine: "backhaul", Instance: label + "-server", Backhaul: &protocol.Backhaul{Role: "server", Transport: transport, Tunnel: n.control.String(), Credential: token, TLS: &protocol.BackhaulTLS{Certificate: cert, Key: key}, Native: &protocol.BackhaulNativeConfig{Mappings: []protocol.BackhaulMapping{{Bind: n.entry.String(), Backend: n.backend.String()}}, Options: protocol.BackhaulOptions{SkipOptz: bhFixturePtr(true)}}}}
		client = protocol.Resource{Engine: "backhaul", Instance: label + "-client", Backhaul: &protocol.Backhaul{Role: "client", Transport: transport, Tunnel: n.control.String(), Credential: token, Native: &protocol.BackhaulNativeConfig{Options: protocol.BackhaulOptions{SkipOptz: bhFixturePtr(true)}}}}
		if provider == protocol.BackhaulWSSMux {
			l, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			port := uint16(l.Addr().(*net.TCPAddr).Port)
			l.Close()
			server.Backhaul.Native.Options.WebPort = &port
			server.Backhaul.Native.Options.Sniffer = bhFixturePtr(true)
		}
	}
	echo = func(ctx context.Context, stage string) {
		t.Helper()
		probe, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		payload := make([]byte, 64*1024)
		if _, e := rand.Read(payload); e != nil {
			t.Fatal(e)
		}
		if provider == "frp" {
			verifyNativeForwardingEcho(t, probe, stage, "4", n.entry.String(), payload)
		} else {
			verifyNativeTCPForwardingEcho(t, probe, stage, "4", n.entry.String(), payload)
		}
	}
	return
}
