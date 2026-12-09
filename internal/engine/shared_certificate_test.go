package engine

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/certificates"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// One exact generation is used by independent engine stores. The native
// snapshots retain their own ownership/retirement semantics and do not
// require the source certificate store to be reachable after publication.
func TestSharedCertificateAcrossNativeEngines(t *testing.T) {
	root := t.TempDir()
	store := filepath.Join(root, "certificates")
	cert, key, e := certificates.SelfSigned([]string{"localhost", "127.0.0.1"}, time.Hour, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	defer clear(key)
	m, e := certificates.Publish(context.Background(), store, cert, key, nil)
	if e != nil {
		t.Fatal(e)
	}
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	bhCredentials, frpCredentials := filepath.Join(root, "backhaul-credentials"), filepath.Join(root, "frp-credentials")
	for _, dir := range []string{bhCredentials, frpCredentials} {
		if e = os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(dir, "fixture"), []byte("fixture-token"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	v := backhaulRuntimeSpec()
	v.Backhaul.Transport, v.Backhaul.UDP = protocol.BackhaulWSSMux, false
	v.Backhaul.TLS = &protocol.BackhaulTLS{Certificate: m.Generation, Key: m.Generation}
	bhDir, frpDir := filepath.Join(root, "backhaul"), filepath.Join(root, "frp")
	bhID := backhaulIdentity(v, protocol.Digest([]byte("backhaul")))
	bhLayout := backhaulLayout(v, gid)
	bhFiles, e := backhaulInstanceFiles(bhID, v, bhCredentials, bhDir, uid, store)
	if e != nil {
		t.Fatal(e)
	}
	if e = publishNativeInstance(bhDir, int(uid), int(gid), int(gid), bhFiles); e != nil {
		t.Fatal(e)
	}
	d := frpNativeDefinition{
		Server:    &frpServerConfig{BindAddr: "127.0.0.1", BindPort: 9000, ProxyBindAddr: "127.0.0.2", Transport: frpServerTransport{TLS: frpServerTLS{Force: true}}},
		Materials: frpMaterialRefs{Token: "fixture", Certificate: m.Generation, Key: m.Generation},
	}
	conf, refs, e := d.render(frpDir)
	if e != nil {
		t.Fatal(e)
	}
	frpID := nativeInstanceIdentity{Resource: "frp:shared", Spec: protocol.Digest([]byte("fixture")), Binary: protocol.Digest([]byte("frps"))}
	frpLayout := frpLayout(refs, gid)
	frpFiles, e := frpInstanceFiles(frpID, conf, refs, frpCredentials, uid, store)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(frpFiles["tls.crt"], bhFiles["tls.crt"]) || !bytes.Equal(frpFiles["tls.key"], bhFiles["tls.key"]) {
		t.Fatal("engines consumed different certificate generations")
	}
	if e = publishNativeInstance(frpDir, int(uid), int(gid), int(gid), frpFiles); e != nil {
		t.Fatal(e)
	}
	check := func() {
		t.Helper()
		for _, c := range []struct {
			id     nativeInstanceIdentity
			dir    string
			layout nativeFileLayout
		}{
			{bhID, bhDir, bhLayout}, {frpID, frpDir, frpLayout},
		} {
			if marker, e := readNativeInstance(c.id, c.dir, uid, c.layout); e != nil || marker == nil {
				t.Fatal("exact native snapshot not retained", e)
			}
		}
	}
	check()
	cert2, key2, e := certificates.SelfSigned([]string{"localhost", "127.0.0.1"}, 2*time.Hour, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	defer clear(key2)
	next, e := certificates.Publish(context.Background(), store, cert2, key2, nil)
	if e != nil || next.Generation == m.Generation {
		t.Fatal("new generation", e)
	}
	check()
	// New instances cannot silently fallback to either another generation
	// or an engine-local combined file with a matching opaque identifier.
	if e = os.Remove(m.KeyPath); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(bhCredentials, m.Generation), []byte("fixture-alias"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = backhaulInstanceFiles(bhID, v, bhCredentials, bhDir, uid, store); e == nil {
		t.Fatal("missing shared generation silently substituted")
	}
	check()
	for _, c := range []struct {
		id     nativeInstanceIdentity
		dir    string
		layout nativeFileLayout
	}{
		{bhID, bhDir, bhLayout}, {frpID, frpDir, frpLayout},
	} {
		raw, e := os.ReadFile(filepath.Join(c.dir, "owner.json"))
		if e != nil {
			t.Fatal(e)
		}
		if e = beginNativeRemoval(c.dir, raw, uid, c.layout); e != nil {
			t.Fatal(e)
		}
		if e = finishNativeRemoval(c.id, c.dir, uid, c.layout, os.Remove, syncDir); e != nil {
			t.Fatal(e)
		}
	}
	if _, _, _, e = certificates.Load(store, next.Generation, uid); e != nil {
		t.Fatal("consumer removal changed independent generation", e)
	}
}
