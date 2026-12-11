package engine

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func writeBackhaulFixtureTLS(t *testing.T, root string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Backhaul private fixture"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"},
	}
	cert, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string][]byte{"certificate": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), "key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})} {
		if err = os.WriteFile(filepath.Join(root, name), value, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBackhaulTLSMaterialSnapshotLifecycle(t *testing.T) {
	for _, mode := range []string{protocol.BackhaulWSS, protocol.BackhaulWSSMux} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			credentials := filepath.Join(root, "credentials")
			if err := os.Mkdir(credentials, 0700); err != nil {
				t.Fatal(err)
			}
			writeBackhaulFixtureTLS(t, credentials)
			if err := os.WriteFile(filepath.Join(credentials, "fixture"), []byte("local-test-token"), 0600); err != nil {
				t.Fatal(err)
			}
			v := backhaulRuntimeSpec()
			v.Backhaul.Transport, v.Backhaul.UDP = mode, false
			v.Backhaul.TLS = &protocol.BackhaulTLS{Certificate: "certificate", Key: "key"}
			uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
			dir := filepath.Join(root, "owned")
			from := backhaulIdentity(v, protocol.Digest([]byte("old")))
			to := backhaulIdentity(v, protocol.Digest([]byte("new")))
			layout := backhaulLayout(v, gid)
			files, err := backhaulInstanceFiles(from, v, credentials, dir, uid, "")
			if err != nil {
				t.Fatal(err)
			}
			if len(files) != 4 || !strings.Contains(string(files["config.toml"]), filepath.Join(dir, "tls.crt")) || !strings.Contains(string(files["config.toml"]), filepath.Join(dir, "tls.key")) {
				t.Fatal("missing native TLS paths")
			}
			if err = publishNativeInstance(dir, int(uid), int(gid), int(gid), files); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"fixture", "certificate", "key"} {
				if err = os.Remove(filepath.Join(credentials, name)); err != nil {
					t.Fatal(err)
				}
			}
			check := func(identity nativeInstanceIdentity) {
				t.Helper()
				if m, e := readNativeInstance(identity, dir, uid, layout); e != nil || m == nil {
					t.Fatal("snapshot readback failed", e)
				}
			}
			check(from)
			rebind, err := prepareNativeSnapshotRebind(from, to, dir, uid, layout)
			if err != nil {
				t.Fatal(err)
			}
			if err = rebind.commit(dir, uid, layout, syncDir); err != nil {
				t.Fatal(err)
			}
			check(to)
			if err = os.WriteFile(filepath.Join(dir, "tls.key"), []byte("modified"), 0640); err != nil {
				t.Fatal(err)
			}
			if _, err = readNativeInstance(to, dir, uid, layout); !errors.Is(err, ErrForeign) {
				t.Fatal("changed TLS material accepted", err)
			}
			if err = os.WriteFile(filepath.Join(dir, "tls.key"), files["tls.key"], 0640); err != nil {
				t.Fatal(err)
			}
			check(to)
			raw, err := os.ReadFile(filepath.Join(dir, "owner.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err = beginNativeRemoval(dir, raw, uid, layout); err != nil {
				t.Fatal(err)
			}
			if err = os.Remove(filepath.Join(dir, "tls.key")); err != nil {
				t.Fatal(err)
			}
			if r, e := readNativeRemoval(to, dir, uid, layout); e != nil || r == nil {
				t.Fatal("partial deletion lost ownership", e)
			}
			if err = finishNativeRemoval(to, dir, uid, layout, os.Remove, syncDir); err != nil {
				t.Fatal(err)
			}
			if err = checkNativeVisibleAbsence(dir, uid); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Missing material is a definitive failure before native publication;
// it must not force uncertain-effect reconciliation of a nonexistent instance.
func TestBackhaulMissingMaterialIsNoEffect(t *testing.T) {
	root := t.TempDir()
	v := backhaulRuntimeSpec()
	b := Backhaul{Credentials: filepath.Join(root, "absent-credentials"), Digest: protocol.Digest([]byte("test"))}
	dir := filepath.Join(root, "instance")
	err := b.publish(v, dir)
	if !IsNoEffect(err) {
		t.Fatal("missing material not classified as no effect", err)
	}
	if _, err = os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("instance unexpectedly published", err)
	}
}
