package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestCredentialRecoveryCLIExpiredPredecessor(t *testing.T) {
	ctx := context.Background()
	f := newIdentityFixture(t)
	journal := filepath.Join(f.dir, "journal.db")
	j, e := agent.Open(ctx, journal, "node", "epoch", engine.Registry{})
	if e != nil {
		t.Fatal(e)
	}
	j.Close()
	material := func(name string, until time.Time) (string, string, string) {
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: until.Add(-2 * time.Hour), NotAfter: until, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, e := x509.CreateCertificate(rand.Reader, leaf, leaf, k.Public(), k)
		if e != nil {
			t.Fatal(e)
		}
		key, e := x509.MarshalPKCS8PrivateKey(k)
		if e != nil {
			t.Fatal(e)
		}
		certPath, keyPath := filepath.Join(f.dir, name+".crt"), filepath.Join(f.dir, name+".key")
		f.write(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		f.write(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
		return certPath, keyPath, protocol.Digest(der)
	}
	expired, oldKey, previous := material("expired", time.Now().Add(-time.Hour))
	cert, key, next := material("external", time.Now().Add(time.Hour))
	configPath := filepath.Join(f.dir, "agent.json")
	f.writeJSON(configPath, map[string]any{"journal": journal, "node": "node", "epoch": "epoch", "tls": tlsFiles{CA: f.serverCA, Cert: expired, Key: oldKey}})
	args := []string{"credential", "-config", configPath, "-previous", previous, "-certificate", cert, "-key", key}
	for range 2 {
		var buf bytes.Buffer
		if e = runEnrollmentCommand(ctx, args, &buf, io.Discard); e != nil {
			t.Fatal(e)
		}
		var selection protocol.CredentialRecovery
		if json.NewDecoder(&buf).Decode(&selection) != nil || selection.Node != "node" || selection.Epoch != "epoch" || selection.Next != next || selection.Previous != previous {
			t.Fatal("incorrect selection")
		}
	}
	var pub bytes.Buffer
	if e = runEnrollmentCommand(ctx, []string{"credential", "-config", configPath, "-pem"}, &pub, io.Discard); e != nil {
		t.Fatal(e)
	}
	block, rest := pem.Decode(pub.Bytes())
	if block == nil || block.Type != "CERTIFICATE" || protocol.Digest(block.Bytes) != previous || len(rest) > 0 {
		t.Fatal("staging changed active credential or disclosed private material")
	}
}
