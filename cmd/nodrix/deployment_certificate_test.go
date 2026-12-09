package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/AChWorks/nodrix/internal/certificates"
	"github.com/AChWorks/nodrix/internal/engine"
)

func TestLocalCertificateProvisionImportInspect(t *testing.T) {
	root := t.TempDir()
	store := filepath.Join(root, "certificates")
	plan := filepath.Join(root, "plan.json")
	run := func(action string, fields map[string]any) (certificates.Metadata, error) {
		t.Helper()
		var result certificates.Metadata
		raw, e := json.Marshal(fields)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(plan, raw, 0600); e != nil {
			t.Fatal(e)
		}
		var out bytes.Buffer
		e = runLocalLifecycle(context.Background(), []string{"-action", action, "-plan", plan}, &out)
		if e == nil {
			if bytes.Contains(out.Bytes(), []byte("PRIVATE KEY")) {
				t.Fatal("private key exposed")
			}
			if e = json.Unmarshal(out.Bytes(), &result); e != nil {
				t.Fatal(e)
			}
		}
		return result, e
	}
	m, e := run("certificate-provision", map[string]any{"store": store, "method": "self_signed", "names": []string{"localhost", "127.0.0.1"}, "validity": "48h"})
	if e != nil || !m.CurrentlyValid || !certificates.GenerationID(m.Generation) {
		t.Fatal(m, e)
	}
	r, e := run("certificate-inspect", map[string]any{"store": store, "generation": m.Generation})
	if e != nil || r.Generation != m.Generation {
		t.Fatal(r, e)
	}
	// Import the exact existing issuer files into a second selected local
	// account store. The public identity remains the same.
	other := filepath.Join(root, "other-store")
	r, e = run("certificate-provision", map[string]any{"store": other, "method": "import", "certificate": m.CertificatePath, "key": m.KeyPath, "names": []string{"localhost"}})
	if e != nil || r.Generation != m.Generation {
		t.Fatal(r, e)
	}
	if _, e = run("certificate-provision", map[string]any{"store": other, "method": "import", "certificate": m.CertificatePath, "key": m.KeyPath, "names": []string{"wrong.invalid"}}); e == nil {
		t.Fatal("wrong identity import accepted")
	}
	registry, e := agentRegistry(agentConfig{Certificates: store, Backhaul: &nativeServiceConfig{}, FRP: &frpConfig{Server: &nativeServiceConfig{}, Client: &nativeServiceConfig{}}})
	if e != nil {
		t.Fatal(e)
	}
	b := registry["backhaul"].(engine.Backhaul)
	f := registry["frp"].(engine.FRP)
	if b.Certificates != store || f.Server.Certificates != store || f.Client.Certificates != store {
		t.Fatal("not using common local store")
	}
}
