package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestLocalLifecycleReusesVerifiedArtifact(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	plan := filepath.Join(dir, "plan.json")
	source := filepath.Join(dir, "selected")
	data := []byte("independently verified fixture")
	if err := os.WriteFile(source, data, 0700); err != nil {
		t.Fatal(err)
	}
	p := localLifecyclePlan{
		Store:    filepath.Join(dir, "store"),
		Source:   source,
		Artifact: artifact.Identity{Bytes: int64(len(data)), SHA256: protocol.Digest(data)},
	}
	run := func(action string) ([]byte, error) {
		t.Helper()
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(plan, raw, 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err = runLocalLifecycle(ctx, []string{"-plan", plan, "-action", action}, &out)
		return out.Bytes(), err
	}
	for _, action := range []string{"store-init", "store-init", "artifact-observe", "artifact-adopt"} {
		if out, err := run(action); err != nil || !json.Valid(out) {
			t.Fatalf("%s: %s: %v", action, out, err)
		}
	}
	if err := os.Remove(source); err != nil {
		t.Fatal(err)
	}
	if out, err := run("artifact-adopt"); err != nil || !json.Valid(out) {
		t.Fatalf("reuse with missing original source: %s: %v", out, err)
	}
	p.Release = &deployment.ReleaseExecutable{Component: "nodrix", Version: "fixture", OS: "linux", Arch: "amd64", Identity: p.Artifact}
	p.Sources = []deployment.ArtifactSource{{Kind: deployment.LocalSource, Locator: source}}
	if out, err := run("release-acquire"); err != nil || !json.Valid(out) {
		t.Fatalf("release reuse: %s: %v", out, err)
	}
	p.Artifact.SHA256 = protocol.Digest([]byte("different"))
	if _, err := run("artifact-adopt"); err == nil {
		t.Fatal("missing unverified version was accepted")
	}
	if _, err := run("unit-remove"); err == nil {
		t.Fatal("unit operation without selection was accepted")
	}
	if err := os.WriteFile(plan, []byte(`{"store":"/tmp/ignored","arbitrary_command":"not supported"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runLocalLifecycle(ctx, []string{"-plan", plan, "-action", "store-init"}, &bytes.Buffer{}); err == nil {
		t.Fatal("unknown plan field was accepted")
	}
}
