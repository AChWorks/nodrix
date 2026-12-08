package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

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

func TestLocalLifecycleReleaseInstallTimeoutFallback(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store := filepath.Join(dir, "store")
	if _, err := deployment.CreateVersionStore(ctx, store); err != nil {
		t.Fatal(err)
	}
	payload := []byte("exact local release")
	id := artifact.Identity{Bytes: int64(len(payload)), SHA256: protocol.Digest(payload)}
	source := filepath.Join(dir, "binary")
	if err := os.WriteFile(source, payload, 0700); err != nil {
		t.Fatal(err)
	}
	metadata := filepath.Join(dir, "metadata.json")
	raw := fmt.Sprintf(`{"tag_name":"tag","draft":false,"prerelease":false,"assets":[{"name":"asset","state":"uploaded","size":%d,"digest":"sha256:%s"}]}`, id.Bytes, id.SHA256)
	if err := os.WriteFile(metadata, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	stalled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
			w.WriteHeader(http.StatusGatewayTimeout)
		}
	}))
	defer stalled.Close()
	plan := filepath.Join(dir, "plan.json")
	data, err := json.Marshal(map[string]any{"store": store, "source_timeout": "50ms", "release_install": deployment.ReleaseInstallPlan{
		Request: deployment.ReleaseRequest{Component: "nodrix", Version: "tag", OS: "linux", Arch: "amd64", Asset: "asset"}, Channel: "stable",
		MetadataSources: []deployment.ArtifactSource{{Kind: deployment.OfficialSource, Locator: stalled.URL}, {Kind: deployment.LocalSource, Locator: metadata}},
		Sources:         []deployment.ReleaseAssetSource{{ArtifactSource: deployment.ArtifactSource{Kind: deployment.LocalSource, Locator: source}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(plan, data, 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err = runLocalLifecycle(ctx, []string{"-plan", plan, "-action", "release-install"}, &out); err != nil {
		t.Fatal(out.String(), err)
	}
	var result deployment.ReleaseInstallResult
	if err = json.Unmarshal(out.Bytes(), &result); err != nil || result.Acquisition == nil || !result.Acquisition.Installed.Durable ||
		result.Acquisition.Installed.Identity != id || len(result.MetadataAttempts) != 2 || result.MetadataAttempts[0].State != "failed" ||
		result.MetadataAttempts[1].State != "resolved_metadata" {
		t.Fatal(out.String(), err)
	}
}

func TestLocalLifecycleDiscoversReleaseWithoutStore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	plan := filepath.Join(dir, "plan.json")
	metadata := filepath.Join(dir, "metadata.json")
	if err := os.WriteFile(metadata, []byte(`{"tag_name":"new-provider-release","draft":false,"prerelease":false,"assets":[{"name":"new-linux-amd64.tar.gz","state":"uploaded","size":7}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	p := localLifecyclePlan{Metadata: &deployment.ArtifactSource{Kind: deployment.LocalSource, Locator: metadata}}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(plan, raw, 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err = runLocalLifecycle(ctx, []string{"-plan", plan, "-action", "release-discover"}, &out); err != nil {
		t.Fatal(out.String(), err)
	}
	var got deployment.ReleaseInventory
	if err = json.Unmarshal(out.Bytes(), &got); err != nil || got.Version != "new-provider-release" || got.Channel != "stable" || len(got.Assets) != 1 || got.Assets[0].Identity != nil {
		t.Fatal(out.String(), err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatal("read-only discovery created files", entries, err)
	}
}

func TestLocalLifecycleArchiveAcquisitionReceipt(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store := filepath.Join(dir, "store")
	if _, err := deployment.CreateVersionStore(ctx, store); err != nil {
		t.Fatal(err)
	}
	payload := []byte("fixture native executable")
	var raw bytes.Buffer
	gz := gzip.NewWriter(&raw)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "release/native", Mode: 0755, Size: int64(len(payload))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "native.tar.gz")
	if err := os.WriteFile(archive, raw.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	plan := filepath.Join(dir, "plan")
	p := localLifecyclePlan{Store: store, Release: &deployment.ReleaseExecutable{Component: "native", Version: "future-tag", OS: "linux", Arch: "amd64", Identity: artifact.Identity{Bytes: int64(raw.Len()), SHA256: protocol.Digest(raw.Bytes())}},
		Sources:        []deployment.ArtifactSource{{Kind: deployment.LocalSource, Locator: archive}},
		ArchiveMembers: []deployment.ArchiveMemberSelection{{Name: "release/native"}}}
	run := func() (deployment.ReleaseArchiveResult, error) {
		t.Helper()
		data, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(plan, data, 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		runErr := runLocalLifecycle(ctx, []string{"-plan", plan, "-action", "release-archive-acquire"}, &out)
		var got deployment.ReleaseArchiveResult
		if err = json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatal(out.String(), err)
		}
		return got, runErr
	}
	got, err := run()
	if err != nil || len(got.Members) != 1 || got.Members[0].Identity.SHA256 != protocol.Digest(payload) || got.Members[0].Installed == nil || !got.Members[0].Installed.Durable {
		t.Fatal(got, err)
	}
	p.ArchiveMembers = append(p.ArchiveMembers, deployment.ArchiveMemberSelection{Name: "absent"})
	got, err = run()
	if err == nil || len(got.Members) != 0 || len(got.Attempts) != 1 || got.Attempts[0].State != "verified_bytes" {
		t.Fatal(got, err)
	}
}
