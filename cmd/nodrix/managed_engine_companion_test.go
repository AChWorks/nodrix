package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestManagedCompanionAbsencePreservesExistingEvidence(t *testing.T) {
	for _, mode := range []string{protocol.STLModeWSS, protocol.STLModeQUIC} {
		t.Run(mode, func(t *testing.T) {
			s, ok := selectedSTLCompanion(mode)
			if !ok {
				t.Fatal("selected provider mode missing")
			}
			prefix := t.TempDir()
			if absent, err := s.absent(prefix); err != nil || !absent {
				t.Fatal("empty prefix", absent, err)
			}
			record := filepath.Join(prefix, "lib/simple-tun-link", s.record)
			if err := os.MkdirAll(filepath.Dir(record), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(record, []byte("retained partial native evidence"), 0600); err != nil {
				t.Fatal(err)
			}
			if absent, err := s.absent(prefix); err != nil || absent {
				t.Fatal("partial record treated as missing")
			}
			if err := os.Remove(record); err != nil {
				t.Fatal(err)
			}
			binary := filepath.Join(prefix, "libexec/stl", s.binary)
			if err := os.MkdirAll(filepath.Dir(binary), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(prefix, "other"), binary); err != nil {
				t.Fatal(err)
			}
			if absent, err := s.absent(prefix); err != nil || absent {
				t.Fatal("foreign pathname treated as missing")
			}
		})
	}
	if _, ok := selectedSTLCompanion(protocol.STLModeWireGuard); ok {
		t.Fatal("native WireGuard unnecessarily selects a companion")
	}
}

func TestManagedSTLIPsecCoreInstallUsesSeparateNativePreparation(t *testing.T) {
	for _, mode := range []string{protocol.STLModeIPsecESP, protocol.STLModeIPsecNATT} {
		if got := managedSTLBackends(mode); got != "native" {
			t.Fatal("fresh core install must not attempt unconfirmed IPsec package setup", mode, got)
		}
	}
	if managedSTLBackends(protocol.STLModeWireGuard) != "wireguard" || managedSTLBackends(protocol.STLModeWSS) != "native" || managedSTLBackends(protocol.STLModeQUIC) != "native" {
		t.Fatal("unrelated provider preparation changed")
	}
}

func TestManagedSTLNativeLocalSourcePublication(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dir := filepath.Join(root, "stl")
	source := filepath.Join(root, "mirror-file")
	data := []byte("exact public native fixture bytes")
	if err := os.WriteFile(source, data, 0600); err != nil {
		t.Fatal(err)
	}
	id := artifact.Identity{Bytes: int64(len(data)), SHA256: protocol.Digest(data)}
	src := managedEngineSource{Release: deployment.ReleaseExecutable{Component: "stl-wss", Version: "fixture", OS: runtime.GOOS, Arch: runtime.GOARCH, Identity: id},
		Sources: []deployment.ArtifactSource{{Kind: deployment.LocalSource, Locator: source}}}
	input := engine.STLCompanionInput{Asset: "pinned-helper.tar.gz", SHA256: id.SHA256}
	destination := filepath.Join(dir, input.Asset)
	assert := func(want []byte) {
		t.Helper()
		got, err := os.ReadFile(destination)
		st, e := os.Lstat(destination)
		entries, dirErr := os.ReadDir(dir)
		if err != nil || e != nil || dirErr != nil || !bytes.Equal(got, want) || st.Mode().Perm() != 0600 || len(entries) != 1 {
			t.Fatal("native source bytes/mode or staging cleanup differ", err, e, dirErr, entries)
		}
	}
	bad := src
	bad.Release.Identity.SHA256 = protocol.Digest([]byte("other"))
	if err := stageSTLLocalCompanion(ctx, dir, input, bad); err == nil {
		t.Fatal("different selected source accepted")
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid source changed local directory", err)
	}
	if err := stageSTLLocalCompanion(ctx, dir, input, src); err != nil {
		t.Fatal(err)
	}
	assert(data)
	if err := os.Remove(source); err != nil {
		t.Fatal(err)
	}
	if err := stageSTLLocalCompanion(ctx, dir, input, src); err != nil {
		t.Fatal("exact local reuse required an acquisition", err)
	}
	assert(data)
	// Never overwrite an existing conflicting native source. The provider
	// will reject its identity on the subsequent exact confirmed apply.
	other := []byte("pre-existing other source")
	if err := os.WriteFile(destination, other, 0600); err != nil {
		t.Fatal(err)
	}
	if err := stageSTLLocalCompanion(ctx, dir, input, src); err != nil {
		t.Fatal(err)
	}
	assert(other)
	if err := os.Remove(destination); err != nil {
		t.Fatal(err)
	}
	if err := stageSTLLocalCompanion(ctx, dir, input, src); err == nil {
		t.Fatal("missing source reported staged")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("failed acquisition retained partial input", entries, err)
	}
	op, cancel := context.WithCancel(ctx)
	cancel()
	if err := stageSTLLocalCompanion(op, dir, input, src); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
