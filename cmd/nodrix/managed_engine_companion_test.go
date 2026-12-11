package main

import (
	"os"
	"path/filepath"
	"testing"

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
	if managedSTLBackends(protocol.STLModeWireGuard) != "wireguard" || managedSTLBackends(protocol.STLModeWSS) != "wss" {
		t.Fatal("unrelated provider preparation changed")
	}
}
