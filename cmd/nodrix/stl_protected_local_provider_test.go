package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestProtectedLocalSTLProviderRetainedSelection(t *testing.T) {
	ctx := context.Background()
	path, c, raw := managedRuntimeFixture(t, "")
	m, _, err := newManagedEngineRuntime(ctx, path, c)
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := protectedLocalSTLProvider(ctx, path, c); err != nil || found {
		t.Fatal("fresh agent unexpectedly selected a provider", found, err)
	}
	if _, err := os.Stat(m.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read-only selection prepared a provider", err)
	}
	binary := filepath.Join(t.TempDir(), "missing-native-executable")
	selection := localEngineSelection{Component: "stl", Selection: engine.NativeArtifactSelection{
		Binary: binary, Digest: protocol.Digest([]byte("retained-native")),
	}, InitialProfile: json.RawMessage(`{"IP":"/usr/sbin/ip"}`)}
	if err := m.retain(ctx, managedEngineProfile{Component: "stl", Selection: &selection}); err != nil {
		t.Fatal(err)
	}
	member := filepath.Join(m.dir, "stl", "profile.json")
	before, err := os.ReadFile(member)
	if err != nil {
		t.Fatal(err)
	}
	_, registry, err := newManagedEngineRuntime(ctx, path, c)
	if err != nil {
		t.Fatal(err)
	}
	s, found, err := protectedLocalSTLProvider(ctx, path, c)
	if err != nil || !found || !reflect.DeepEqual(s, registry["stl"]) ||
		s.Binary != selection.Selection.Binary || s.Digest != selection.Selection.Digest || s.IP != "/usr/sbin/ip" {
		t.Fatal("local provider differs from runtime selection", s, found, err)
	}
	// The three ordinary CLI families must all reach the exact selected
	// provider's artifact check, rather than a missing-config diagnostic.
	// An absent executable cannot trigger discovery, download or install.
	link := "lnk_11111111111111111111111111111111"
	for _, tc := range []struct {
		mode, action string
		extra        []string
	}{
		{"wireguard", "intent", nil},
		{"ipsec", "intent", nil},
		{"carrier", "observe", []string{"-mode", "wss"}},
		{"carrier", "observe", []string{"-mode", "quic"}},
		{"carrier", "observe", []string{"-mode", "masque"}},
	} {
		args := append([]string{"-config", path, "-action", tc.action, "-link", link}, tc.extra...)
		var out bytes.Buffer
		err := runProtectedSTLLocal(ctx, tc.mode, args, &out, io.Discard)
		if err == nil || !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), tc.mode+".local."+tc.action) || out.Len() != 0 {
			t.Fatalf("%s %v: wrong provider selection outcome: %v %q", tc.mode, tc.extra, err, out.String())
		}
	}
	for name, want := range map[string][]byte{path: raw, member: before} {
		after, err := os.ReadFile(name)
		if err != nil || !bytes.Equal(want, after) {
			t.Fatal("local command changed existing identity/configuration", name, err)
		}
	}
	if _, err = os.Stat(c.Journal); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("local provider selection opened the Journal", err)
	}
	var foreign managedEngineProfile
	if err := json.Unmarshal(before, &foreign); err != nil {
		t.Fatal(err)
	}
	foreign.Epoch = "other-epoch"
	bad, err := json.Marshal(foreign)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(member, bad, 0600); err != nil {
		t.Fatal(err)
	}
	if _, found, err := protectedLocalSTLProvider(ctx, path, c); err == nil || found || !strings.Contains(err.Error(), "different local identity or role") {
		t.Fatal("foreign retained profile selected", found, err)
	}
	var out bytes.Buffer
	err = runIPsecLocal(ctx, []string{"-config", path, "-action", "intent", "-link", link}, &out, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "ipsec.local.provider") || out.Len() != 0 {
		t.Fatal("invalid profile did not preserve provider diagnostic", err, out.String())
	}
}

func TestProtectedLocalSTLProviderExplicitAndDisabled(t *testing.T) {
	ctx := context.Background()
	digest := protocol.Digest([]byte("explicit"))
	path, c, _ := managedRuntimeFixture(t, fmt.Sprintf(`,"stl":{"Binary":"/opt/selected/stl","IP":"/usr/sbin/ip","Digest":%q}`, digest))
	m, _, err := newManagedEngineRuntime(ctx, path, c)
	if err != nil {
		t.Fatal(err)
	}
	// A stale retained profile cannot replace an explicit operator choice.
	if err := m.retain(ctx, managedEngineProfile{Component: "stl"}); err != nil {
		t.Fatal(err)
	}
	s, found, err := protectedLocalSTLProvider(ctx, path, c)
	if err != nil || !found || !reflect.DeepEqual(s, *c.STL) {
		t.Fatal("explicit selection changed", s, found, err)
	}
	// Turning off managed provisioning does not implicitly opt into a
	// retained selection. The caller retains the missing-provider outcome.
	c.STL = nil
	c.ManagedEngineProvisioning = false
	if _, found, err := protectedLocalSTLProvider(ctx, path, c); err != nil || found {
		t.Fatal("disabled managed selection unexpectedly loaded", found, err)
	}
}
