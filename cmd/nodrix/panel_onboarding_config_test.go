package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The local installer can select the same onboarding paths as the panel
// configuration without hand-editing JSON or changing owner/SSH authority.
func TestPanelOnboardingConfigurationCommands(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "panel.json")
	password := filepath.Join(dir, "password")
	if err := os.WriteFile(password, []byte("disposable test password\n"), 0600); err != nil {
		t.Fatal(err)
	}
	catalog := filepath.Join(dir, "bundles")
	profiles := filepath.Join(dir, "profiles")
	key := filepath.Join(dir, "ssh-key")
	run := func(args ...string) error {
		return panelCommand(ctx, append([]string{args[0], "-config", path}, args[1:]...), bytes.NewReader(nil), io.Discard)
	}
	if err := run("init", "-state", filepath.Join(dir, "state"), "-catalog", filepath.Join(dir, "backups"), "-listen", "127.0.0.1:0", "-password-file", password, "-ssh-onboarding-catalog", catalog, "-ssh-onboarding-profiles", profiles, "-ssh-credential-key", key, "-agent-mirror-url", "https://mirror.example/nodrix"); err != nil {
		t.Fatal(err)
	}
	p, err := loadPanelConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if p.SSHOnboardingCatalog != catalog || p.SSHOnboardingProfiles != profiles || p.SSHCredentialKey != key || p.AgentMirrorURL != "https://mirror.example/nodrix" {
		t.Fatal("init did not persist exact onboarding selection")
	}
	changed := filepath.Join(dir, "new-profiles")
	if err := run("configure", "-ssh-onboarding-profiles", changed); err != nil {
		t.Fatal(err)
	}
	want := p
	want.SSHOnboardingProfiles = changed
	got, err := loadPanelConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(want, got) {
		t.Fatal("configure changed unrelated settings or did not apply the selection")
	}
	previous, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"-ssh-onboarding-catalog", "-ssh-onboarding-profiles", "-ssh-credential-key"} {
		if err := run("configure", flag, "relative"); err == nil {
			t.Fatalf("accepted relative path for %s", flag)
		}
		raw, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(raw, previous) {
			t.Fatalf("invalid selection modified config: %v", err)
		}
	}
	if err := run("configure", "-agent-mirror-url", "http://mirror.example"); err == nil {
		t.Fatal("accepted non-HTTPS release source")
	}
	raw, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, previous) {
		t.Fatal("invalid mirror selection modified configuration", err)
	}
	if err := run("configure", "-ssh-credential-key", "", "-agent-mirror-url", ""); err != nil {
		t.Fatal(err)
	}
	want.SSHCredentialKey = ""
	want.AgentMirrorURL = ""
	got, err = loadPanelConfig(path)
	if err != nil || !reflect.DeepEqual(want, got) {
		t.Fatalf("explicit removal of saved-key selection changed other settings: %v", err)
	}
	// A configuration selection never creates credential material or admits
	// an SSH operation. Provisioning retains its native separate contract.
	for _, selected := range []string{catalog, profiles, changed, key} {
		if _, err := os.Lstat(selected); !os.IsNotExist(err) {
			t.Fatalf("unexpected provisioning of selected path: %s: %v", selected, err)
		}
	}
}
