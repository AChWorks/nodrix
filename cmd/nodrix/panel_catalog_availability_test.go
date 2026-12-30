package main

import (
	"bytes"
	"context"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestPanelRecoveryCatalogStartup(t *testing.T) {
	root := t.TempDir()
	c := panelTestConfig(t, root)
	c.Listen = "127.0.0.1:0"
	path := filepath.Join(root, "panel.json")
	if err := writeNewPanelConfig(path, c); err != nil {
		t.Fatal(err)
	}
	// Bind a real ephemeral listener but stop before serving requests.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	command := func(action string, args ...string) error {
		return panelCommand(ctx, append([]string{action, "-config", path}, args...), nil, io.Discard)
	}
	if err := os.Rename(c.Catalog, c.Catalog+".offline"); err != nil {
		t.Fatal(err)
	}
	if err := command("recovery"); err != nil {
		t.Fatalf("missing catalog blocked recovery: %v", err)
	}
	if err := command("check"); err == nil {
		t.Fatal("explicit check missed unavailable catalog")
	}
	if err := command("configure", "-session-lifetime", "3h"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"relative", path, c.Catalog} {
		if err := command("configure", "-catalog", bad); err == nil {
			t.Fatal("accepted invalid replacement", bad)
		}
	}
	if _, err := os.Stat(c.Catalog); !os.IsNotExist(err) {
		t.Fatal("created missing catalog")
	}
	saved, err := loadPanelConfig(path)
	if err != nil || saved.Catalog != c.Catalog || saved.SessionLifetime != "3h" {
		t.Fatal("unexpected config after unrelated or rejected edit", err)
	}
	if os.Geteuid() != 0 {
		if err := os.Chmod(c.Catalog+".offline", 0100); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(c.Catalog+".offline", 0700) })
		if err := command("configure", "-catalog", c.Catalog+".offline"); err == nil {
			t.Fatal("accepted inaccessible replacement")
		}
		if err := os.Chmod(c.Catalog+".offline", 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := command("configure", "-catalog", c.Catalog+".offline"); err != nil {
		t.Fatal(err)
	}
	saved, err = loadPanelConfig(path)
	if err != nil || saved.Catalog != c.Catalog+".offline" || saved.State != c.State || saved.PasswordHash != c.PasswordHash {
		t.Fatal("catalog replacement or protected state mismatch", err)
	}
	if err := command("check"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(c.State, 0755); err != nil {
		t.Fatal(err)
	}
	if err := command("recovery"); err == nil {
		t.Fatal("recovery accepted non-private state")
	}
}

func TestPanelUnavailableCatalogImport(t *testing.T) {
	for _, mode := range []string{"controller", "recovery"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			c := panelTestConfig(t, root)
			archive := writeReconciliationFixture(t, root, recoveryRuntimeMaterial(t, root, "reconciliation-fixture", "synthetic-private-connection"))
			data, err := os.ReadFile(archive)
			if err != nil {
				t.Fatal(err)
			}
			id := strings.Repeat("a", 32)
			dir := filepath.Join(c.Catalog, "backup-"+id)
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "backup.zip"), data, 0600); err != nil {
				t.Fatal(err)
			}
			saved := c.Catalog + ".offline"
			if err := os.Rename(c.Catalog, saved); err != nil {
				t.Fatal(err)
			}
			var manager *backupManager
			alternate := t.TempDir()
			if mode == "controller" {
				manager = &backupManager{current: backupGeneration{schedules: []controller.BackupSchedule{{ID: "alternate", Catalog: alternate, Paused: true}}}}
			}
			p := openPanelTestClient(t, t.Context(), c, manager, "")
			p.login()
			checkUnavailable := func() {
				t.Helper()
				for _, lang := range []string{"en", "fa"} {
					raw := p.get("/restore?lang="+lang, 200)
					requirePanelText(t, raw, panelText(lang, "bk_unavailable"))
					requirePanelText(t, raw, `action="/restore/import"`)
					requirePanelText(t, p.get("/backups?lang="+lang, 422), panelText(lang, "bk_unavailable"))
				}
				p.post("/restore/catalog", url.Values{"backup_id": {id}, "catalog": {protocol.Digest([]byte(c.Catalog))}}, 422)
				_, loc := p.upload([]string{archive}, "ordinary", 303)
				imported, err := os.ReadFile(filepath.Join(c.State, "restore-"+strings.TrimPrefix(loc, "/restore/"), "archive.zip"))
				if err != nil || !bytes.Equal(data, imported) {
					t.Fatal("independent import failed", err)
				}
			}
			checkUnavailable()
			if _, err := os.Stat(c.Catalog); !os.IsNotExist(err) {
				t.Fatal("missing catalog recreated")
			}
			if manager != nil {
				requirePanelText(t, p.get("/backups?lang=en&catalog="+protocol.Digest([]byte(alternate)), 200), panelText("en", "no_backups"))
			}
			if err := os.Rename(saved, c.Catalog); err != nil {
				t.Fatal(err)
			}
			if os.Geteuid() != 0 {
				if err := os.Chmod(c.Catalog, 0100); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.Chmod(c.Catalog, 0700) })
				checkUnavailable()
				if err := os.Chmod(c.Catalog, 0700); err != nil {
					t.Fatal(err)
				}
			}
			requirePanelText(t, p.get("/restore", 200), `action="/restore/catalog"`)
			if got := p.get("/backups/"+id+"/download", 200); !bytes.Equal(got, data) {
				t.Fatal("catalog did not recover on reload")
			}
			p.post("/restore/catalog", url.Values{"backup_id": {id}, "catalog": {protocol.Digest([]byte(c.Catalog))}}, 303)
		})
	}
}
