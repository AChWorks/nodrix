package main

import (
	"bytes"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPanelPasswordCommandLogin(t *testing.T) {
	dir := t.TempDir()
	before := panelTestConfig(t, dir)
	path := filepath.Join(dir, "panel.json")
	if err := writeNewPanelConfig(path, before); err != nil {
		t.Fatal(err)
	}
	active := openPanelTestClient(t, t.Context(), before, nil, "")
	login := func(p *panelTestClient, owner, password string, status int) {
		t.Helper()
		panelClientAt(t, p.server).post("/login", url.Values{"owner": {owner}, "password": {password}}, status)
	}
	const nextOwner = "replacement-owner"
	nextPassword := panelToken()
	file := filepath.Join(dir, "password")
	run := func() error {
		t.Helper()
		var out bytes.Buffer
		err := panelCommand(t.Context(), []string{"password", "-config", path, "-owner", nextOwner, "-password-file", file}, nil, &out)
		if strings.Contains(out.String(), nextPassword) || strings.Contains(out.String(), "$argon2id$") || err != nil && strings.Contains(err.Error(), nextPassword) {
			t.Fatal("password material echoed")
		}
		return err
	}
	unchanged := func() {
		t.Helper()
		c, err := loadPanelConfig(path)
		if err != nil || c.Owner != before.Owner || c.PasswordHash != before.PasswordHash {
			t.Fatal("failed password command changed access")
		}
	}
	for _, flags := range [][]string{{"-password-file", ""}, {"-password-file="}} {
		for _, verb := range []string{"init", "password"} {
			target := path
			if verb == "init" {
				target = filepath.Join(dir, "unexpected.json")
			}
			args := []string{verb, "-config", target}
			if verb == "init" {
				args = append(args, "-state", filepath.Join(dir, "unused-state"), "-catalog", filepath.Join(dir, "unused-catalog"), "-listen", "127.0.0.1:0")
			}
			var out bytes.Buffer
			err := panelCommand(t.Context(), append(args, flags...), nil, &out)
			if err == nil || !strings.Contains(err.Error(), "omit -password-file") || out.Len() != 0 {
				t.Fatalf("%s with empty file path must fail without generating a password", verb)
			}
			unchanged()
		}
	}
	for _, name := range []string{"unused-state", "unused-catalog", "unexpected.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatal("empty selection created installation state")
		}
	}
	login(active, before.Owner, panelTestPassword, 303)
	if run() == nil {
		t.Fatal("missing password file accepted")
	}
	unchanged()
	if err := os.WriteFile(file, []byte("\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if run() == nil {
		t.Fatal("empty password file accepted")
	}
	unchanged()
	if err := os.WriteFile(file, []byte(nextPassword+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	login(active, before.Owner, panelTestPassword, 303)
	login(active, nextOwner, nextPassword, 401)
	after, err := loadPanelConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if after.State != before.State || after.Catalog != before.Catalog || after.Listen != before.Listen {
		t.Fatal("unrelated panel configuration changed")
	}
	restarted := openPanelTestClient(t, t.Context(), after, nil, "")
	login(restarted, before.Owner, panelTestPassword, 401)
	login(restarted, nextOwner, panelTestPassword, 401)
	login(restarted, nextOwner, nextPassword, 303)
}

func TestPanelCommandOptions(t *testing.T) {
	root := t.TempDir()
	cfg := panelTestConfig(t, root)
	cfg.Listen = "127.0.0.1:0"
	path := filepath.Join(root, "panel.json")
	if err := writeNewPanelConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	original, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	run := func(verb string, args ...string) (string, error) {
		var out bytes.Buffer
		err := panelCommand(t.Context(), append([]string{verb, "-config", path}, args...), nil, &out)
		return out.String(), err
	}
	for _, tc := range []struct{ verb, allowed, wrong, redirect string }{
		{"configure", "catalog", "owner", "password"},
		{"configure", "session-lifetime", "password-file", "password"},
		{"configure", "listen", "initial-ip", "init"},
		{"configure", "trusted-ingress", "state", "init"},
		{"password", "owner", "catalog", "configure"},
		{"password", "password-file", "login-workers", "configure"},
		{"init", "initial-ip", "controller-config", "recovery"},
		{"recovery", "controller-config", "listen", "configure"},
		{"check", "config", "password-file", "password"},
	} {
		help, err := run(tc.verb, "-help")
		if err != nil || !strings.Contains(help, "-"+tc.allowed+" ") || strings.Contains(help, "-"+tc.wrong+" ") {
			t.Errorf("%s help for %s/%s: %v", tc.verb, tc.allowed, tc.wrong, err)
		}
		value := panelToken()
		out, err := run(tc.verb, "--"+tc.wrong+"="+value)
		if err == nil || !strings.Contains(err.Error(), "panel "+tc.redirect) || strings.Contains(out+err.Error(), value) || strings.Contains(out, "saved") {
			t.Fatalf("%s -%s: incorrect rejection", tc.verb, tc.wrong)
		}
	}
	for _, flags := range [][]string{nil, {"-listen", cfg.Listen}, {"-catalog", cfg.Catalog}} {
		out, err := run("configure", flags...)
		if err != nil || !strings.Contains(out, "unchanged") || strings.Contains(out, "saved") {
			t.Fatalf("no-op configure: %v", err)
		}
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(original, after) || !original.ModTime().Equal(after.ModTime()) {
		t.Fatal("unexpected configuration rewrite")
	}
}
