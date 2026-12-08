package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/alexedwards/argon2id"
)

func TestAccessPrivatePreparation(t *testing.T) {
	root := t.TempDir()
	selection := filepath.Join(root, "selection.json")
	if err := os.WriteFile(selection, []byte(`{"id":"fixture-client","grants":[{"operation":"nodes","node":"*","resource":"*"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(root, "issued")
	var out, stderr bytes.Buffer
	args := []string{"-selection", selection, "-output", dest, "issue"}
	if err := runAccessCommand(context.Background(), args, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	token, err := os.ReadFile(filepath.Join(dest, "token"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dest, "change.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v controller.AccessChange
	if err = json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	secret := strings.TrimSpace(string(token))
	if secret == "" || v.CredentialSHA256 != protocol.Digest([]byte(secret)) || bytes.Contains(raw, []byte(secret)) || bytes.Contains(out.Bytes(), []byte(secret)) || bytes.Contains(stderr.Bytes(), []byte(secret)) {
		t.Fatal("invalid secret separation")
	}
	for _, p := range []string{dest, filepath.Join(dest, "token"), filepath.Join(dest, "change.json")} {
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm()&0077 != 0 {
			t.Fatal("not private", p, err)
		}
	}
	if err = runAccessCommand(context.Background(), args, &out, &stderr); err == nil {
		t.Fatal("overwrote retained change")
	}
	again, err := os.ReadFile(filepath.Join(dest, "change.json"))
	if err != nil || !bytes.Equal(again, raw) {
		t.Fatal("changed retained request")
	}
	edit := filepath.Join(root, "edit.json")
	b, _ := json.Marshal(controller.AccessChange{ID: v.ID, ExpectedRevision: v.Revision, Grants: []controller.AccessGrant{}})
	if err = os.WriteFile(edit, b, 0600); err != nil {
		t.Fatal(err)
	}
	edited, err := prepareAccessRequest(context.Background(), "edit", edit, filepath.Join(root, "edited"))
	if err != nil || edited.Credential != "" || edited.Revision == v.Revision {
		t.Fatal("grant edit replaced credential or identity", err)
	}
}

func TestHumanAccessPrivatePreparation(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	passwordPath := filepath.Join(root, "password")
	password := "synthetic-only-human-preparation"
	if e := os.WriteFile(passwordPath, []byte(password+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	selection := filepath.Join(root, "account.json")
	selected := humanAccountSelection{HumanAccountChange: controller.HumanAccountChange{HumanAccount: controller.HumanAccount{ID: "fixture-human", Enabled: true, Grants: []controller.AccessGrant{}}}, PasswordFile: passwordPath}
	write := func(path string, v any) {
		t.Helper()
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write(selection, selected)
	dest := filepath.Join(root, "account")
	var stdout, stderr bytes.Buffer
	if e := runAccessCommand(ctx, []string{"-selection", selection, "-output", dest, "human-account"}, &stdout, &stderr); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(filepath.Join(dest, "change.json"))
	if e != nil {
		t.Fatal(e)
	}
	var change controller.HumanAccountAdminChange
	if e = json.Unmarshal(raw, &change); e != nil {
		t.Fatal(e)
	}
	if change.ID != selected.ID || change.Revision == "" || change.Grants == nil {
		t.Fatal("prepared account identity")
	}
	match, e := argon2id.ComparePasswordAndHash(password, change.PreparedPasswordHash)
	if e != nil || !match {
		t.Fatal("prepared password hash")
	}
	for _, b := range [][]byte{raw, stdout.Bytes(), stderr.Bytes()} {
		if bytes.Contains(b, []byte(password)) || bytes.Contains(b, []byte(passwordPath)) {
			t.Fatal("password input leaked")
		}
	}
	if bytes.Contains(stdout.Bytes(), []byte(change.PreparedPasswordHash)) {
		t.Fatal("hash in stdout")
	}
	if e = runAccessCommand(ctx, []string{"-selection", selection, "-output", dest, "human-account"}, &stdout, &stderr); e == nil {
		t.Fatal("overwrote retained account change")
	}
	again, e := os.ReadFile(filepath.Join(dest, "change.json"))
	if e != nil || !bytes.Equal(raw, again) {
		t.Fatal("exact document changed")
	}
	selected.ExpectedRevision = change.Revision
	selected.PasswordFile = ""
	write(selection, selected)
	edit, e := prepareAccessRequest(ctx, "human-account", selection, filepath.Join(root, "account-edit"))
	if e != nil || edit.Revision == change.Revision || edit.Credential != "" {
		t.Fatal("account edit preparation", e)
	}
	edited, e := os.ReadFile(edit.Change)
	if e != nil {
		t.Fatal(e)
	}
	var ec controller.HumanAccountAdminChange
	if e = json.Unmarshal(edited, &ec); e != nil || ec.PreparedPasswordHash != "" || ec.ExpectedRevision != change.Revision {
		t.Fatal("password unexpectedly replaced")
	}
	connection := filepath.Join(root, "connection.json")
	v := controller.LinkedConnectionChange{ID: "fixture-link", Account: change.ID, Channel: "mcp"}
	write(connection, v)
	issued, e := prepareAccessRequest(ctx, "human-connection-issue", connection, filepath.Join(root, "connection"))
	if e != nil {
		t.Fatal(e)
	}
	secret, e := os.ReadFile(issued.Credential)
	if e != nil {
		t.Fatal(e)
	}
	prepared, e := os.ReadFile(issued.Change)
	if e != nil {
		t.Fatal(e)
	}
	var linked controller.LinkedConnectionChange
	if e = json.Unmarshal(prepared, &linked); e != nil || linked.CredentialSHA256 != protocol.Digest([]byte(strings.TrimSpace(string(secret)))) {
		t.Fatal("connection private preparation")
	}
	if bytes.Contains(prepared, bytes.TrimSpace(secret)) {
		t.Fatal("credential in change document")
	}
	v.ExpectedRevision = linked.Revision
	write(connection, v)
	revoke, e := prepareAccessRequest(ctx, "human-connection-revoke", connection, filepath.Join(root, "connection-revoke"))
	if e != nil || revoke.Credential != "" {
		t.Fatal("revocation prepared incorrectly", e)
	}
	for _, path := range []string{dest, filepath.Join(dest, "change.json"), issued.Change, issued.Credential, revoke.Change} {
		st, e := os.Stat(path)
		if e != nil || st.Mode().Perm()&0077 != 0 {
			t.Fatal("private output expected", path)
		}
	}
}
