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
