package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestLocalEnrollmentPreparationUsesExactAgentMaterial(t *testing.T) {
	f := newInstallFixture(t)
	m := recoveryRuntimeMaterial(t, f.dir, "fixture-epoch", "unused-fixture-dsn")
	installRecoveryRuntimeMaterial(t, f.dir, m)
	join := filepath.Join(f.dir, "join")
	secret := "fixture-enrollment-only-private-secret-0123456789"
	f.write(join, []byte(" \n\t"+secret+"\r\n "), 0600)
	var c map[string]any
	if err := json.Unmarshal(f.rawConfig, &c); err != nil {
		t.Fatal(err)
	}
	c["tls"] = map[string]string{
		"cert": filepath.Join(f.dir, "cert.pem"), "key": filepath.Join(f.dir, "key.pem"),
		"ca": filepath.Join(f.dir, "ca.pem"),
	}
	c["join_file"] = join
	// No running Controller, selected store, journal or Controller URL
	// is required to prepare the ordinary offline registration.
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	f.write(f.config, raw, 0600)
	expiry := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	p := localLifecyclePlan{
		Binding:               &deployment.SystemdBinding{Role: deployment.AgentRole, Config: f.config, UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())},
		RegistrationExpiresAt: expiry,
	}
	plan := filepath.Join(f.dir, "enrollment.json")
	run := func(p localLifecyclePlan) (protocol.NodeRegistration, error) {
		t.Helper()
		input, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		f.write(plan, input, 0600)
		var out bytes.Buffer
		err = runLocalLifecycle(context.Background(), []string{"-plan", plan, "-action", "enrollment-prepare"}, &out)
		if bytes.Contains(out.Bytes(), []byte(secret)) || bytes.Contains(out.Bytes(), []byte("PRIVATE KEY")) ||
			bytes.Contains(out.Bytes(), []byte(f.dir)) || bytes.Contains(out.Bytes(), []byte("unused-fixture-dsn")) {
			t.Fatal("private enrollment material exposed")
		}
		if err != nil {
			if out.Len() != 0 {
				t.Fatal("failed preparation emitted a registration")
			}
			return protocol.NodeRegistration{}, err
		}
		var got protocol.NodeRegistration
		if err = json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		expectedFields := 4
		if p.RegistrationExpiresAt == "" {
			expectedFields = 3
		}
		if err = json.Unmarshal(out.Bytes(), &fields); err != nil || len(fields) != expectedFields {
			t.Fatal("unexpected registration output fields", err)
		}
		return got, nil
	}
	cert, _ := pem.Decode(m.Certificate)
	want := protocol.NodeRegistration{Node: "fixture-node", CertificateSHA256: protocol.Digest(cert.Bytes),
		JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: expiry}
	got, err := run(p)
	if err != nil || got != want {
		t.Fatal("wrong exact registration", err)
	}
	again, err := run(p)
	if err != nil || again != want {
		t.Fatal("preparation not repeatable", err)
	}
	// Composed installation and enrollment may bind the same exact
	// independently selected configuration without requiring it for
	// the existing offline/manual path.
	bound := p
	bound.ExpectedConfiguration = installIdentity(raw)
	if v, err := run(bound); err != nil || v != want {
		t.Fatal("exact configuration enrollment binding", err)
	}
	bound.RegistrationEpoch = "fixture-epoch"
	if v, err := run(bound); err != nil || v != want {
		t.Fatal("selected epoch enrollment binding", err)
	}
	bound.RegistrationEpoch = "different-epoch"
	if _, err := run(bound); err == nil {
		t.Fatal("different Controller epoch admitted")
	}
	bound.RegistrationEpoch = ""
	bound.ExpectedConfiguration = installIdentity([]byte("changed configuration"))
	if _, err := run(bound); err == nil {
		t.Fatal("different configuration admitted for registration")
	}
	// Ordinary export uses the same exact consumer without a plan.
	var exported bytes.Buffer
	if err := runEnrollmentCommand(context.Background(), []string{"export", "-config", f.config, "-epoch", "fixture-epoch"}, &exported, &exported); err != nil {
		t.Fatal("ordinary registration export", err)
	}
	var document protocol.NodeRegistration
	expected := want
	expected.ExpiresAt = ""
	if err := json.Unmarshal(exported.Bytes(), &document); err != nil || document != expected ||
		bytes.Contains(exported.Bytes(), []byte(secret)) || bytes.Contains(exported.Bytes(), []byte("PRIVATE KEY")) ||
		bytes.Contains(exported.Bytes(), []byte(f.dir)) || bytes.Contains(exported.Bytes(), []byte("expires_at")) {
		t.Fatal("export differs from exact non-secret document", err)
	}
	exported.Reset()
	if err := runEnrollmentCommand(context.Background(), []string{"export", "-config", f.config, "-expires-at", expiry}, &exported, &exported); err != nil {
		t.Fatal("finite ordinary registration export", err)
	}
	if err := json.Unmarshal(exported.Bytes(), &document); err != nil || document != want {
		t.Fatal("finite export differs", err)
	}
	// Expiration authority remains with the actual Controller; only
	// syntax is checked on the disconnected Agent's local clock.
	past := p
	past.RegistrationExpiresAt = "2000-01-01T00:00:00Z"
	if _, err = run(past); err != nil {
		t.Fatal("new local clock gate", err)
	}
	selected := p
	selected.RegistrationExpiresAt = ""
	expected = want
	expected.ExpiresAt = ""
	if v, err := run(selected); err != nil || v != expected {
		t.Fatal("no-expiry registration differs", err)
	}
	for _, expiry := range []string{"invalid", "infinity", "never", " "} {
		bad := p
		bad.RegistrationExpiresAt = expiry
		if _, err = run(bad); err == nil {
			t.Fatal("invalid expiration accepted")
		}
	}
	wrongRole := p
	b := *wrongRole.Binding
	b.Role = deployment.ControllerRole
	wrongRole.Binding = &b
	if _, err = run(wrongRole); err == nil {
		t.Fatal("non-Agent registration accepted")
	}
	// Reject only the existing Controller credential condition.
	f.write(join, []byte("short"), 0600)
	if _, err = run(p); err == nil {
		t.Fatal("credential rejected by existing Controller would be prepared")
	}
	if err = os.Remove(join); err != nil {
		t.Fatal(err)
	}
	if _, err = run(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing credential not diagnosed", err)
	}
	f.write(join, []byte(secret), 0600)
	f.write(filepath.Join(f.dir, "key.pem"), []byte("invalid private key fixture"), 0600)
	if _, err = run(p); err == nil {
		t.Fatal("unusable configured TLS pair accepted")
	}
	after, err := os.ReadFile(f.config)
	if err != nil || !bytes.Equal(after, raw) {
		t.Fatal("configuration modified", err)
	}
	f.absent(f.input.Store, f.fragment, f.reloadLog, filepath.Join(f.dir, "journal"), filepath.Join(f.dir, "agent.sock"))
}
