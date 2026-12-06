package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"
)

// Uses dedicated independently selected empty source and destination
// databases in the private native fixture. Native dump/restore, not a fake
// repository, proves persistence and key recovery across Controller opens.
func TestNativeSSHCredentialLifecycle(t *testing.T) {
	source, dest := os.Getenv("NODRIX_TEST_SSH_SOURCE_DSN"), os.Getenv("NODRIX_TEST_SSH_RESTORE_DSN")
	if source == "" || dest == "" {
		t.Skip("requires private SSH credential PostgreSQL fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for i, dsn := range []string{source, dest} {
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil || cfg.Database != []string{"nodrix_stage_b_test_ssh_source", "nodrix_stage_b_test_ssh_restore"}[i] ||
			!filepath.IsAbs(cfg.Host) || cfg.Password != "" {
			t.Fatal("select dedicated private empty socket fixture databases")
		}
		conn, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			t.Fatal("fixture database unavailable")
		}
		var count int
		err = conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count)
		conn.Close(ctx)
		if err != nil || count != 0 {
			t.Fatal("fixture database not empty")
		}
	}
	keyPath := filepath.Join(t.TempDir(), "key")
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	key, err := deployment.LoadSSHCredentialKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	wrongPath := filepath.Join(t.TempDir(), "wrong-key")
	if err = os.WriteFile(wrongPath, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	wrong, err := deployment.LoadSSHCredentialKey(wrongPath)
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	peer := deployment.SSHPeer{Address: "127.0.0.1:22", User: "fixture", HostKeySHA256: ssh.FingerprintSHA256(signer.PublicKey())}
	auth, err := deployment.SSHPassword("fixture-secret-pg-dump")
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, source, "ssh-fixture")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if s != nil {
			s.Close()
		}
	}()
	record, err := s.SaveSSHCredential(ctx, key, "fixture", "", peer, auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.SaveSSHCredential(ctx, key, "fixture", "", peer, auth); !errors.Is(err, ErrConflict) {
		t.Fatal("create collision", err)
	}
	inspect, err := s.InspectSSHCredential(ctx, "fixture")
	if err != nil || inspect != record {
		t.Fatal("metadata not exact", err)
	}
	var sealed []byte
	if err = s.db.QueryRow(ctx, "SELECT sealed FROM ssh_bootstrap_credentials WHERE id=$1", "fixture").Scan(&sealed); err != nil || bytes.Contains(sealed, []byte("fixture-secret-pg-dump")) {
		t.Fatal("sealed persistence", err)
	}
	if _, err = s.LoadSSHCredential(ctx, wrong, record); err == nil || diagnostic.Describe(err).Class != "integrity" {
		t.Fatal("wrong key accepted", err)
	}
	stale := record
	stale.Peer.User = "other"
	if _, err = s.LoadSSHCredential(ctx, key, stale); !errors.Is(err, ErrConflict) {
		t.Fatal("changed target accepted", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	keyAuth, err := deployment.SSHPrivateKey(pem.EncodeToMemory(block), nil)
	if err != nil {
		t.Fatal(err)
	}
	// Concurrent replacements from the same observed revision admit only one.
	type result struct {
		v   SSHCredentialSelection
		err error
	}
	ch := make(chan result, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, e := s.SaveSSHCredential(ctx, key, "fixture", record.Revision, peer, keyAuth)
			ch <- result{v, e}
		}()
	}
	wg.Wait()
	close(ch)
	var current SSHCredentialSelection
	wins, conflicts := 0, 0
	for result := range ch {
		if result.err == nil {
			wins++
			current = result.v
		} else if errors.Is(result.err, ErrConflict) {
			conflicts++
		} else {
			t.Fatal(result.err)
		}
	}
	if wins != 1 || conflicts != 1 || current == record {
		t.Fatal("replacement race")
	}
	if _, err = s.LoadSSHCredential(ctx, key, record); !errors.Is(err, ErrConflict) {
		t.Fatal("stale revision admitted", err)
	}
	if err = s.DeleteSSHCredential(ctx, record); !errors.Is(err, ErrConflict) {
		t.Fatal("stale deletion admitted", err)
	}
	// Database-only tampering of peer metadata must not rebind cleartext,
	// even if a later caller observes that altered metadata.
	if _, err = s.db.Exec(ctx, "UPDATE ssh_bootstrap_credentials SET account='wrong' WHERE id='fixture'"); err != nil {
		t.Fatal(err)
	}
	changed, err := s.InspectSSHCredential(ctx, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.LoadSSHCredential(ctx, key, changed); err == nil || diagnostic.Describe(err).Class != "integrity" {
		t.Fatal("metadata substitution accepted", err)
	}
	if _, err = s.db.Exec(ctx, "UPDATE ssh_bootstrap_credentials SET account=$1 WHERE id='fixture'", peer.User); err != nil {
		t.Fatal(err)
	}
	// Preserve an independent password credential as well as the key.
	passwordRecord, err := s.SaveSSHCredential(ctx, key, "password", "", peer, auth)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = nil
	reopened, err := deployment.LoadSSHCredentialKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, source, "ssh-fixture")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []SSHCredentialSelection{current, passwordRecord} {
		login, e := s.LoadSSHCredential(ctx, reopened, v)
		if e != nil || login.Peer() != peer {
			t.Fatal("reopen", e)
		}
		copy := login.Peer()
		copy.User = "other-account"
		if login.Peer() != peer || copy == peer {
			t.Fatal("saved login metadata changed")
		}
		data, e := json.Marshal(login)
		if e != nil || string(data) != "{}" {
			t.Fatal("secret serialized")
		}
	}
	// Native PostgreSQL dump/restore uses exactly the ordinary data model;
	// the separate encryption key is not a database member. No password
	// is used in this dedicated socket fixture.
	dir := t.TempDir()
	dump := filepath.Join(dir, "fixture.dump")
	commands := [][]string{{"pg_dump", "--format=custom", "--file", dump, "--dbname", source}, {"pg_restore", "--exit-on-error", "--single-transaction", "--dbname", dest, dump}}
	for _, argv := range commands {
		if e := exec.CommandContext(ctx, argv[0], argv[1:]...).Run(); e != nil {
			t.Fatal("native dump/restore failed", argv[0], e)
		}
	}
	plain, err := exec.CommandContext(ctx, "pg_restore", "--data-only", "--table", "ssh_bootstrap_credentials", "--file=-", dump).Output()
	if err != nil || !bytes.Contains(plain, []byte("ssh_bootstrap_credentials")) || bytes.Contains(plain, []byte("fixture-secret-pg-dump")) || bytes.Contains(plain, []byte("PRIVATE KEY")) {
		t.Fatal("dump data exposure", err)
	}
	restore, err := Open(ctx, dest, "ssh-fixture")
	if err != nil {
		t.Fatal(err)
	}
	defer restore.Close()
	for _, v := range []SSHCredentialSelection{current, passwordRecord} {
		if _, err = restore.LoadSSHCredential(ctx, reopened, v); err != nil {
			t.Fatal("selected recovery key failed", err)
		}
		if _, err = restore.LoadSSHCredential(ctx, wrong, v); err == nil || diagnostic.Describe(err).Class != "integrity" {
			t.Fatal("wrong restore key accepted", err)
		}
	}
	if err = restore.DeleteSSHCredential(ctx, current); err != nil {
		t.Fatal(err)
	}
	if _, err = restore.LoadSSHCredential(ctx, key, current); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("deleted credential still loads", err)
	}
	if _, err = s.LoadSSHCredential(ctx, key, current); err != nil {
		t.Fatal("independent source affected", err)
	}
	// Existing Store writer fence applies even to credential reads.
	staleStore := &Store{db: s.db, epoch: s.epoch, writerGeneration: strings.Repeat("a", 64)}
	if _, err = staleStore.LoadSSHCredential(ctx, key, current); !errors.Is(err, ErrDenied) {
		t.Fatal("stale writer credential read", err)
	}
	if _, err = staleStore.SaveSSHCredential(ctx, key, "stale", "", peer, auth); !errors.Is(err, ErrDenied) {
		t.Fatal("stale writer credential mutation", err)
	}
	t.Log("NATIVE_SSH_CREDENTIAL_LIFECYCLE_PASS exact revision CAS, ciphertext binding, Store reopen, native dump/restore, deletion and writer fence")
}
