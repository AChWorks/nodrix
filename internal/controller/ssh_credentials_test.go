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
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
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
	keyDir := filepath.Join(t.TempDir(), "key")
	keyPath, err := deployment.ProvisionSSHCredentialKey(ctx, keyDir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(keyPath)
	if err != nil || len(raw) != 32 {
		t.Fatal("protected key provisioning", err)
	}
	if _, err = deployment.ProvisionSSHCredentialKey(ctx, keyDir); err == nil {
		t.Fatal("key provisioning overwrote existing generation")
	}
	after, err := os.ReadFile(keyPath)
	if err != nil || !bytes.Equal(raw, after) {
		t.Fatal("key generation changed")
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
	if got, err := s.ListSSHCredentialsForPeer(ctx, peer); err != nil || !reflect.DeepEqual(got, []SSHCredentialSelection{record}) {
		t.Fatal("selected peer metadata", err)
	}
	otherPeer := peer
	otherPeer.User = "different-account"
	if got, err := s.ListSSHCredentialsForPeer(ctx, otherPeer); err != nil || len(got) != 0 {
		t.Fatal("unrelated peer metadata returned", err)
	}
	if err := s.VerifyOnboardingController(ctx, "ssh-fixture"); err != nil {
		t.Fatal("active selected epoch", err)
	}
	if err := s.VerifyOnboardingController(ctx, "other-epoch"); !errors.Is(err, ErrConflict) {
		t.Fatal("different epoch accepted", err)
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
		//lint:ignore SA9005 Deliberately verify private credential material cannot be JSON serialized.
		data, e := json.Marshal(login)
		if e != nil || string(data) != "{}" {
			t.Fatal("secret serialized")
		}
	}
	if got, err := s.ListSSHCredentialsForPeer(ctx, peer); err != nil || !reflect.DeepEqual(got, []SSHCredentialSelection{current, passwordRecord}) {
		t.Fatal("reopened exact peer selection", err)
	}
	// The real product backup owns the exported snapshot, its native
	// database dump and the exact external key requirement. Restore
	// through the existing verified native recovery path.
	dir := t.TempDir()
	archive := filepath.Join(dir, "source.zip")
	material := catalogFixtureMaterial(t, "ssh-fixture")
	manifest, err := s.CreateRecoveryBundle(ctx, archive, material, BackupOptions{})
	if err != nil {
		t.Fatal("product backup failed", err)
	}
	verified, privateMaterial, err := recovery.InspectMaterial(ctx, archive)
	if err != nil || !reflect.DeepEqual(manifest, verified) || len(privateMaterial.References) != 2 ||
		privateMaterial.References[0] != material.References[0] ||
		privateMaterial.References[1].Scope != recovery.ReferenceSSHCredentialKey {
		t.Fatal("snapshot key reference missing", err)
	}
	stage := filepath.Join(dir, "native-stage")
	if _, err = recovery.Stage(ctx, archive, stage, nil); err != nil {
		t.Fatal(err)
	}
	dump := filepath.Join(stage, recovery.DatabaseMember)
	plain, err := exec.CommandContext(ctx, "pg_restore", "--data-only", "--table", "ssh_bootstrap_credentials", "--file=-", dump).Output()
	if err != nil || !bytes.Contains(plain, []byte("ssh_bootstrap_credentials")) || bytes.Contains(plain, []byte("fixture-secret-pg-dump")) || bytes.Contains(plain, []byte("PRIVATE KEY")) {
		t.Fatal("dump data exposure", err)
	}
	for _, component := range manifest.Components {
		data, e := os.ReadFile(filepath.Join(stage, component.Name))
		if e != nil || bytes.Contains(data, raw) {
			t.Fatal("SSH key included in ordinary archive", e)
		}
	}
	target, err := pgx.ParseConfig(dest)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := PreviewRecoveryTarget(ctx, archive, target)
	if err != nil {
		t.Fatal("native restore preview", err)
	}
	restored, err := RestoreRecoveryDatabase(ctx, archive, RestoreDatabaseInput{Expected: preview, Target: target, ScratchParent: dir})
	if err != nil || restored.State != RestoreIdentityVerified {
		t.Fatal("native product restore failed", restored.State, err)
	}
	restore, err := Open(ctx, dest, "ssh-fixture")
	if err != nil {
		t.Fatal(err)
	}
	defer restore.Close()
	wrongStage := filepath.Join(dir, "wrong-material")
	if _, err = recovery.StageExternalMaterial(ctx, archive, wrongStage, manifest, []recovery.LocalReferenceSelection{{Index: 1, Path: wrongPath}}); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(dir, "recovered-key")
	if _, _, err = restore.RecoverSSHCredentialKey(ctx, wrongStage, manifest, 1, destination); err == nil || diagnostic.Describe(err).Class != "integrity" {
		t.Fatal("wrong recovered key accepted", err)
	}
	if _, err = os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("wrong key published")
	}
	materialStage := filepath.Join(dir, "correct-material")
	if _, err = recovery.StageExternalMaterial(ctx, archive, materialStage, manifest, []recovery.LocalReferenceSelection{
		{Index: 0, Path: keyPath}, {Index: 1, Path: keyPath},
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err = restore.RecoverSSHCredentialKey(ctx, materialStage, manifest, 0, destination); err == nil {
		t.Fatal("wrong declared scope accepted")
	}
	restoredKeyPath, count, err := restore.RecoverSSHCredentialKey(ctx, materialStage, manifest, 1, destination)
	if err != nil || count != 2 {
		t.Fatal("selected key recovery failed", count, err)
	}
	recoveredKey, err := deployment.LoadSSHCredentialKey(restoredKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []SSHCredentialSelection{current, passwordRecord} {
		if _, err = restore.LoadSSHCredential(ctx, recoveredKey, v); err != nil {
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
	if got, err := staleStore.ListSSHCredentialsForPeer(ctx, peer); !errors.Is(err, ErrDenied) || len(got) != 0 {
		t.Fatal("stale writer metadata read", err)
	}
	if err := staleStore.VerifyOnboardingController(ctx, "ssh-fixture"); !errors.Is(err, ErrDenied) {
		t.Fatal("stale onboarding writer", err)
	}
	if _, err = staleStore.LoadSSHCredential(ctx, key, current); !errors.Is(err, ErrDenied) {
		t.Fatal("stale writer credential read", err)
	}
	if _, err = staleStore.SaveSSHCredential(ctx, key, "stale", "", peer, auth); !errors.Is(err, ErrDenied) {
		t.Fatal("stale writer credential mutation", err)
	}
	t.Log("NATIVE_SSH_CREDENTIAL_LIFECYCLE_PASS exact revision CAS, ciphertext binding, Store reopen, native product ZIP snapshot and restore, separate key recovery and verification, deletion and writer fence")
}
