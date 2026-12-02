package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

func recoveryRuntimeMaterial(t *testing.T, dir, epoch, dsn string) recovery.Material {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: epoch},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:    []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	raw, err := json.MarshalIndent(map[string]any{
		"epoch": epoch, "dsn": dsn, "listen": "127.0.0.1:0",
		"socket": filepath.Join(dir, "controller.sock"),
		"tls": map[string]string{"cert": filepath.Join(dir, "cert.pem"),
			"key": filepath.Join(dir, "key.pem"), "ca": filepath.Join(dir, "ca.pem")},
		"request_bytes": 1048576, "request_timeout": "5s",
		"local_owners": []uint32{uint32(os.Getuid())},
		// An invalid optional section is still captured unchanged, without
		// silently normalizing it or breaking critical Controller startup.
		"telemetry_retention": map[string]any{"invalid": true},
	}, "", "  ")
	if err != nil {
		t.Fatal("encode fixture configuration")
	}
	return recovery.Material{
		Config: append(raw, '\n'), Certificate: pemCert,
		PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		ClientCA:   pemCert,
	}
}

func installRecoveryRuntimeMaterial(t *testing.T, dir string, m recovery.Material) string {
	t.Helper()
	for name, data := range map[string][]byte{
		"controller.json": m.Config, "cert.pem": m.Certificate, "key.pem": m.PrivateKey, "ca.pem": m.ClientCA,
	} {
		// Atomic replacement simulates operator changes after startup.
		path := filepath.Join(dir, name)
		tmp := path + ".next"
		if err := os.WriteFile(tmp, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "controller.json")
}

func assertRuntimeMaterial(t *testing.T, actual, expected recovery.Material) {
	t.Helper()
	// Never dump the material (including its private key and DSN) on
	// assertion failure.
	if !reflect.DeepEqual(actual, expected) {
		t.Fatal("recovery material differs from loaded runtime generation")
	}
}

func recoveryTLSClient(t *testing.T, m recovery.Material) *tls.Config {
	t.Helper()
	cert, err := tls.X509KeyPair(m.Certificate, m.PrivateKey)
	if err != nil {
		t.Fatal("invalid fixture keypair")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(m.ClientCA) {
		t.Fatal("invalid fixture CA")
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, Certificates: []tls.Certificate{cert}, ServerName: "localhost"}
}

func assertRuntimeTLS(t *testing.T, server, client *tls.Config, succeeds bool) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		done <- tls.Server(conn, server).HandshakeContext(ctx)
	}()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
	if err != nil {
		listener.Close()
		<-done
		t.Fatal(err)
	}
	defer conn.Close()
	clientErr := tls.Client(conn, client).HandshakeContext(ctx)
	serverErr := <-done
	if succeeds {
		if clientErr != nil || serverErr != nil {
			t.Fatalf("mutual TLS failed: client=%v server=%v", clientErr, serverErr)
		}
		return
	}
	// A timeout or unrelated I/O error does not prove trust rejection.
	var untrusted x509.UnknownAuthorityError
	if !errors.As(clientErr, &untrusted) && !errors.As(serverErr, &untrusted) {
		t.Fatalf("expected certificate authority rejection: client=%v server=%v", clientErr, serverErr)
	}
}

func TestLoadedControllerRecoveryGeneration(t *testing.T) {
	dir := t.TempDir()
	first := recoveryRuntimeMaterial(t, dir, "runtime-first", "fixture-only")
	path := installRecoveryRuntimeMaterial(t, dir, first)
	old, err := loadControllerRuntime(path)
	if err != nil {
		t.Fatal(err)
	}
	assertRuntimeMaterial(t, old.material, first)
	second := recoveryRuntimeMaterial(t, dir, "runtime-second", "new-fixture")
	installRecoveryRuntimeMaterial(t, dir, second)
	assertRuntimeMaterial(t, old.material, first)
	assertRuntimeTLS(t, old.tls, recoveryTLSClient(t, first), true)
	assertRuntimeTLS(t, old.tls, recoveryTLSClient(t, second), false)
	// Independently prove the loaded client-CA policy, not only the
	// client's rejection of the old server certificate.
	rotatedClient := recoveryTLSClient(t, second)
	rotatedClient.RootCAs = recoveryTLSClient(t, first).RootCAs
	rotatedClient.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &rotatedClient.Certificates[0], nil
	}
	assertRuntimeTLS(t, old.tls, rotatedClient, false)
	next, err := loadControllerRuntime(path)
	if err != nil {
		t.Fatal(err)
	}
	assertRuntimeMaterial(t, next.material, second)
	assertRuntimeTLS(t, next.tls, recoveryTLSClient(t, second), true)
	if old.config.Epoch != "runtime-first" || next.config.Epoch != "runtime-second" {
		t.Fatal("runtime epoch not bound to loaded bytes")
	}
	if policy, err := parseRetention(old.config.TelemetryRetention, time.Second); policy != nil || err == nil {
		t.Fatal("optional invalid retention behavior changed")
	}

	// Deleted source files do not erase the actual loaded generation.
	for _, name := range []string{"controller.json", "cert.pem", "key.pem", "ca.pem"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	assertRuntimeMaterial(t, old.material, first)
	if _, err := loadControllerRuntime(path); err == nil {
		t.Fatal("missing config accepted")
	}
}

func TestRecoveryRuntimeLoadFailures(t *testing.T) {
	dir := t.TempDir()
	valid := recoveryRuntimeMaterial(t, dir, "runtime-fixture", "fixture-only")
	other := recoveryRuntimeMaterial(t, dir, "other-fixture", "fixture-only")
	for _, tc := range []struct {
		name   string
		change func(*recovery.Material)
	}{
		{"unknown_config_field", func(m *recovery.Material) {
			m.Config = append(bytes.TrimSpace(m.Config)[:len(bytes.TrimSpace(m.Config))-1], []byte(",\"unexpected\":true}")...)
		}},
		{"trailing_config", func(m *recovery.Material) { m.Config = append(m.Config, []byte("{}")...) }},
		{"mismatched_key", func(m *recovery.Material) { m.PrivateKey = other.PrivateKey }},
		{"invalid_ca", func(m *recovery.Material) { m.ClientCA = []byte("not a certificate") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := valid
			m.Config = bytes.Clone(valid.Config)
			tc.change(&m)
			path := installRecoveryRuntimeMaterial(t, dir, m)
			if loaded, err := loadControllerRuntime(path); loaded != nil || err == nil {
				t.Fatal("invalid runtime generation accepted")
			}
		})
	}
	path := installRecoveryRuntimeMaterial(t, dir, valid)
	if err := os.Chmod(path, 0620); err != nil {
		t.Fatal(err)
	}
	if _, err := loadControllerRuntime(path); err == nil {
		t.Fatal("group-writable config accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(dir, "symlink")
	if err := os.Symlink(path, symlink); err != nil {
		t.Fatal(err)
	}
	if _, err := loadControllerRuntime(symlink); err == nil {
		t.Fatal("symlink config accepted")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadControllerRuntime(fifo); err == nil {
		t.Fatal("nonregular config accepted")
	}
}

// TestNativeLiveRecoverySource shares the private PostgreSQL clusters of
// recovery-bundle.py but uses a distinct empty fixture database. The existing
// agent integration in that fixture proves actual cross-cluster restore.
func TestNativeLiveRecoverySource(t *testing.T) {
	testNativeRuntimeRecovery(t, "NODRIX_TEST_RECOVERY_RUNTIME_DSN", "nodrix_stage_b_test_recovery_runtime", false, false)
}

func TestNativePartialRecoveryInventory(t *testing.T) {
	testNativeRuntimeRecovery(t, "NODRIX_TEST_RECOVERY_PARTIAL_DSN", "nodrix_stage_b_test_recovery_partial", true, false)
}

func TestNativeUnavailableSourceCluster(t *testing.T) {
	testNativeRuntimeRecovery(t, "NODRIX_TEST_RECOVERY_CLUSTER_PARTIAL_DSN", "nodrix_stage_b_test_recovery_cluster_partial", false, true)
}

func testNativeRuntimeRecovery(t *testing.T, env, database string, unavailable, clusterUnavailable bool) {
	t.Helper()
	dsn := os.Getenv(env)
	if dsn == "" {
		t.Skip("requires the private recovery-bundle.py fixture")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.runtime.parse", err))
	}
	if cfg.Database != database ||
		(!filepath.IsAbs(cfg.Host) && cfg.Host != "127.0.0.1") {
		t.Fatal("requires the dedicated private runtime recovery fixture database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	check, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.runtime.connect", err))
	}
	defer check.Close(context.Background())
	var count int
	err = check.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'").Scan(&count)
	if err != nil || count != 0 {
		t.Fatal("runtime fixture database must be empty", diagnostic.Wrap("fixture.runtime.empty", err))
	}
	dir := t.TempDir()
	first := recoveryRuntimeMaterial(t, dir, "runtime-first", dsn)
	path := installRecoveryRuntimeMaterial(t, dir, first)
	r, err := openControllerRuntime(ctx, path)
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.runtime.open", err))
	}
	defer r.store.Close()
	err = r.store.Register(ctx, protocol.NodeRegistration{
		Node: "runtime-node", CertificateSHA256: strings.Repeat("a", 64),
		JoinSHA256: strings.Repeat("b", 64), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339),
	})
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.runtime.register", err))
	}

	// Replace the files, then remove them. Capture must still use the
	// running Controller's original config and its actual TLS material.
	second := recoveryRuntimeMaterial(t, dir, "runtime-second", "not-the-live-database")
	installRecoveryRuntimeMaterial(t, dir, second)
	for _, name := range []string{"controller.json", "cert.pem", "key.pem", "ca.pem"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	profile := controller.NativeDumpProfile{
		Service:     os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE"),
		ServiceFile: os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE_FILE"),
	}
	archive := filepath.Join(dir, "runtime-recovery.zip")
	var references []recovery.ExternalReference
	expectedVersion := recovery.FormatVersion
	if !unavailable && !clusterUnavailable {
		references = []recovery.ExternalReference{
			{Scope: recovery.ReferenceDatabaseConnection, Locator: "fixture-private-db-recovery-reference"},
			{Scope: recovery.ReferenceCASigning, Locator: "fixture-private-signer-reference"},
		}
		expectedVersion = recovery.ClusterFormatVersion
	}
	if clusterUnavailable {
		expectedVersion = recovery.ClusterFormatVersion
	}
	catalog := filepath.Join(dir, "backup-catalog")
	if err := os.Mkdir(catalog, 0700); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	entry, err := r.createCatalogBackup(ctx, catalog, controller.BackupOptions{Native: profile}, references...)
	if err != nil || entry.State != controller.BackupCompleted || entry.Completion == nil || entry.Completion.Artifact == nil {
		t.Fatal("managed runtime backup", diagnostic.Wrap("fixture.runtime.backup", err))
	}
	backupDuration := time.Since(start)
	f, observed, artifact, err := controller.OpenCatalogBackup(ctx, catalog, entry.ID)
	if err != nil || observed.ArtifactState != controller.BackupArtifactVerified ||
		!reflect.DeepEqual(artifact, *entry.Completion.Artifact) {
		t.Fatal("managed runtime backup reopening", err)
	}
	dst, err := os.OpenFile(archive, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		f.Close()
		t.Fatal(err)
	}
	hash := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(dst, hash), f)
	if err := errors.Join(copyErr, f.Close(), dst.Sync(), dst.Close()); err != nil || uint64(n) != artifact.Bytes || hex.EncodeToString(hash.Sum(nil)) != artifact.SHA256 {
		t.Fatal("runtime exported archive differs", err)
	}
	inspected, err := recovery.Inspect(ctx, archive)
	if err != nil || inspected.Version != artifact.FormatVersion || !inspected.Snapshot.StartedAt.Equal(artifact.SnapshotAt) ||
		inspected.Snapshot.Epoch != "runtime-first" || inspected.Snapshot.Database != cfg.Database {
		t.Fatal("runtime recovery manifest mismatch", err)
	}
	deps := inspected.Snapshot.Dependencies
	if inspected.Version != expectedVersion || deps == nil ||
		deps.Connection.Login != cfg.User || deps.Connection.EffectiveRole != cfg.User {
		t.Fatal("source connection dependency identity missing")
	}
	if filepath.IsAbs(cfg.Host) {
		if deps.Connection.Network != "unix" || deps.Connection.SourceSSLPolicy != "disable" {
			t.Fatal("wrong socket connection observation")
		}
	} else if deps.Connection.Network != "tcp" || deps.Connection.SourceSSLPolicy != "verify-full" ||
		deps.Connection.ChannelBinding != "require" {
		t.Fatal("wrong TLS connection observation")
	}
	if profile.Service == "" {
		if deps.NativeProfile != nil {
			t.Fatal("unexpected native service declaration")
		}
	} else if deps.NativeProfile == nil || deps.NativeProfile.Service != profile.Service ||
		deps.NativeProfile.ServiceFile != profile.ServiceFile {
		t.Fatal("native service reference not retained")
	}
	manifestBytes, err := json.Marshal(inspected)
	encodedPassword, _ := json.Marshal(cfg.Password)
	if err != nil || bytes.Contains(manifestBytes, []byte("fixture-metadata-not-for-manifest")) || bytes.Contains(manifestBytes, []byte("/runtime-space")) || bytes.Contains(manifestBytes, []byte("/recovery-space")) ||
		(cfg.Password != "" && bytes.Contains(manifestBytes, encodedPassword[1:len(encodedPassword)-1])) {
		t.Fatal("manifest encoding or credential disclosure")
	}
	if unavailable {
		if deps.Cluster != nil || deps.Catalog != nil || deps.CatalogUnavailable == nil || deps.CatalogUnavailable.SQLState != "42501" {
			t.Fatal("unavailable catalog was not represented explicitly")
		}
		t.Log("RECOVERY_CATALOG_UNAVAILABLE_PASS sqlstate=42501")
	} else if clusterUnavailable {
		if deps.Catalog == nil || deps.CatalogUnavailable != nil || deps.Cluster == nil ||
			deps.Cluster.State != "unavailable" || deps.Cluster.Unavailable == nil || deps.Cluster.Unavailable.SQLState != "42501" ||
			deps.Cluster.Roles != nil || deps.Cluster.Memberships != nil || deps.Cluster.Tablespaces != nil {
			t.Fatal("optional source cluster failure erased base inventory or invented evidence")
		}
		t.Log("RECOVERY_SOURCE_CLUSTER_UNAVAILABLE_PASS sqlstate=42501")
	} else {
		if deps.Catalog == nil || deps.CatalogUnavailable != nil || deps.Cluster == nil || deps.Cluster.State != "observed" {
			t.Fatal("catalog observation unexpectedly unavailable")
		}
		if os.Getenv("NODRIX_TEST_RECOVERY_DEPENDENCIES") == "1" &&
			!slices.Contains(deps.Catalog.ForeignServers, recovery.ForeignServerReference{Name: "fixture_recovery_remote", Wrapper: "fixture_recovery_wrapper"}) {
			t.Fatal("foreign server reference absent")
		}
		if os.Getenv("NODRIX_TEST_RECOVERY_DEPENDENCIES") == "1" {
			if !slices.ContainsFunc(deps.Cluster.Memberships, func(g recovery.ClusterMembership) bool {
				return g.Member == "fixture_runtime_reader" && g.Role == "fixture_runtime_parent"
			}) || !slices.ContainsFunc(deps.Cluster.Roles, func(role recovery.ClusterRole) bool {
				return role.Name == "fixture_runtime_parent" && !role.Requested && role.Attributes != nil
			}) || slices.ContainsFunc(deps.Cluster.Roles, func(role recovery.ClusterRole) bool {
				return role.Name == "fixture_recovery_unrelated_member" || role.Name == "fixture_unrelated"
			}) {
				t.Fatal("source cluster scope or ancestor evidence incorrect")
			}
			t.Log("RECOVERY_SOURCE_CLUSTER_INVENTORY_PASS scoped_ancestors=true unrelated_excluded=true")
		}
	}
	// Explicit independently chosen settings need not be connectable for
	// offline staging. Deliberately never open a Store using the proposal.
	binding := controllerRestoreBinding{
		DSN:    "host=unreachable.invalid dbname=fixture-rebound",
		Listen: "127.0.0.1:0", Socket: filepath.Join(dir, "replacement.sock"),
		LocalOwners: []uint32{uint32(os.Getuid()), 12345},
	}
	stageDir := filepath.Join(dir, "offline-stage")
	staged, err := stageControllerRestore(ctx, archive, stageDir, binding)
	if err != nil || !reflect.DeepEqual(staged, inspected) {
		t.Fatal("offline staging failed", err)
	}
	assertControllerStage(t, stageDir, first, binding)
	for _, name := range []string{"controller.json", "cert.pem", "key.pem", "ca.pem"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("offline staging wrote an original deployment path", name)
		}
	}
	t.Log("RECOVERY_REBOUND_CONFIGURATION_PASS")
	if references != nil {
		raw, err := os.ReadFile(filepath.Join(stageDir, recovery.ReferencesMember))
		var actual []recovery.ExternalReference
		if err != nil || json.Unmarshal(raw, &actual) != nil || !reflect.DeepEqual(actual, references) ||
			bytes.Contains(manifestBytes, []byte("fixture-private-db-recovery-reference")) {
			t.Fatal("private external reference preservation or manifest disclosure")
		}
		t.Log("RECOVERY_PRIVATE_REFERENCE_NATIVE_SOURCE_PASS")
	}
	if targetDSN := os.Getenv("NODRIX_TEST_RECOVERY_PREVIEW_DSN"); targetDSN != "" {
		target, err := pgx.ParseConfig(targetDSN)
		if err != nil || target.Database != "nodrix_stage_b_test_recovery_preview" || !filepath.IsAbs(target.Host) {
			t.Fatal("requires dedicated private preview target")
		}
		preview, err := controller.PreviewRecoveryTarget(ctx, archive, target)
		if err != nil || preview.Target == nil || !reflect.DeepEqual(preview.Source, inspected) ||
			preview.Target.Database != target.Database || preview.Target.ControllerIdentityRelation ||
			preview.Target.NonSystemRelations != 1 {
			t.Fatal("protected non-public target preview mismatch", err)
		}
		if unavailable {
			if preview.SourceCatalogState != "unavailable" || preview.Properties != nil ||
				preview.Target.Roles != nil || preview.Target.Tablespaces != nil || preview.Target.Extensions != nil || preview.Cluster == nil || preview.Cluster.State != "observed" {
				t.Fatal("unavailable source catalog represented as known empty")
			}
			t.Log("RESTORE_PREFLIGHT_UNKNOWN_SOURCE_PASS")
			targetBinding := binding
			targetBinding.DSN = targetDSN
			report, err := previewControllerRecovery(ctx, archive, recoveryReconciliationInput{Binding: &targetBinding, ObserveDatabase: true})
			if err != nil || report.Target == nil || report.ReferenceState != "not_declared_in_archive" {
				t.Fatal("unknown source inventory lost destination observation", err)
			}
			recoveryFindingFor(t, report, "database_catalog", "unresolved")
			recoveryFindingFor(t, report, "database_occupancy", "reconciliation_required")
		} else if clusterUnavailable {
			if preview.SourceCatalogState != "observed" || preview.Cluster == nil ||
				preview.ClusterComparison.SourceState != "unavailable" || preview.ClusterComparison.State != "unknown" {
				t.Fatal("unavailable source cluster erased observed destination or appeared equal")
			}
		} else {
			if preview.SourceCatalogState != "observed" ||
				!slices.ContainsFunc(preview.Target.Roles, func(role controller.RestoreRole) bool {
					return role.Name == "fixture_runtime_reader" && !role.Present && role.CanLogin == nil
				}) ||
				!slices.ContainsFunc(preview.Target.Tablespaces, func(space controller.RestoreTablespace) bool {
					return space.Name == "fixture_runtime_space" && !space.Present
				}) ||
				!slices.ContainsFunc(preview.Properties, func(p controller.RestoreProperty) bool {
					return p.Name == "owner" && p.State == "different"
				}) ||
				!slices.ContainsFunc(preview.Properties, func(p controller.RestoreProperty) bool {
					return p.Name == "default_tablespace" && p.State == "different"
				}) {
				t.Fatal("missing real cluster globals or database property differences not reported")
			}
			t.Log("RESTORE_PREFLIGHT_MISSING_DEPENDENCIES_PASS")
			testNativeDestinationReconciliation(t, ctx, archive, first, targetDSN, binding)
			legacyPath := filepath.Join(dir, "historical-v1.zip")
			writeLegacyRecoveryFixture(t, archive, legacyPath, inspected)
			legacy, err := controller.PreviewRecoveryTarget(ctx, legacyPath, target)
			if err != nil || legacy.Target == nil || legacy.Source.Version != recovery.LegacyFormatVersion ||
				legacy.SourceCatalogState != "legacy_unobserved" || legacy.ClusterComparison.SourceState != "legacy_unobserved" || legacy.ClusterComparison.State != "unknown" || legacy.Properties != nil ||
				legacy.Target.Roles != nil || legacy.Target.Tablespaces != nil || legacy.Target.Extensions != nil || legacy.Cluster == nil || legacy.Cluster.State != "observed" {
				t.Fatal("historical V1 preview invented source dependencies", err)
			}
			t.Log("RESTORE_PREFLIGHT_V1_PASS")
			legacyStage := filepath.Join(dir, "legacy-stage")
			stagedLegacy, err := stageControllerRestore(ctx, legacyPath, legacyStage, binding)
			if err != nil || !reflect.DeepEqual(stagedLegacy, legacy.Source) {
				t.Fatal("historical V1 staging failed", err)
			}
			assertControllerStage(t, legacyStage, first, binding)
			t.Log("RECOVERY_STAGING_V1_PASS")
			targetBinding := binding
			targetBinding.DSN = targetDSN
			report, err := previewControllerRecovery(ctx, legacyPath, recoveryReconciliationInput{Binding: &targetBinding, ObserveDatabase: true})
			if err != nil || report.Target == nil || report.SourceCatalogState != "legacy_unobserved" ||
				report.ReferenceState != "not_declared_in_archive" || report.ReferenceCounts != nil {
				t.Fatal("legacy reconciliation invented dependency evidence or lost target facts", err)
			}
			recoveryFindingFor(t, report, "database_catalog", "unresolved")
			recoveryFindingFor(t, report, "database_occupancy", "reconciliation_required")

			denied, err := pgx.ParseConfig(os.Getenv("NODRIX_TEST_RECOVERY_PREVIEW_DENIED_DSN"))
			if err != nil || denied.Database != "nodrix_stage_b_test_recovery_preview_denied" ||
				denied.Host != target.Host || denied.Port != target.Port {
				t.Fatal("requires private denied-catalog target")
			}
			partial, err := controller.PreviewRecoveryTarget(ctx, archive, denied)
			if err == nil || diagnostic.Describe(err).SQLState != "42501" ||
				partial.Target != nil || !reflect.DeepEqual(partial.Source, inspected) {
				t.Fatal("denied target metadata reported as observed or lost source", err)
			}
			t.Log("RESTORE_PREFLIGHT_DENIED_TARGET_PASS sqlstate=42501")
		}
		// No network access is attempted beyond the explicit caller's
		// destination. An unreachable destination must not lose the
		// successfully inspected source or produce invented target facts.
		unreachable := target.Copy()
		unreachable.DialFunc = func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("fixture unreachable target")
		}
		partial, err := controller.PreviewRecoveryTarget(ctx, archive, unreachable)
		if err == nil || partial.Target != nil || !reflect.DeepEqual(partial.Source, inspected) {
			t.Fatal("unreachable target reported as observed or lost source", err)
		}
		t.Log("RESTORE_PREFLIGHT_UNREACHABLE_TARGET_PASS")
	}
	z, err := zip.OpenReader(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	for _, member := range []struct {
		name string
		data []byte
	}{
		{recovery.ConfigMember, first.Config}, {recovery.CertMember, first.Certificate},
		{recovery.KeyMember, first.PrivateKey}, {recovery.CAMember, first.ClientCA},
	} {
		f, err := z.Open(member.name)
		if err != nil {
			t.Fatal(err)
		}
		actual, err := io.ReadAll(f)
		closeErr := f.Close()
		if err != nil || closeErr != nil || !bytes.Equal(actual, member.data) {
			t.Fatal("runtime archive member does not match loaded generation", member.name)
		}
	}
	// The Store remains usable after the backup and the original runtime
	// TLS configuration still authenticates its original peer.
	err = r.store.Register(ctx, protocol.NodeRegistration{
		Node: "runtime-after-backup", CertificateSHA256: strings.Repeat("c", 64),
		JoinSHA256: strings.Repeat("d", 64), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339),
	})
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.runtime.after_backup", err))
	}
	assertRuntimeTLS(t, r.tls, recoveryTLSClient(t, first), true)
	st, err := os.Stat(archive)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("LIVE_RECOVERY_SOURCE_PASS epoch=%s artifact_bytes=%d duration=%s", inspected.Snapshot.Epoch, st.Size(), backupDuration)
}

// Preserve the native payload and historical V1 member format.
// This reconstructs a V1-shaped test archive, not a retained old artifact.
func writeLegacyRecoveryFixture(t *testing.T, src, dst string, manifest recovery.Manifest) {
	t.Helper()
	z, err := zip.OpenReader(src)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := zip.NewWriter(f)
	for _, entry := range z.File {
		if entry.Name != recovery.ManifestMember && entry.Name != recovery.ReferencesMember {
			if err := w.Copy(entry); err != nil {
				t.Fatal(err)
			}
		}
	}
	manifest.Version = recovery.LegacyFormatVersion
	manifest.Snapshot.Dependencies = nil
	if last := len(manifest.Components) - 1; manifest.Components[last].Name == recovery.ReferencesMember {
		manifest.Components = manifest.Components[:last]
	}
	h := &zip.FileHeader{Name: recovery.ManifestMember, Method: zip.Store}
	h.SetMode(0600)
	entry, err := w.CreateHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(entry).Encode(manifest); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

func assertControllerStage(t *testing.T, directory string, original recovery.Material, binding controllerRestoreBinding) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(directory, recovery.ConfigMember))
	if err != nil || !bytes.Equal(raw, original.Config) {
		t.Fatal("original configuration not preserved")
	}
	proposal, err := loadControllerRuntime(filepath.Join(directory, recovery.CandidateConfigMember))
	if err != nil {
		t.Fatal("proposed configuration could not be decoded with staged TLS")
	}
	want, err := decodeControllerRuntimeConfig(original.Config)
	if err != nil {
		t.Fatal("fixture source decode")
	}
	got := proposal.config
	if got.DSN != binding.DSN || got.Socket != binding.Socket || got.Listen != binding.Listen ||
		!reflect.DeepEqual(got.LocalOwners, binding.LocalOwners) ||
		got.Epoch != want.Epoch || got.RequestBytes != want.RequestBytes || got.RequestTimeout != want.RequestTimeout ||
		got.TLS.Cert != filepath.Join(directory, recovery.CertMember) ||
		got.TLS.Key != filepath.Join(directory, recovery.KeyMember) ||
		got.TLS.CA != filepath.Join(directory, recovery.CAMember) || got.TLS.ServerName != want.TLS.ServerName {
		t.Fatal("proposed configuration binding or original settings differ")
	}
	var originalOptional, proposedOptional any
	if json.Unmarshal(want.TelemetryRetention, &originalOptional) != nil ||
		json.Unmarshal(got.TelemetryRetention, &proposedOptional) != nil ||
		!reflect.DeepEqual(originalOptional, proposedOptional) {
		t.Fatal("optional retention value changed")
	}
	if !bytes.Equal(proposal.material.Certificate, original.Certificate) ||
		!bytes.Equal(proposal.material.PrivateKey, original.PrivateKey) ||
		!bytes.Equal(proposal.material.ClientCA, original.ClientCA) {
		t.Fatal("staged trust material differs")
	}
	assertRuntimeTLS(t, proposal.tls, recoveryTLSClient(t, original), true)
}

// A valid integrity envelope may still contain an unsupported Controller
// configuration. The stricter startup decoder owns proposal preparation;
// no final staging directory is published when it rejects that proposal.
func TestOfflineRecoveryRejectsInvalidControllerConfig(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	for _, tc := range []struct {
		name string
		edit func(map[string]json.RawMessage)
	}{
		{"unknown_field", func(m map[string]json.RawMessage) { m["unknown"] = json.RawMessage("true") }},
		{"missing_budget", func(m map[string]json.RawMessage) { delete(m, "request_bytes") }},
		{"invalid_duration", func(m map[string]json.RawMessage) { m["request_timeout"] = json.RawMessage(`"invalid"`) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(root, tc.name)
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			material := recoveryRuntimeMaterial(t, dir, "offline-fixture", "fixture-old-settings")
			var config map[string]json.RawMessage
			if err := json.Unmarshal(material.Config, &config); err != nil {
				t.Fatal("fixture decode")
			}
			tc.edit(config)
			var err error
			material.Config, err = json.Marshal(config)
			if err != nil {
				t.Fatal("fixture encode")
			}
			snapshot := recovery.Snapshot{
				Epoch: "offline-fixture", SchemaVersion: 1, PostgreSQLVersion: 170012,
				Database: "fixture", StartedAt: time.Now().UTC(),
				Dependencies: &recovery.DependencyInventory{
					Connection:         recovery.DatabaseConnection{Network: "unix", Endpoint: "/fixture/.s.PGSQL.5432", Login: "fixture", EffectiveRole: "fixture", SourceSSLPolicy: "disable"},
					CatalogUnavailable: &recovery.InventoryFailure{Class: "database_error", SQLState: "42501"},
				},
			}
			archive := filepath.Join(dir, "source.zip")
			if _, err := recovery.Create(ctx, archive, snapshot, material, func(_ context.Context, w io.Writer) error {
				_, err := io.WriteString(w, "synthetic fixture only")
				return err
			}); err != nil {
				t.Fatal("fixture archive creation", err)
			}
			if _, err := recovery.Inspect(ctx, archive); err != nil {
				t.Fatal("fixture integrity invalid", err)
			}
			dest := filepath.Join(dir, "stage")
			if _, err := stageControllerRestore(ctx, archive, dest, controllerRestoreBinding{}); err == nil {
				t.Fatal("unsupported startup configuration published as a proposal")
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 1 || entries[0].Name() != "source.zip" {
				t.Fatal("failed proposal left output or staging residue", err)
			}
		})
	}
}

// Qualify the pre-16 dangling-grantor catalog shape using dedicated role
// pairs in the fixture's two disposable clusters. The source and target
// cases are independent: only the named side has an unresolved grantor.
// The native dump, archive verifier and read-only preview are the actual
// product paths; no elevated product credential or archive input is used.
func TestNativeUnresolvedMembershipGrantor(t *testing.T) {
	for _, side := range []string{"source", "target"} {
		t.Run(side, func(t *testing.T) {
			dsn := os.Getenv("NODRIX_TEST_RECOVERY_GRANTOR_" + strings.ToUpper(side) + "_DSN")
			if dsn == "" {
				t.Skip("requires private recovery dangling-grantor fixture")
			}
			cfg, err := pgx.ParseConfig(dsn)
			if err != nil || cfg.Database != "nodrix_stage_b_test_recovery_grantor_"+side ||
				cfg.User != "fixture_app" || (!filepath.IsAbs(cfg.Host) && cfg.Host != "127.0.0.1") {
				t.Fatal("requires dedicated private source fixture")
			}
			targetDSN := os.Getenv("NODRIX_TEST_RECOVERY_PREVIEW_DSN")
			target, err := pgx.ParseConfig(targetDSN)
			if err != nil || target.Database != "nodrix_stage_b_test_recovery_preview" ||
				target.User != "fixture_app" || !filepath.IsAbs(target.Host) {
				t.Fatal("requires dedicated private target fixture")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			member, parent := "fixture_dangling_"+side+"_member", "fixture_dangling_"+side+"_parent"
			dir := t.TempDir()
			material := recoveryRuntimeMaterial(t, dir, "grantor-fixture", dsn)
			runtime, err := openControllerRuntime(ctx, installRecoveryRuntimeMaterial(t, dir, material))
			if err != nil {
				t.Fatal(diagnostic.Wrap("fixture.grantor.open", err))
			}
			defer runtime.store.Close()
			profile := controller.NativeDumpProfile{
				Service:     os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE"),
				ServiceFile: os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE_FILE"),
			}
			archive := filepath.Join(dir, "grantor.zip")
			created, err := runtime.createRecoveryBundle(ctx, archive, controller.BackupOptions{Native: profile})
			if err != nil {
				t.Fatal(diagnostic.Wrap("fixture.grantor.backup", err))
			}
			verified, err := recovery.Inspect(ctx, archive)
			if err != nil || !reflect.DeepEqual(verified, created) || verified.Version != recovery.ClusterFormatVersion {
				t.Fatal("native V4 archive did not verify", err)
			}
			deps := verified.Snapshot.Dependencies
			if deps == nil || deps.Catalog == nil || deps.CatalogUnavailable != nil ||
				!slices.Contains(deps.Catalog.ReferencedRoles, member) || slices.Contains(deps.Catalog.ReferencedRoles, parent) {
				t.Fatal("base source inventory lost or parent not scoped solely by ancestry")
			}
			assertUnavailable := func(o *recovery.ClusterObservation) {
				t.Helper()
				if o == nil || o.State != "unavailable" || o.Unavailable == nil ||
					o.Unavailable.Class != "catalog_incomplete" || o.Unavailable.SQLState != "" ||
					o.Roles != nil || o.Memberships != nil || o.Tablespaces != nil ||
					o.CatalogBasis != "" || o.PrivilegeBasis != "" {
					t.Fatal("incomplete grantor evidence presented as observed", o)
				}
			}
			assertNormal := func(o *recovery.ClusterObservation) {
				t.Helper()
				if o == nil || o.State != "observed" ||
					!slices.ContainsFunc(o.Memberships, func(g recovery.ClusterMembership) bool {
						return g.Member == member && g.Role == parent && g.Grantor == "fixture_admin"
					}) || !slices.ContainsFunc(o.Roles, func(r recovery.ClusterRole) bool {
					return r.Name == parent && r.Attributes != nil
				}) {
					t.Fatal("normal resolved grantor or ancestor evidence changed", o)
				}
			}
			if side == "source" {
				assertUnavailable(deps.Cluster)
			} else {
				assertNormal(deps.Cluster)
			}
			// Exercise the independently configured target and the actual
			// report consumer. The protected preview DB must stay intact.
			binding := controllerRestoreBinding{DSN: targetDSN, Listen: "127.0.0.1:0", Socket: filepath.Join(dir, "candidate.sock")}
			report, err := previewControllerRecovery(ctx, archive, recoveryReconciliationInput{Binding: &binding, ObserveDatabase: true})
			if err != nil || report.Target == nil || report.SourceCatalogState != "observed" ||
				report.Target.NonSystemRelations != 1 || report.Target.ControllerIdentityRelation ||
				report.ClusterComparison.State != "unknown" || report.ClusterComparison.Entries != nil ||
				!slices.ContainsFunc(report.Target.Roles, func(r controller.RestoreRole) bool {
					return r.Name == member && r.Present
				}) {
				t.Fatal("unresolved grantor lost base observation or fabricated comparison", err, report.ClusterComparison)
			}
			recoveryFindingFor(t, report, "database_cluster_comparison", "unresolved")
			if side == "source" {
				assertNormal(report.Cluster)
				if report.ClusterComparison.SourceState != "unavailable" || report.ClusterComparison.TargetState != "observed" {
					t.Fatal("source limitation not distinguished", report.ClusterComparison)
				}
			} else {
				assertUnavailable(report.Cluster)
				f := recoveryFindingFor(t, report, "database_cluster_observation", "unavailable")
				if f.Class != "catalog_incomplete" || f.SQLState != "" ||
					report.ClusterComparison.SourceState != "observed" || report.ClusterComparison.TargetState != "unavailable" {
					t.Fatal("target limitation not distinguished", f, report.ClusterComparison)
				}
			}
			t.Log("RECOVERY_DANGLING_GRANTOR_PASS side=" + side + " native_backup=true base_catalog_preserved=true comparison_unknown=true")
		})
	}
}
