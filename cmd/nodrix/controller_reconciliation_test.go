package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

func recoveryFindingFor(t *testing.T, r recoveryReconciliation, scope, state string) recoveryFinding {
	t.Helper()
	for _, f := range r.Findings {
		if f.Scope == scope {
			if f.State != state || f.Action == "" {
				t.Fatalf("finding %s state=%s; want %s", scope, f.State, state)
			}
			return f
		}
	}
	t.Fatal("missing finding", scope)
	return recoveryFinding{}
}

func TestRecoveryCatalogExtensionSchema(t *testing.T) {
	version, schema, other := "1.0", "expected_schema", "other_schema"
	r := recoveryReconciliation{
		Source:             recovery.Manifest{Snapshot: recovery.Snapshot{Dependencies: &recovery.DependencyInventory{Catalog: &recovery.DatabaseCatalog{Extensions: []recovery.ExtensionReference{{Name: "fixture", Version: version, Schema: schema}}}}}},
		SourceCatalogState: "observed",
		Target:             &controller.RestoreTarget{Extensions: []controller.RestoreExtension{{Name: "fixture", SourceVersion: version, ExactVersionAvailable: true, InstalledVersion: &version, InstalledSchema: &other}}},
	}
	r.catalogFindings()
	recoveryFindingFor(t, r, "database_catalog", "reconciliation_required")
	r.Findings = nil
	r.Target.Extensions[0].InstalledSchema = &schema
	r.catalogFindings()
	recoveryFindingFor(t, r, "database_catalog", "observed")
}

func TestRecoveryCatalogPropertyApplicability(t *testing.T) {
	for _, tc := range []struct{ state, want string }{
		{"not_applicable", "observed"},
		{"unknown", "reconciliation_required"},
		{"different", "reconciliation_required"},
	} {
		t.Run(tc.state, func(t *testing.T) {
			r := recoveryReconciliation{
				Source:             recovery.Manifest{Snapshot: recovery.Snapshot{Dependencies: &recovery.DependencyInventory{Catalog: &recovery.DatabaseCatalog{}}}},
				SourceCatalogState: "observed",
				Target:             &controller.RestoreTarget{},
				Properties:         []controller.RestoreProperty{{Name: "locale", State: tc.state}},
			}
			r.catalogFindings()
			recoveryFindingFor(t, r, "database_catalog", tc.want)
		})
	}
}

func TestRecoverySocketParentPreparation(t *testing.T) {
	dir := t.TempDir()
	parent := filepath.Join(dir, "runtime")
	socket := filepath.Join(parent, "api.sock")
	uid := uint32(os.Geteuid())
	in := recoveryReconciliationInput{
		Binding:   &controllerRestoreBinding{Socket: socket},
		DaemonUID: &uid,
	}
	var r recoveryReconciliation
	r.deploymentFindings(in)
	f := recoveryFindingFor(t, r, "unix_socket", "parent_absent")
	if f.Stage != "recovery.reconcile.socket" || !strings.Contains(f.Action, "before activation") {
		t.Fatal("missing parent diagnostic or preparation guidance", f)
	}
	if _, err := os.Lstat(parent); !os.IsNotExist(err) {
		t.Fatal("preview modified missing directory", err)
	}
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	r.Findings = nil
	r.deploymentFindings(in)
	recoveryFindingFor(t, r, "unix_socket", "absent")
	if err := os.Chmod(parent, 0777); err != nil {
		t.Fatal(err)
	}
	r.Findings = nil
	r.deploymentFindings(in)
	recoveryFindingFor(t, r, "unix_socket", "failed")
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	other := uid + 1
	in.DaemonUID = &other
	r.Findings = nil
	r.deploymentFindings(in)
	recoveryFindingFor(t, r, "unix_socket", "failed")
}

func TestRecoveryClusterFindingPrivilegeEvidence(t *testing.T) {
	no := false
	owner := "fixture"
	for _, tc := range []struct {
		name    string
		cluster recovery.ClusterObservation
		want    string
	}{
		{"native false", recovery.ClusterObservation{State: "observed", Tablespaces: []recovery.ClusterSpace{{Present: true, Owner: &owner, LoginCreate: &no, RoleCreate: &no}}}, "observed"},
		{"snapshot present native unknown", recovery.ClusterObservation{State: "partial", Tablespaces: []recovery.ClusterSpace{{Present: true, Owner: &owner, LoginCreate: &no}}}, "partial"},
		{"snapshot absent", recovery.ClusterObservation{State: "observed", Tablespaces: []recovery.ClusterSpace{{Present: false}}}, "reconciliation_required"},
		{"catalog unavailable", recovery.ClusterObservation{State: "unavailable", Unavailable: &recovery.InventoryFailure{Class: "database_authorization", SQLState: "42501"}}, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := recoveryReconciliation{Cluster: &tc.cluster}
			r.clusterFindings()
			f := recoveryFindingFor(t, r, "database_cluster_observation", tc.want)
			if (tc.want == "observed" && !strings.Contains(f.Action, "generations differ")) || (tc.want == "partial" && !strings.Contains(f.Action, "not snapshot-bound")) {
				t.Fatal("native/snapshot boundary missing from finding", f)
			}
			if tc.want == "unavailable" && f.SQLState != "42501" {
				t.Fatal("catalog failure diagnostic lost", f)
			}
		})
	}
}

func writeReconciliationFixture(t *testing.T, dir string, m recovery.Material) string {
	t.Helper()
	snapshot := recovery.Snapshot{
		Epoch: "reconciliation-fixture", SchemaVersion: 1, PostgreSQLVersion: 170012, Database: "fixture",
		StartedAt: time.Now().UTC(),
		Dependencies: &recovery.DependencyInventory{
			Connection:         recovery.DatabaseConnection{Network: "unix", Endpoint: "/fixture/.s.PGSQL.5432", Login: "fixture", EffectiveRole: "fixture", SourceSSLPolicy: "disable"},
			CatalogUnavailable: &recovery.InventoryFailure{Class: "database_authorization", SQLState: "42501"},
		},
	}
	path := filepath.Join(dir, "source.zip")
	if _, err := recovery.Create(context.Background(), path, snapshot, m, func(_ context.Context, w io.Writer) error {
		_, err := io.WriteString(w, "synthetic fixture payload")
		return err
	}); err != nil {
		t.Fatal("fixture archive", err)
	}
	return path
}

func TestOfflineRecoveryReconciliation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	const sentinel = "fixture-private-not-for-report"
	// The archived DSN deliberately requires an absent source service
	// file. Neither the original paths nor its DSN may be used here.
	m := recoveryRuntimeMaterial(t, filepath.Join(dir, "missing-source"), "reconciliation-fixture", "service=missing servicefile=/nonexistent/"+sentinel+" password="+sentinel)
	m.References = []recovery.ExternalReference{
		{Scope: recovery.ReferenceDatabaseConnection, Locator: "vault://" + sentinel},
		{Scope: recovery.ReferenceCASigning, Locator: "signer:" + sentinel},
		{Scope: sentinel, Locator: "opaque:" + sentinel},
	}
	archive := writeReconciliationFixture(t, dir, m)
	r, err := previewControllerRecovery(ctx, archive, recoveryReconciliationInput{})
	if err != nil || r.ReferenceState != "declared_unverified" || r.SourceConnectionInput != "private_archived_dsn" || r.SourceCatalogState != "unavailable" || r.Target != nil {
		t.Fatal("offline source report", err)
	}
	missing := r.Source
	missing.Snapshot.Dependencies = nil
	if _, err := previewControllerRecoveryMaterial(ctx, missing, m, recoveryReconciliationInput{}); err == nil {
		t.Fatal("missing recovery inventory reached destination preview")
	}
	for _, scope := range []string{"database_connection", "database_catalog", "database_occupancy", "deployment", "management_server_tls", "management_client_tls", "native_database_client", "ca_signing", "writer_authority"} {
		recoveryFindingFor(t, r, scope, "unresolved")
	}
	encoded, err := json.Marshal(r)
	if err != nil || bytes.Contains(encoded, []byte(sentinel)) {
		t.Fatal("private material leaked to report")
	}
	if !bytes.Contains(encoded, []byte(`"scope":"other","count":1`)) || !bytes.Contains(encoded, []byte(`"scope":"ca_signing","count":1`)) {
		t.Fatal("reference counts lost")
	}
	client := recoveryTLSClient(t, m)
	pair := client.Certificates[0]
	uid := uint32(os.Geteuid())
	socketPath := filepath.Join(dir, "destination.sock")
	in := recoveryReconciliationInput{
		Binding:   &controllerRestoreBinding{DSN: "service=must-not-open servicefile=/nonexistent/" + sentinel, Listen: "127.0.0.1:0", Socket: socketPath, LocalOwners: []uint32{uid}},
		DaemonUID: &uid, Trust: &recoveryTrustInput{ServerRoots: client.RootCAs, ServerName: "localhost", ClientChain: pair.Certificate},
	}
	r, err = previewControllerRecovery(ctx, archive, in)
	if err != nil || r.Target != nil {
		t.Fatal("offline destination report", err)
	}
	recoveryFindingFor(t, r, "tcp_listener", "syntax_observed")
	recoveryFindingFor(t, r, "unix_socket", "absent")
	recoveryFindingFor(t, r, "management_server_tls", "offline_verified")
	recoveryFindingFor(t, r, "management_client_tls", "offline_verified")
	if _, err := os.Lstat(socketPath); !os.IsNotExist(err) {
		t.Fatal("socket created by preview")
	}
	if _, err := os.Stat(filepath.Join(dir, "missing-source")); !os.IsNotExist(err) {
		t.Fatal("original deployment path created")
	}
	other := recoveryRuntimeMaterial(t, dir, "other", "fixture")
	otherClient := recoveryTLSClient(t, other)
	in.Trust.ServerName = "other.invalid"
	in.Trust.ClientChain = otherClient.Certificates[0].Certificate
	if err := os.WriteFile(socketPath, []byte(sentinel), 0600); err != nil {
		t.Fatal(err)
	}
	r, err = previewControllerRecovery(ctx, archive, in)
	if err != nil {
		t.Fatal(err)
	}
	recoveryFindingFor(t, r, "management_server_tls", "failed")
	recoveryFindingFor(t, r, "management_client_tls", "failed")
	recoveryFindingFor(t, r, "unix_socket", "foreign_path")
	data, err := os.ReadFile(socketPath)
	if err != nil || string(data) != sentinel {
		t.Fatal("foreign path changed")
	}
	in.Trust.ServerName = "localhost"
	in.Trust.ServerRoots = otherClient.RootCAs
	r, err = previewControllerRecovery(ctx, archive, in)
	if err != nil {
		t.Fatal(err)
	}
	recoveryFindingFor(t, r, "management_server_tls", "failed")
	if err := os.Remove(socketPath); err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	r, err = previewControllerRecovery(ctx, archive, in)
	if err != nil {
		t.Fatal(err)
	}
	recoveryFindingFor(t, r, "unix_socket", "owned_socket_present")
	// The preview must not try even a connection to the selected socket.
	if err := l.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	accepted, err := l.AcceptUnix()
	if accepted != nil {
		accepted.Close()
		t.Fatal("preview connected to the live socket")
	}
	var nerr net.Error
	if !errors.As(err, &nerr) || !nerr.Timeout() {
		t.Fatal("socket not preserved", err)
	}
	if err := l.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	// Actual certificate expiry and client/server usage are separate
	// from structural archive validity and never gate backup creation.
	if err := verifyRecoveryChain(pair.Certificate, client.RootCAs, "localhost", x509.ExtKeyUsageServerAuth, time.Now().Add(2*time.Hour)); err == nil {
		t.Fatal("expired chain accepted")
	}
	if err := verifyRecoveryChain(pair.Certificate, client.RootCAs, "localhost", x509.ExtKeyUsageServerAuth, time.Now()); err != nil {
		t.Fatal("valid chain rejected")
	}
	in.Binding.DSN = "service=must-not-open servicefile=/nonexistent/" + sentinel
	in.ObserveDatabase = true
	in.Native = &controller.RestoreNativeProfile{Psql: "/nonexistent/" + sentinel}
	r, err = previewControllerRecovery(ctx, archive, in)
	if err != nil || r.Target != nil || r.Native != nil {
		t.Fatal("unavailable target yielded facts", err)
	}
	f := recoveryFindingFor(t, r, "database_connection", "failed")
	if !strings.Contains(f.Stage, "parse_target") {
		t.Fatal("missing target parse stage")
	}
	encoded, err = json.Marshal(r)
	if err != nil || bytes.Contains(encoded, []byte(sentinel)) {
		t.Fatal("target diagnostic leaked private input")
	}
	bad := filepath.Join(dir, "bad.zip")
	if err := os.WriteFile(bad, []byte("corrupt fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := previewControllerRecovery(ctx, bad, in)
	if err == nil || got.Source.Version != 0 || got.Target != nil || len(got.Findings) != 0 {
		t.Fatal("invalid archive reached destination checks")
	}
	// An explicitly unverified absent V1/V2 inventory is not an
	// observed empty declaration.
	m.References = nil
	emptyDir := filepath.Join(dir, "older")
	if err := os.Mkdir(emptyDir, 0700); err != nil {
		t.Fatal(err)
	}
	old := writeReconciliationFixture(t, emptyDir, m)
	r, err = previewControllerRecovery(ctx, old, recoveryReconciliationInput{})
	if err != nil || r.ReferenceState != "not_declared_in_archive" || r.ReferenceCounts != nil {
		t.Fatal("legacy reference state", err)
	}
}

// This reuses the real private native backup acceptance's archive and
// independently provisioned destination. No Store or restore is opened.
func testNativeDestinationReconciliation(t *testing.T, ctx context.Context, archive string, m recovery.Material, targetDSN string, binding controllerRestoreBinding) {
	t.Helper()
	uid := uint32(os.Geteuid())
	client := recoveryTLSClient(t, m)
	binding.DSN = targetDSN
	in := recoveryReconciliationInput{
		Binding: &binding, ObserveDatabase: true, DaemonUID: &uid,
		Trust:   &recoveryTrustInput{ServerRoots: client.RootCAs, ServerName: "localhost", ClientChain: client.Certificates[0].Certificate},
		Native:  &controller.RestoreNativeProfile{},
		Cluster: &controller.RestoreClusterSelection{Roles: []string{"fixture_recovery_selected"}, Tablespaces: []string{"fixture_recovery_space"}},
	}
	check := func(wantTLS bool) recoveryReconciliation {
		t.Helper()
		r, err := previewControllerRecovery(ctx, archive, in)
		if err != nil || r.Target == nil || r.Native == nil || r.Native.State != "observed" ||
			r.Native.TLS == nil || *r.Native.TLS != wantTLS || r.Native.ObservedAt.IsZero() ||
			r.Target.Database != "nodrix_stage_b_test_recovery_preview" || r.Target.NonSystemRelations != 1 ||
			r.Target.ControllerIdentityRelation || r.ReferenceState != "declared_unverified" {
			// Only safe stages/state enter diagnostics.
			if r.Native != nil {
				t.Log("native observation", r.Native.State, r.Native.Stage, r.Native.Class)
			}
			t.Fatal("independent native destination observation", err)
		}
		recoveryFindingFor(t, r, "database_connection", "observed")
		recoveryFindingFor(t, r, "native_database_client", "observed")
		recoveryFindingFor(t, r, "database_occupancy", "reconciliation_required")
		recoveryFindingFor(t, r, "database_catalog", "reconciliation_required")
		recoveryFindingFor(t, r, "database_cluster_observation", "reconciliation_required")
		recoveryFindingFor(t, r, "database_cluster", "unresolved")
		recoveryFindingFor(t, r, "database_cluster_comparison", "reconciliation_required")
		if r.ClusterComparison.SourceState != "observed" || r.ClusterComparison.TargetState != "observed" ||
			!slices.ContainsFunc(r.ClusterComparison.Entries, func(e recovery.ClusterComparisonEntry) bool {
				return e.Kind == "role" && e.Name == "fixture_runtime_parent" && e.State == "missing"
			}) || !slices.ContainsFunc(r.ClusterComparison.Entries, func(e recovery.ClusterComparisonEntry) bool {
			return e.Kind == "membership" && e.Name == "fixture_runtime_reader" && e.Role == "fixture_runtime_parent" && e.State == "missing"
		}) {
			t.Fatal("source ancestor missing from independent destination reconciliation")
		}
		if r.Cluster == nil || r.Cluster.State != "observed" || !slices.ContainsFunc(r.Cluster.Memberships, func(m recovery.ClusterMembership) bool {
			return m.Member == "fixture_recovery_selected" && m.Role == "fixture_recovery_reader"
		}) {
			t.Fatal("independently selected role membership not included in reconciliation")
		}
		recoveryFindingFor(t, r, "writer_authority", "unresolved")
		recoveryFindingFor(t, r, "management_server_tls", "offline_verified")
		recoveryFindingFor(t, r, "management_client_tls", "offline_verified")
		recoveryFindingFor(t, r, "unix_socket", "absent")
		b, err := json.Marshal(r)
		if err != nil || bytes.Contains(b, []byte("fixture-private-db-recovery-reference")) || bytes.Contains(b, []byte("fixture-private-signer-reference")) {
			t.Fatal("private locators leaked in real report")
		}
		return r
	}
	check(false)
	t.Log("RECOVERY_RECONCILIATION_NATIVE_SOCKET_PASS")
	// A missing native tool does not erase successful pgx observations.
	in.Native = &controller.RestoreNativeProfile{Psql: filepath.Join(filepath.Dir(archive), "nonexistent-psql")}
	partial, err := previewControllerRecovery(ctx, archive, in)
	if err != nil || partial.Target == nil || partial.Native == nil || partial.Native.State != "failed" ||
		partial.Native.Class != "configuration" || partial.Native.Stage != "recovery.preview.find_psql" ||
		partial.Native.Failure() == nil || partial.Native.ExitCode != nil {
		t.Fatal("native-client failure hid or fabricated target facts", err)
	}
	recoveryFindingFor(t, partial, "database_connection", "observed")
	recoveryFindingFor(t, partial, "native_database_client", "failed")
	t.Log("RECOVERY_RECONCILIATION_MISSING_NATIVE_PASS")
	tlsDSN := os.Getenv("NODRIX_TEST_RECOVERY_PREVIEW_TLS_DSN")
	if tlsDSN == "" {
		return
	}
	// All TLS parameters and service files below are generated by the
	// fixture for the separately selected loopback target.
	socketConfig, err := pgx.ParseConfig(targetDSN)
	if err != nil || !filepath.IsAbs(socketConfig.Host) || socketConfig.Database != "nodrix_stage_b_test_recovery_preview" {
		t.Fatal("requires private Unix-socket preview fixture")
	}
	assertTLSFixture := func(dsn string) {
		t.Helper()
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil || cfg.Host != "127.0.0.1" || cfg.Database != socketConfig.Database ||
			cfg.Port != socketConfig.Port || cfg.User != socketConfig.User || len(cfg.Fallbacks) != 0 ||
			cfg.TLSConfig == nil || cfg.TLSConfig.InsecureSkipVerify || cfg.ChannelBinding != "require" {
			t.Fatal("requires dedicated independently selected loopback TLS preview fixture")
		}
	}
	assertTLSFixture(tlsDSN)
	binding.DSN = tlsDSN
	profileFile := os.Getenv("NODRIX_TEST_RECOVERY_PREVIEW_NATIVE_FILE")
	if profileFile == "" {
		t.Fatal("missing private destination native profile")
	}
	in.Native = &controller.RestoreNativeProfile{Service: "fixture-target-native", ServiceFile: profileFile}
	r := check(true)
	if r.Target.Connection.Network != "tcp" || r.Target.Connection.SourceSSLPolicy != "verify-full" ||
		r.Target.Connection.ChannelBinding != "require" {
		t.Fatal("destination TLS verification or required channel binding not observed")
	}
	t.Log("RECOVERY_RECONCILIATION_NATIVE_TLS_PASS")
	for _, tc := range []struct{ env, classification, sqlstate string }{
		{"NODRIX_TEST_RECOVERY_PREVIEW_BAD_AUTH_DSN", "database_authorization", "28P01"},
		{"NODRIX_TEST_RECOVERY_PREVIEW_BAD_CA_DSN", "tls_verification", ""},
	} {
		binding.DSN = os.Getenv(tc.env)
		if binding.DSN == "" {
			t.Fatal("missing explicit negative destination fixture")
		}
		assertTLSFixture(binding.DSN)
		failed, err := previewControllerRecovery(ctx, archive, in)
		if err != nil || failed.Target != nil || failed.Native != nil {
			t.Fatal("invalid destination yielded observed facts", err)
		}
		f := recoveryFindingFor(t, failed, "database_connection", "failed")
		if f.Stage != "recovery.preview.connect_target" || f.Class != tc.classification || f.SQLState != tc.sqlstate {
			t.Fatalf("destination failure diagnostic stage=%s class=%s sqlstate=%s", f.Stage, f.Class, f.SQLState)
		}
		t.Log("RECOVERY_RECONCILIATION_TARGET_FAILURE_PASS", tc.classification)
	}
	binding.DSN = tlsDSN
	for _, service := range []string{"fixture-target-bad-auth", "fixture-target-bad-ca"} {
		in.Native = &controller.RestoreNativeProfile{Service: service, ServiceFile: profileFile}
		failed, err := previewControllerRecovery(ctx, archive, in)
		if err != nil || failed.Target == nil || failed.Native == nil || failed.Native.State != "failed" ||
			failed.Native.Stage != "recovery.preview.psql" || failed.Native.Class != "native_tool" {
			t.Fatal("native-only failure erased or fabricated target evidence", err)
		}
		recoveryFindingFor(t, failed, "database_connection", "observed")
		recoveryFindingFor(t, failed, "native_database_client", "failed")
		var nativeExit *exec.ExitError
		if failed.Native.ExitCode == nil || *failed.Native.ExitCode == 0 ||
			!errors.As(failed.Native.Failure(), &nativeExit) || len(nativeExit.Stderr) == 0 {
			t.Fatal("native protected diagnostic missing")
		}
		// The fixture fixes the locale only for test evidence. Product
		// code never guesses SQLSTATE from localized libpq stderr.
		expected := "password authentication failed"
		if service == "fixture-target-bad-ca" {
			expected = "certificate verify failed"
		}
		if !bytes.Contains(nativeExit.Stderr, []byte(expected)) {
			t.Fatal("protected native diagnostic does not distinguish the tested failure", service)
		}
		encoded, err := json.Marshal(failed)
		if err != nil || bytes.Contains(encoded, []byte(expected)) || bytes.Contains(encoded, []byte("fixture-invalid")) {
			t.Fatal("native causal diagnostic exposed in general report")
		}
		t.Log("RECOVERY_RECONCILIATION_NATIVE_FAILURE_PASS", service)
	}
}

func TestExplicitReplacementRecoveryTLS(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	source := recoveryRuntimeMaterial(t, filepath.Join(dir, "original"), "reconciliation-fixture", "unresolved archived connection")
	archive := writeReconciliationFixture(t, dir, source)
	replacementDir := filepath.Join(dir, "replacement")
	if err := os.Mkdir(replacementDir, 0700); err != nil {
		t.Fatal(err)
	}
	replacement := recoveryRuntimeMaterial(t, replacementDir, "replacement", "unused replacement config")
	installRecoveryRuntimeMaterial(t, replacementDir, replacement)
	selected := tlsFiles{
		Cert: filepath.Join(replacementDir, "cert.pem"),
		Key:  filepath.Join(replacementDir, "key.pem"),
		CA:   filepath.Join(replacementDir, "ca.pem"),
	}
	binding := controllerRestoreBinding{DSN: "independent-not-connected", Listen: "127.0.0.1:0", Socket: filepath.Join(dir, "replacement.sock"), TLS: &selected}
	stage := filepath.Join(dir, "stage")
	if _, err := stageControllerRestore(ctx, archive, stage, binding); err != nil {
		t.Fatal("explicit proposal staging", err)
	}
	original, err := os.ReadFile(filepath.Join(stage, recovery.CertMember))
	if err != nil || !bytes.Equal(original, source.Certificate) {
		t.Fatal("original archived material replaced")
	}
	proposed, err := loadControllerRuntime(filepath.Join(stage, recovery.CandidateConfigMember))
	if err != nil || proposed.config.TLS != selected ||
		!bytes.Equal(proposed.material.Certificate, replacement.Certificate) ||
		!bytes.Equal(proposed.material.ClientCA, replacement.ClientCA) {
		t.Fatal("normal startup loader did not use independently selected replacement")
	}
	sourceClient := recoveryTLSClient(t, source)
	replacementClient := recoveryTLSClient(t, replacement)
	in := recoveryReconciliationInput{
		Binding: &binding, Trust: &recoveryTrustInput{ServerRoots: replacementClient.RootCAs, ServerName: "localhost", ClientChain: replacementClient.Certificates[0].Certificate},
	}
	r, err := previewControllerRecovery(ctx, archive, in)
	if err != nil || r.ManagementTLSInput != "explicit_destination_material" {
		t.Fatal("explicit replacement observation", err)
	}
	recoveryFindingFor(t, r, "management_tls_material", "observed")
	recoveryFindingFor(t, r, "management_server_tls", "offline_verified")
	recoveryFindingFor(t, r, "management_client_tls", "offline_verified")
	in.Trust.ServerRoots = sourceClient.RootCAs
	in.Trust.ClientChain = sourceClient.Certificates[0].Certificate
	r, err = previewControllerRecovery(ctx, archive, in)
	if err != nil {
		t.Fatal(err)
	}
	recoveryFindingFor(t, r, "management_server_tls", "failed")
	recoveryFindingFor(t, r, "management_client_tls", "failed")
	// Stage an explicit but unavailable path without dereferencing it.
	// Destination preview reports missing material instead of falling
	// back to the archived keypair that would verify for the old roots.
	selected.CA = filepath.Join(dir, "missing-destination-ca")
	if _, err := stageControllerRestore(ctx, archive, filepath.Join(dir, "unavailable-stage"), binding); err != nil {
		t.Fatal("offline staging should not load destination TLS files", err)
	}
	r, err = previewControllerRecovery(ctx, archive, in)
	if err != nil {
		t.Fatal(err)
	}
	recoveryFindingFor(t, r, "management_tls_material", "failed")
	recoveryFindingFor(t, r, "management_server_tls", "unresolved")
	recoveryFindingFor(t, r, "management_client_tls", "unresolved")
	if _, err := os.Lstat(selected.CA); !os.IsNotExist(err) {
		t.Fatal("missing external destination file was created")
	}
}

// Exercise the real archive verifier/staging boundary with no live
// database. An invalid or changed source, missing native tool, absent
// plan or cancellation must not dial the independently chosen target.
func TestNativeRestoreAdmissionBeforeTarget(t *testing.T) {
	dir := t.TempDir()
	m := recoveryRuntimeMaterial(t, filepath.Join(dir, "unused-source"), "reconciliation-fixture", "service=missing servicefile=/nonexistent/source")
	archive := writeReconciliationFixture(t, dir, m)
	manifest, err := recovery.Inspect(context.Background(), archive)
	if err != nil {
		t.Fatal(err)
	}
	corrupt := filepath.Join(dir, "corrupt.zip")
	if err := os.WriteFile(corrupt, []byte("not a bundle"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgx.ParseConfig("host=127.0.0.1 port=5432 user=fixture dbname=fixture sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	called := false
	cfg.DialFunc = func(context.Context, string, string) (net.Conn, error) {
		called = true
		return nil, errors.New("unexpected dial")
	}
	input := controller.RestoreDatabaseInput{
		Expected: controller.RestorePreview{Source: manifest, Target: &controller.RestoreTarget{}},
		Target:   cfg, ScratchParent: dir, Native: controller.NativeDumpProfile{Executable: filepath.Join(dir, "nonexistent-pg-restore")},
	}
	changed := input
	changed.Expected.Source.Snapshot.Epoch = "different-fixture"
	absent := input
	absent.Expected.Target = nil
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name, path string
		input      controller.RestoreDatabaseInput
		ctx        context.Context
	}{
		{"corrupt", corrupt, input, context.Background()},
		{"changed", archive, changed, context.Background()},
		{"no_tool", archive, input, context.Background()},
		{"no_plan", archive, absent, context.Background()},
		{"canceled", archive, input, canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := controller.RestoreRecoveryDatabase(tc.ctx, tc.path, tc.input)
			if err == nil || r.State != controller.RestoreNotStarted || called || r.NativeExitCode != nil {
				t.Fatal("unaccepted restore input reached target or native execution")
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), "nodrix-native-restore-") {
					t.Fatal("admission failure retained private scratch")
				}
			}
		})
	}
}

// Recorded pre-admission failures remain inspectable without native
// access. Existing operation records are never adopted for a new effect.
func TestRecordedRestoreAdmissionAndRecordOwnership(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	m := recoveryRuntimeMaterial(t, filepath.Join(dir, "unused-source"), "reconciliation-fixture", "password=fixture-private-not-for-operation")
	archive := writeReconciliationFixture(t, dir, m)
	manifest, err := recovery.Inspect(ctx, archive)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := pgx.ParseConfig("host=127.0.0.1 port=5432 user=fixture dbname=fixture sslmode=disable password=fixture-private-not-for-operation")
	if err != nil {
		t.Fatal(err)
	}
	called := false
	cfg.DialFunc = func(context.Context, string, string) (net.Conn, error) {
		called = true
		return nil, errors.New("unexpected dial")
	}
	input := controller.RestoreDatabaseInput{
		Expected: controller.RestorePreview{Source: manifest, Target: &controller.RestoreTarget{}},
		Target:   cfg, ScratchParent: dir, Native: controller.NativeDumpProfile{Executable: filepath.Join(dir, "missing-native")},
	}
	record := filepath.Join(dir, "operation")
	result, err := controller.RestoreRecoveryDatabaseRecorded(ctx, archive, input, record)
	if err == nil || result.State != controller.RestoreNotStarted || called {
		t.Fatal("admission failure launched an operation")
	}
	prior, obs, err := controller.ReconcileRestoreOperation(ctx, record, cfg)
	if err != nil || called || prior.State != controller.RestoreNotStarted || prior.Intent != nil ||
		prior.Completion == nil || prior.Completion.FailureStage != "recovery.restore.find_pg_restore" ||
		obs.State != controller.RestoreIdentityUnobserved {
		t.Fatal("reopened pre-admission result mismatch", err)
	}
	original := map[string][]byte{}
	st, err := os.Stat(record)
	if err != nil || st.Mode().Perm() != 0700 {
		t.Fatal("operation directory not private", err)
	}
	for _, name := range []string{"operation.json", "result.json"} {
		p := filepath.Join(record, name)
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatal("record file not private", err)
		}
		raw, err := os.ReadFile(p)
		if err != nil || bytes.Contains(raw, []byte("fixture-private-not-for-operation")) {
			t.Fatal("record exposed private material", err)
		}
		original[name] = raw
	}
	// Even a later valid invocation cannot reuse a previous record
	// directory as a replay token or overwrite the prior result.
	result, err = controller.RestoreRecoveryDatabaseRecorded(ctx, archive, input, record)
	if !errors.Is(err, os.ErrExist) || result.State != controller.RestoreNotStarted || called {
		t.Fatal("existing operation reused", err)
	}
	for name, want := range original {
		got, err := os.ReadFile(filepath.Join(record, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("existing record overwritten", err)
		}
	}
	entries, err := os.ReadDir(record)
	if err != nil || len(entries) != 2 {
		t.Fatal("unexpected retained operation files", err)
	}
	// Incomplete/corrupt completion must never initiate a target read.
	if err := os.WriteFile(filepath.Join(record, "result.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := controller.ReconcileRestoreOperation(ctx, record, cfg); err == nil || called {
		t.Fatal("corrupt record treated as valid")
	}
}
