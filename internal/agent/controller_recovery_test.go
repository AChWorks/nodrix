package agent

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgservicefile"
	"github.com/jackc/pgx/v5"
)

type tableSnapshot struct {
	Rows   int
	SHA256 string
}

// Compare complete management, telemetry, incident, identity, and receipt
// contents without printing any row/credential/seed values.
func databaseContent(t *testing.T, ctx context.Context, conn *pgx.Conn) map[string]tableSnapshot {
	t.Helper()
	if _, err := conn.Exec(ctx, "SET TIME ZONE 'UTC'"); err != nil {
		t.Fatal(diagnostic.Wrap("fixture.timezone", err))
	}
	rows, err := conn.Query(ctx, "SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname='public' ORDER BY tablename")
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.tables", err))
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	rows.Close()
	out := make(map[string]tableSnapshot)
	for _, name := range names {
		ident := pgx.Identifier{"public", name}.Sanitize()
		rows, err := conn.Query(ctx, "SELECT to_jsonb(t)::text FROM "+ident+" t ORDER BY to_jsonb(t)::text COLLATE \"C\"")
		if err != nil {
			t.Fatal(diagnostic.Wrap("fixture.table_content", err))
		}
		h := sha256.New()
		n := 0
		for rows.Next() {
			var raw string
			if err := rows.Scan(&raw); err != nil {
				rows.Close()
				t.Fatal(diagnostic.Wrap("fixture.row", err))
			}
			io.WriteString(h, raw)
			h.Write([]byte{'\n'})
			n++
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		rows.Close()
		out[name] = tableSnapshot{Rows: n, SHA256: hex.EncodeToString(h.Sum(nil))}
	}
	return out
}

func databaseSchemaEvidence(t *testing.T, ctx context.Context, conn *pgx.Conn) []string {
	t.Helper()
	// Compare native sequence positions, constraints and indexes, not
	// only rows. The controlled concurrent registration consumes no
	// job sequence value.
	const query = `SELECT 'seq:'||sequencename||':'||coalesce(last_value::text,'NULL') FROM pg_catalog.pg_sequences WHERE schemaname='public'
UNION ALL SELECT 'constraint:'||c.conname||':'||c.conrelid::regclass::text||':'||pg_get_constraintdef(c.oid)
 FROM pg_catalog.pg_constraint c JOIN pg_catalog.pg_namespace n ON n.oid=c.connamespace WHERE n.nspname='public'
UNION ALL SELECT 'index:'||indexname||':'||indexdef FROM pg_catalog.pg_indexes WHERE schemaname='public' ORDER BY 1`
	rows, err := conn.Query(ctx, query)
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.schema_evidence", err))
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			t.Fatal(err)
		}
		out = append(out, value)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func shellValue(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }

func testRecoveryBundle(t *testing.T, ctx context.Context, s *controller.Store, sourceDSN, restoreDSN string, serverCert tls.Certificate, caDER []byte) {
	t.Helper()
	sourceConfig, err := pgx.ParseConfig(sourceDSN)
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.source_config", err))
	}
	targetConfig, err := pgx.ParseConfig(restoreDSN)
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.restore_config", err))
	}
	// This is an opt-in test consumer, not a product restore path.
	// Only an explicitly provided empty disposable Unix-socket database
	// is eligible; the target is never opened as a running Store.
	if !strings.HasPrefix(targetConfig.Database, "nodrix_stage_b_test_recovery_restore") ||
		!filepath.IsAbs(targetConfig.Host) || targetConfig.Password != "" ||
		(targetConfig.Host == sourceConfig.Host && targetConfig.Port == sourceConfig.Port && targetConfig.Database == sourceConfig.Database) {
		t.Fatal("restore fixture requires a distinct, explicitly provisioned empty private Unix-socket test database with local fixture authentication")
	}
	source, err := pgx.Connect(ctx, sourceDSN)
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.source_connect", err))
	}
	defer source.Close(ctx)
	target, err := pgx.Connect(ctx, restoreDSN)
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.restore_connect", err))
	}
	defer target.Close(ctx)
	var objects int
	if err := target.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'").Scan(&objects); err != nil || objects != 0 {
		t.Fatal("restore target must be empty", diagnostic.Wrap("fixture.empty_target", err))
	}
	// Exercise references to actual cluster globals in the self-contained
	// fixture. A direct integration invocation need not provision them.
	checkDependencies := os.Getenv("NODRIX_TEST_RECOVERY_DEPENDENCIES") == "1"
	if checkDependencies {
		if _, err := source.Exec(ctx, "GRANT SELECT ON public.controller_identity TO fixture_recovery_reader; ALTER TABLE public.controller_identity SET TABLESPACE fixture_recovery_space"); err != nil {
			t.Fatal(diagnostic.Wrap("fixture.recovery.dependencies", err))
		}
	}
	before := databaseContent(t, ctx, source)
	schema := databaseSchemaEvidence(t, ctx, source)
	for _, name := range []string{"controller_identity", "nodes", "resource_authority", "jobs", "desired", "local_evidence", "returned_state", "telemetry_streams", "telemetry_observations", "incident_policy_revisions", "incident_domains", "incident_transitions"} {
		if before[name].Rows == 0 {
			t.Fatal("representative recovery fixture lacks populated table", name)
		}
	}
	dir := t.TempDir()
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	config, err := json.Marshal(map[string]any{
		"epoch": "epoch-a", "dsn": sourceDSN, "listen": "127.0.0.1:8443",
		"socket":        filepath.Join(dir, "controller.sock"),
		"tls":           map[string]string{"cert": filepath.Join(dir, "cert.pem"), "key": filepath.Join(dir, "key.pem"), "ca": filepath.Join(dir, "ca.pem")},
		"request_bytes": 1048576, "request_timeout": "5s", "local_owners": []uint32{uint32(os.Getuid())},
	})
	if err != nil {
		t.Fatal(err)
	}
	material := recovery.Material{Config: config, Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCert.Certificate[0]}),
		PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), ClientCA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})}
	pgDump, err := exec.LookPath("pg_dump")
	if err != nil {
		t.Fatal(err)
	}
	pgRestore, err := exec.LookPath("pg_restore")
	if err != nil {
		t.Fatal(err)
	}
	profile := controller.NativeDumpProfile{Service: os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE"), ServiceFile: os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE_FILE")}
	// Coordinate a genuine native dump: the wrapper runs only after
	// the source snapshot was exported, and execs the actual pg_dump
	// with exactly the production-generated arguments and inherited fd.
	ready, permit := filepath.Join(dir, "exported"), filepath.Join(dir, "proceed")
	wrapper := filepath.Join(dir, "pg-dump-gate")
	body := "#!/bin/sh\nset -eu\n[ -z \"${PGPASSWORD+x}\" ] || exit 97\nfor arg do case \"$arg\" in *password=*) exit 98;; esac; done\n: > " + shellValue(ready) + "\nwhile [ ! -e " + shellValue(permit) + " ]; do sleep .02; done\nexec " + shellValue(pgDump) + " \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	profile.Executable = wrapper
	archive := filepath.Join(dir, "controller-recovery.zip")
	type result struct {
		m   recovery.Manifest
		err error
	}
	out := make(chan result, 1)
	backupCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	start := time.Now()
	go func() { m, err := s.CreateRecoveryBundle(backupCtx, archive, material, profile); out <- result{m, err} }()
	// If the test fails before opening the gate, cancel and join the
	// owned backup rather than leaving the exporter/native child.
	joined := false
	defer func() {
		if !joined {
			cancel()
			<-out
		}
	}()
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		select {
		case r := <-out:
			joined = true
			t.Fatal("backup ended before snapshot gate", r.err)
		case <-backupCtx.Done():
			t.Fatal("snapshot gate", backupCtx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	// Actual management commit after the exported snapshot. It must
	// succeed while the backup exporter is held, and must not appear
	// inside the restored point-in-time database.
	const lateNode = "recovery-after-snapshot"
	if err := s.Register(ctx, protocol.NodeRegistration{Node: lateNode, CertificateSHA256: protocol.Digest([]byte("recovery-late-certificate")), JoinSHA256: protocol.Digest([]byte("recovery-late-join")), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}); err != nil {
		t.Fatal("concurrent management commit failed", err)
	}
	if err := os.WriteFile(permit, nil, 0600); err != nil {
		t.Fatal(err)
	}
	r := <-out
	joined = true
	if r.err != nil {
		t.Fatal("native snapshot backup", r.err)
	}
	backupDuration := time.Since(start)
	verified, err := recovery.Inspect(ctx, archive)
	if err != nil || !reflect.DeepEqual(verified, r.m) {
		t.Fatal("bundle verification", err)
	}
	if verified.Snapshot.Epoch != "epoch-a" || verified.Snapshot.Database != sourceConfig.Database || verified.Snapshot.SchemaVersion != 1 {
		t.Fatal("wrong database snapshot identity")
	}
	// Catalog observation belongs to the same exporting snapshot and is
	// deliberately scoped to this database, not all cluster globals.
	deps := verified.Snapshot.Dependencies
	if verified.Version != recovery.FormatVersion || deps == nil || deps.Catalog == nil ||
		deps.CatalogUnavailable != nil || deps.Connection.Login != sourceConfig.User ||
		deps.Catalog.Owner != sourceConfig.User || deps.Catalog.Encoding == "" {
		t.Fatal("native recovery lacks observed catalog or source identity")
	}
	cat := deps.Catalog
	if !slices.ContainsFunc(cat.Extensions, func(e recovery.ExtensionReference) bool { return e.Name == "plpgsql" && e.Version != "" }) {
		t.Fatal("installed extension reference absent")
	}
	if checkDependencies {
		if !slices.Contains(cat.ReferencedRoles, "fixture_recovery_reader") ||
			!slices.Contains(cat.Tablespaces, "fixture_recovery_space") ||
			slices.Contains(cat.ReferencedRoles, "fixture_unrelated") ||
			slices.Contains(cat.Tablespaces, "fixture_unrelated_space") {
			t.Fatal("missing database-scoped dependency or unrelated cluster global included")
		}
	}
	manifestBytes, err := json.Marshal(verified)
	encodedPassword, _ := json.Marshal(sourceConfig.Password)
	if err != nil || (sourceConfig.Password != "" && bytes.Contains(manifestBytes, encodedPassword[1:len(encodedPassword)-1])) {
		t.Fatal("manifest encoding or source credential disclosure")
	}
	preview, err := controller.PreviewRecoveryTarget(ctx, archive, targetConfig)
	if err != nil || preview.Target == nil || !reflect.DeepEqual(preview.Source, verified) ||
		preview.SourceCatalogState != "observed" || preview.Target.Database != targetConfig.Database ||
		preview.Target.Connection.Login != targetConfig.User ||
		(checkDependencies && preview.Target.Connection.Endpoint == deps.Connection.Endpoint) ||
		preview.Target.ControllerIdentityRelation || preview.Target.NonSystemRelations != 0 ||
		preview.Target.PostgreSQLVersion != verified.Snapshot.PostgreSQLVersion {
		t.Fatal("empty separate-cluster preview mismatch", err)
	}
	if len(preview.Target.Roles) != len(cat.ReferencedRoles) || len(preview.Target.Tablespaces) != len(cat.Tablespaces) ||
		len(preview.Target.Extensions) != len(cat.Extensions) {
		t.Fatal("preview did not cover exact source references")
	}
	for _, r := range preview.Target.Roles {
		if !r.Present || r.CanLogin == nil {
			t.Fatal("provisioned role reported absent")
		}
	}
	for _, space := range preview.Target.Tablespaces {
		if !space.Present {
			t.Fatal("provisioned tablespace reported absent")
		}
	}
	if !slices.ContainsFunc(preview.Target.Extensions, func(e controller.RestoreExtension) bool {
		return e.Name == "plpgsql" && e.ExactVersionAvailable && e.InstalledVersion != nil &&
			*e.InstalledVersion == e.SourceVersion && e.DefaultVersion != nil
	}) {
		t.Fatal("target extension observation missing")
	}
	if !slices.ContainsFunc(preview.Properties, func(p controller.RestoreProperty) bool {
		return p.Name == "encoding" && p.State == "equal"
	}) {
		t.Fatal("database property comparison missing")
	}
	if err := target.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'").Scan(&objects); err != nil || objects != 0 {
		t.Fatal("preview changed destination")
	}
	t.Log("RESTORE_PREFLIGHT_MATCHING_PASS target_empty_relations=true references_observed=true")
	// Read only exact known members from the privately created and
	// verified artifact. Recheck the selected dump's hash as it is
	// staged, never extract archive paths into the filesystem.
	z, err := zip.OpenReader(archive)
	if err != nil {
		t.Fatal(err)
	}
	dumpPath := filepath.Join(dir, "verified.dump")
	for _, entry := range z.File {
		if entry.Name != recovery.DatabaseMember {
			continue
		}
		in, err := entry.Open()
		if err != nil {
			z.Close()
			t.Fatal(err)
		}
		f, err := os.OpenFile(dumpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			in.Close()
			z.Close()
			t.Fatal(err)
		}
		h := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(f, h), in)
		closeErr := errors.Join(in.Close(), f.Close())
		want := verified.Components[len(verified.Components)-1]
		if copyErr != nil || closeErr != nil || uint64(n) != want.Bytes || hex.EncodeToString(h.Sum(nil)) != want.SHA256 {
			z.Close()
			t.Fatal("verified dump staging failed", copyErr, closeErr)
		}
	}
	z.Close()
	restoreStart := time.Now()
	restore := exec.CommandContext(ctx, pgRestore, "--exit-on-error", "--single-transaction", "--no-password",
		"--host="+targetConfig.Host, "--port="+strconv.Itoa(int(targetConfig.Port)), "--username="+targetConfig.User, "--dbname="+targetConfig.Database, dumpPath)
	// Fixture-only native restore: explicit empty private socket target;
	// no arbitrary archive-derived execution or source DB credentials.
	restore.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "PGSSLMODE=disable", "LC_ALL=C"}
	if err := restore.Run(); err != nil {
		t.Fatal(diagnostic.WithDetail("fixture.pg_restore", "native_tool", "native restore to disposable target failed", err))
	}
	restoreDuration := time.Since(restoreStart)
	after := databaseContent(t, ctx, target)
	for name, want := range before {
		if got, ok := after[name]; !ok || got != want {
			t.Fatal("restored table differs from exported snapshot", name)
		}
	}
	if len(before) != len(after) || !reflect.DeepEqual(schema, databaseSchemaEvidence(t, ctx, target)) {
		t.Fatal("restored native schema/sequence state differs")
	}
	if checkDependencies {
		var allowed bool
		var space string
		err := target.QueryRow(ctx, `SELECT has_table_privilege('fixture_recovery_reader','public.controller_identity','SELECT'),
		 (SELECT t.spcname FROM pg_catalog.pg_tablespace t JOIN pg_catalog.pg_class c ON c.reltablespace=t.oid WHERE c.oid='public.controller_identity'::regclass)`).Scan(&allowed, &space)
		if err != nil || !allowed || space != "fixture_recovery_space" {
			t.Fatal("restored role grant or tablespace differs", diagnostic.Wrap("fixture.recovery.restored_dependencies", err))
		}
		t.Log("RECOVERY_SCOPED_DEPENDENCIES_PASS role_acl_and_tablespace_restored=true unrelated_globals_excluded=true")
	}
	occupied, err := controller.PreviewRecoveryTarget(ctx, archive, targetConfig)
	if err != nil || occupied.Target == nil || !occupied.Target.ControllerIdentityRelation ||
		occupied.Target.NonSystemRelations <= 0 || !reflect.DeepEqual(after, databaseContent(t, ctx, target)) ||
		!reflect.DeepEqual(schema, databaseSchemaEvidence(t, ctx, target)) {
		t.Fatal("occupied destination observation or unchanged target regression", err)
	}
	t.Log("RESTORE_PREFLIGHT_OCCUPIED_PASS controller_identity_relation=true data_and_schema_unchanged=true")
	var sourceLate, targetLate bool
	if err := source.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM nodes WHERE id=$1)", lateNode).Scan(&sourceLate); err != nil {
		t.Fatal(err)
	}
	if err := target.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM nodes WHERE id=$1)", lateNode).Scan(&targetLate); err != nil {
		t.Fatal(err)
	}
	if !sourceLate || targetLate {
		t.Fatal("concurrent post-snapshot registration not isolated")
	}
	st, err := os.Stat(archive)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, table := range after {
		total += table.Rows
	}
	t.Logf("RECOVERY_BUNDLE_RESTORE_PASS tables=%d rows=%d schema_and_sequences=exact post_snapshot_registration=excluded source_management=continued archive_bytes=%d backup_ms=%d restore_ms=%d pg_version_num=%d",
		len(after), total, st.Size(), backupDuration.Milliseconds(), restoreDuration.Milliseconds(), verified.Snapshot.PostgreSQLVersion)
	// Native failure is separately exercised through the real Store:
	// the snapshot must unwind and no completed artifact may appear.
	failedNative := func(name string, p controller.NativeDumpProfile) error {
		t.Helper()
		failed := filepath.Join(dir, name+".zip")
		_, failure := s.CreateRecoveryBundle(ctx, failed, material, p)
		if failure == nil {
			t.Fatal("failed native backup reported success", name)
		}
		if _, err := os.Stat(failed); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("failed native dump published artifact", name)
		}
		return failure
	}
	missing := profile
	missing.Executable = filepath.Join(dir, "missing-pg-dump")
	failedNative("missing-tool", missing)
	junk := profile
	junk.Executable = filepath.Join(dir, "wrong-format-tool")
	if err := os.WriteFile(junk.Executable, []byte("#!/bin/sh\nprintf 'not a native dump'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	failedNative("wrong-native-format", junk)
	// The actual pg_dump process must fail when its explicit native
	// authentication is incompatible, without publishing a backup.
	badProfile := controller.NativeDumpProfile{Executable: pgDump, Service: "bad-native", ServiceFile: filepath.Join(dir, "bad-service.conf")}
	badSettings := "[bad-native]\npassword=fixture-intentionally-wrong\n"
	_, tlsSource := source.PgConn().Conn().(*tls.Conn)
	if tlsSource && profile.ServiceFile != "" {
		services, err := pgservicefile.ReadServicefile(profile.ServiceFile)
		if err != nil {
			t.Fatal(diagnostic.Wrap("fixture.native_profile", err))
		}
		service, err := services.GetService(profile.Service)
		if err != nil {
			t.Fatal(diagnostic.Wrap("fixture.native_profile", err))
		}
		if ca := service.Settings["sslrootcert"]; ca != "" {
			badSettings += "sslrootcert=" + ca + "\n"
		}
	}
	if sourceConfig.Password != "" {
		if err := os.WriteFile(badProfile.ServiceFile, []byte(badSettings), 0600); err != nil {
			t.Fatal(err)
		}
		failedNative("bad-native-auth", badProfile)
	}
	if tlsSource {
		// Use the correct source password but wrong CA. Failure must be
		// attributable to source TLS trust, not an invalid password.
		wrongCA := filepath.Join(dir, "wrong-pg-ca.pem")
		if err := os.WriteFile(wrongCA, material.ClientCA, 0600); err != nil {
			t.Fatal(err)
		}
		wrongTrust := controller.NativeDumpProfile{Executable: pgDump, Service: "bad-trust", ServiceFile: filepath.Join(dir, "bad-trust.conf")}
		if err := os.WriteFile(wrongTrust.ServiceFile, []byte("[bad-trust]\nsslmode=prefer\nsslrootcert="+wrongCA+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		failedNative("bad-native-trust", wrongTrust)

		// An incompatible explicit GSS transport requirement must fail
		// before launching the native client, with no published artifact.
		invoked := filepath.Join(dir, "gss-conflict-native-invoked")
		notCalled := filepath.Join(dir, "gss-conflict-native")
		if err := os.WriteFile(notCalled, []byte("#!/bin/sh\n: > "+shellValue(invoked)+"\nexit 99\n"), 0700); err != nil {
			t.Fatal(err)
		}
		for _, via := range []string{"environment", "service"} {
			t.Run("gss_conflict_"+via, func(t *testing.T) {
				p := controller.NativeDumpProfile{Executable: notCalled}
				if via == "environment" {
					t.Setenv("PGGSSENCMODE", "require")
				} else {
					t.Setenv("PGGSSENCMODE", "disable")
					p.Service = "gss-conflict"
					p.ServiceFile = filepath.Join(dir, "gss-conflict.conf")
					if err := os.WriteFile(p.ServiceFile, []byte("[gss-conflict]\ngssencmode=require\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				err := failedNative("gss-conflict-"+via, p)
				d := diagnostic.Describe(err)
				if d.Class != "configuration" || !strings.HasSuffix(d.Stage, "recovery.native_gssencmode") {
					t.Fatal("wrong conflict diagnostic", err)
				}
				if _, err := os.Stat(invoked); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("incompatible transport launched native client")
				}
			})
		}
		t.Log("NATIVE_GSS_CONFLICT_NO_PUBLICATION_PASS")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".partial") {
			t.Fatal("native failure left partial artifact")
		}
	}
	if err := source.Ping(ctx); err != nil {
		t.Fatal("source unavailable after native failure", err)
	}
}
