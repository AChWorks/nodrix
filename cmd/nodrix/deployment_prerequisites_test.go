package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func findInstallCheck(t *testing.T, checks []installationComponent, name string) installationComponent {
	t.Helper()
	for _, check := range checks {
		if check.Name == name {
			return check
		}
	}
	t.Fatalf("missing prerequisite check %s: %+v", name, checks)
	return installationComponent{}
}

func TestLocalInstallPrerequisitesManagementOnlyAndSelectedMissing(t *testing.T) {
	f := newInstallFixture(t)
	got, err := f.run(f.input, "install-preview")
	if err != nil || got.Prerequisites == nil || got.Prerequisites.Application == nil {
		t.Fatal(got, err)
	}
	p := got.Prerequisites
	if p.Configuration != installIdentity(f.rawConfig) || p.Application.Configuration != p.Configuration ||
		p.Application.UID != uint32(os.Geteuid()) || p.Application.GID != uint32(os.Getegid()) ||
		findInstallCheck(t, p.Checks, "service_user").State != "present" ||
		findInstallCheck(t, p.Checks, "service_group").State != "present" ||
		findInstallCheck(t, p.Checks, "systemctl").Action != "reuse_candidate" ||
		findInstallCheck(t, p.Application.Checks, "journal").State != "not_initialized" ||
		len(p.Application.Adapters) != 0 || p.Application.Database != nil {
		t.Fatalf("unexpected management-only report: %+v %+v", p, p.Application)
	}
	for _, c := range p.Application.Checks {
		if strings.Contains(c.Name, "tls") || strings.Contains(c.Name, "stl") || strings.Contains(c.Name, "postgresql") {
			t.Fatal("unconfigured component was imposed", c)
		}
	}
	var config map[string]any
	if err := json.Unmarshal(f.rawConfig, &config); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.dir, "missing-ip")
	config["logical_address_ip"] = path
	config["route_bindings"] = true
	existing := filepath.Join(f.dir, "journal")
	f.write(existing, []byte("existing journal fixture; do not open or change"), 0600)
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	f.write(f.config, raw, 0600)
	got, err = f.run(f.input, "install-preview")
	if err != nil || got.Prerequisites == nil || got.Prerequisites.Application == nil {
		t.Fatal(got, err)
	}
	app := got.Prerequisites.Application
	if findInstallCheck(t, app.Checks, "address_ip").State != "missing" ||
		findInstallCheck(t, app.Checks, "route_ip").Action != "locate_or_prepare_selected_component" ||
		findInstallCheck(t, app.Checks, "journal").State != "present" || len(app.Adapters) != 2 {
		t.Fatal(app)
	}
	for _, a := range app.Adapters {
		for _, c := range a.Checks {
			if c.State == "observed" || c.Detail != "" {
				t.Fatal("missing executable became observed or leaked native detail", a)
			}
		}
	}
	after, err := os.ReadFile(existing)
	if err != nil || string(after) != "existing journal fixture; do not open or change" {
		t.Fatal("preview modified journal", err)
	}
	f.absent(f.input.Store, f.fragment, f.reloadLog, path, existing+"-wal", existing+"-shm")
}

func TestInstallationPrerequisiteProbeIdentity(t *testing.T) {
	f := newInstallFixture(t)
	req := installationProbeRequest{Role: deployment.AgentRole, Config: f.config, Configuration: installIdentity(f.rawConfig), UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}
	run := func(req installationProbeRequest) (installationApplicationPrerequisites, error) {
		t.Helper()
		b, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err = runInstallationPrerequisiteProbe(context.Background(), bytes.NewReader(b), &out)
		var result installationApplicationPrerequisites
		if err == nil {
			if e := json.Unmarshal(out.Bytes(), &result); e != nil {
				t.Fatal(e)
			}
		}
		return result, err
	}
	got, err := run(req)
	if err != nil || got.Configuration != req.Configuration {
		t.Fatal(got, err)
	}
	bad := req
	bad.UID++
	if _, err := run(bad); err == nil {
		t.Fatal("wrong account accepted")
	}
	bad = req
	bad.Configuration = installIdentity([]byte("different configuration"))
	if _, err := run(bad); err == nil {
		t.Fatal("different configuration accepted")
	}
	f.absent(f.input.Store, f.fragment, f.reloadLog, filepath.Join(f.dir, "journal"))
}

// Exact private binary; actual local read-only inventory, not a required
// host dependency of the default unit test suite.
func TestInstallationPrerequisiteCandidateNativeIP(t *testing.T) {
	binary := os.Getenv("NODRIX_TEST_INSTALL_BINARY")
	digest := os.Getenv("NODRIX_TEST_INSTALL_SHA256")
	if binary == "" && digest == "" {
		t.Skip("select exact private candidate executable")
	}
	o, err := deployment.Observe(context.Background(), binary, nil)
	if err != nil || o.Disk.File == nil || o.Disk.File.SHA256 != digest {
		t.Fatal("candidate identity differs", err)
	}
	ip := os.Getenv("NODRIX_TEST_INSTALL_IP")
	ipDigest := os.Getenv("NODRIX_TEST_INSTALL_IP_SHA256")
	if ip != "" || ipDigest != "" {
		// Qualification may select an independently verified executable
		// extracted from an actual native package in private storage.
		if !filepath.IsAbs(ip) || ipDigest == "" {
			t.Fatal("select exact private native ip artifact and digest")
		}
		observed, err := deployment.Observe(context.Background(), ip, nil)
		if err != nil || observed.Disk.File == nil || observed.Disk.File.SHA256 != ipDigest {
			t.Fatal("selected native ip artifact differs", err)
		}
	} else {
		ip, err = exec.LookPath("ip")
		if err != nil {
			t.Skip("native ip not installed in this test environment")
		}
	}
	f := newInstallFixture(t)
	var config map[string]any
	if err := json.Unmarshal(f.rawConfig, &config); err != nil {
		t.Fatal(err)
	}
	config["logical_address_ip"] = ip
	config["route_bindings"] = true
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	f.write(f.config, raw, 0600)
	req := installationProbeRequest{Role: deployment.AgentRole, Config: f.config, Configuration: installIdentity(raw), UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}
	request, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "deployment-local", "-prerequisite-probe")
	cmd.Stdin = bytes.NewReader(request)
	out, err := cmd.Output()
	var got installationApplicationPrerequisites
	if err != nil || json.Unmarshal(out, &got) != nil || len(got.Adapters) != 2 || got.Configuration != req.Configuration {
		t.Fatal("exact candidate probe failed", err)
	}
	for _, a := range got.Adapters {
		if len(a.Checks) == 0 || a.Checks[0].State != "observed" {
			t.Fatal("actual native read-only inventory unavailable", a)
		}
	}
	t.Log("ACTUAL_CANDIDATE_CONFIGURED_IP_REUSE_PASS", ip, digest)
	f.absent(f.input.Store, f.fragment, f.reloadLog, filepath.Join(f.dir, "journal"))
}

func TestInstallationPrerequisitePostgreSQLFailureRedaction(t *testing.T) {
	f := newInstallFixture(t)
	const secret = "fixture-dsn-private-value"
	raw, err := json.Marshal(map[string]any{"dsn": "postgres://user:" + secret + "@127.0.0.1:not-a-port/db", "epoch": "fixture-epoch", "socket": filepath.Join(f.dir, "controller.sock"), "request_bytes": 100000, "request_timeout": "1s"})
	if err != nil {
		t.Fatal(err)
	}
	f.write(f.config, raw, 0600)
	got, err := inspectInstallationApplication(context.Background(), installationProbeRequest{Role: deployment.ControllerRole, Config: f.config, Configuration: installIdentity(raw), UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())})
	if err != nil || got.Database != nil || findInstallCheck(t, got.Checks, "postgresql").State != "unknown" {
		t.Fatal(got, err)
	}
	b, err := json.Marshal(got)
	if err != nil || bytes.Contains(b, []byte(secret)) {
		t.Fatal("database credential leaked")
	}
}

// Explicitly selected empty private database; the test creates only its
// synthetic relation and native test Controller schema. The preview itself
// must never initialize or change either.
func TestInstallationPrerequisitesPostgreSQL(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_INSTALL_DSN")
	if dsn == "" {
		t.Skip("select a disposable empty installation database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("selected disposable connection unavailable")
	}
	defer c.Close(ctx)
	f := newInstallFixture(t)
	const epoch = "fixture-installation-epoch"
	raw, err := json.Marshal(map[string]any{"dsn": dsn, "epoch": epoch, "socket": filepath.Join(f.dir, "controller.sock"), "request_bytes": 100000, "request_timeout": "5s"})
	if err != nil {
		t.Fatal(err)
	}
	f.write(f.config, raw, 0600)
	req := installationProbeRequest{Role: deployment.ControllerRole, Config: f.config, Configuration: installIdentity(raw), UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}
	// Exercise the exact built executable when the private qualification
	// selects it, not just the in-process helper.
	binary, digest := os.Getenv("NODRIX_TEST_INSTALL_BINARY"), os.Getenv("NODRIX_TEST_INSTALL_SHA256")
	if binary != "" || digest != "" {
		o, err := deployment.Observe(ctx, binary, nil)
		if err != nil || o.Disk.File == nil || o.Disk.File.SHA256 != digest {
			t.Fatal("candidate identity differs", err)
		}
	}
	probe := func(state string) installationApplicationPrerequisites {
		t.Helper()
		var got installationApplicationPrerequisites
		var err error
		if binary == "" {
			got, err = inspectInstallationApplication(ctx, req)
		} else {
			request, marshalErr := json.Marshal(req)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			cmd := exec.CommandContext(ctx, binary, "deployment-local", "-prerequisite-probe")
			cmd.Stdin = bytes.NewReader(request)
			var raw []byte
			raw, err = cmd.Output()
			if err == nil {
				err = json.Unmarshal(raw, &got)
			}
		}
		if err != nil || got.Database == nil || got.Database.State != state || got.Database.PostgreSQLVersion == 0 {
			t.Fatalf("expected %s: %+v %v", state, got, err)
		}
		output, err := json.Marshal(got)
		if err != nil || bytes.Contains(output, []byte(dsn)) {
			t.Fatal("selected DSN was exposed", err)
		}
		return got
	}
	var count int
	tables := func() int {
		t.Helper()
		if err := c.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	if tables() != 0 {
		t.Fatal("not the selected disposable empty database")
	}
	empty := probe("no_non_system_relations_observed")
	for _, name := range []string{"pg_dump", "pg_restore"} {
		if _, err := exec.LookPath(name); err == nil {
			check := findInstallCheck(t, empty.Checks, name)
			if check.State != "observed" || check.Version == "" {
				t.Fatal("installed native client not observed", check)
			}
		}
	}
	if tables() != 0 || empty.Database.Relations != 0 {
		t.Fatal("preview initialized the database")
	}
	if _, err = c.Exec(ctx, "CREATE TABLE public.installation_foreign_fixture(id int)"); err != nil {
		t.Fatal(err)
	}
	foreign := probe("existing_relations")
	if tables() != 1 || foreign.Database.Relations == 0 {
		t.Fatal("foreign relation changed during preview")
	}
	if _, err = c.Exec(ctx, "DROP TABLE public.installation_foreign_fixture"); err != nil {
		t.Fatal(err)
	}
	store, err := controller.Open(ctx, dsn, epoch)
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	before := tables()
	existing := probe("matching_identity")
	if existing.Database.SchemaVersion != controller.ControllerSchemaCurrent || tables() != before {
		t.Fatal("existing database changed", existing.Database)
	}
	other, err := controller.ObserveInstallationDatabase(ctx, dsn, "different-selected-epoch")
	if err != nil || other.State != "different_identity" || tables() != before {
		t.Fatal(other, err)
	}
	var observed string
	if err := c.QueryRow(ctx, "SELECT epoch FROM public.controller_identity WHERE singleton").Scan(&observed); err != nil || observed != epoch {
		t.Fatal("selected database identity changed", err)
	}
	t.Log("ACTUAL_POSTGRESQL_DISCOVERY_AND_REUSE_PASS", existing.Database.PostgreSQLVersion, before)
}

// Test the actual private child output boundary and causal decoding. No
// credential switching is attempted by this ordinary unprivileged test.
func TestInstallationProbeFailureDiagnostics(t *testing.T) {
	f := newInstallFixture(t)
	ctx := context.Background()
	req := installationProbeRequest{
		Role: deployment.AgentRole, Config: filepath.Join(f.dir, "private-missing-config"),
		Configuration: installIdentity(f.rawConfig), UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()),
	}
	in, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = runInstallationPrerequisiteProbe(ctx, bytes.NewReader(in), &out)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal("actual missing config error unavailable", err)
	}
	var child installationApplicationPrerequisites
	if err = json.Unmarshal(out.Bytes(), &child); err != nil || child.Failure == nil ||
		child.Failure.Kind != "not_found_at_selected_location" || child.Failure.Stage != "deployment.application_config_open" ||
		child.Registration != nil || bytes.Contains(out.Bytes(), []byte(req.Config)) {
		t.Fatal("private failure report differs or leaks path", err)
	}
	// Use a real exit status for the transport seam; no actual child
	// success is inferred from a nonzero exit or partial output.
	exit := exec.Command("false").Run()
	_, err = decodeInstallationProbeResult(ctx, req, out.Bytes(), exit)
	if !errors.Is(err, os.ErrNotExist) || !errors.As(err, new(*exec.ExitError)) {
		t.Fatal("child causal condition or process error lost", err)
	}
	d := diagnostic.Describe(err)
	if d.Stage != "deployment.install_account_observation/deployment.application_config_open" ||
		d.Class != child.Failure.Class || d.Cause != child.Failure.Cause {
		t.Fatal("child diagnostic lost", d)
	}
	// A distinct account failure is actionable but still an unknown
	// observation, not evidence for installing a package.
	permission := diagnostic.Wrap("deployment.enrollment_tls", os.ErrPermission)
	v := installationApplicationPrerequisites{UID: req.UID, GID: req.GID}
	failure := describeInstallationProbeFailure(permission)
	v.Failure = &failure
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	_, err = decodeInstallationProbeResult(ctx, req, raw, exit)
	if !errors.Is(err, os.ErrPermission) || describeInstallationProbeFailure(err).Kind != "permission_denied" {
		t.Fatal("permission failure lost", err)
	}
	for _, invalid := range []struct {
		name string
		body []byte
		exit error
	}{
		{"wrong_account", raw, exit},
		{"malformed", []byte("{"), exit},
		{"success_with_failure", raw, nil},
		{"failed_exec", raw, os.ErrPermission},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			selected := req
			if invalid.name == "wrong_account" {
				selected.UID++
			}
			got, err := decodeInstallationProbeResult(ctx, selected, invalid.body, invalid.exit)
			if err == nil || got.Registration != nil || got.Failure != nil {
				t.Fatal("unqualified reply became usable", err)
			}
			if invalid.name == "wrong_account" && errors.Is(err, os.ErrPermission) {
				t.Fatal("wrong account failure trusted")
			}
		})
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = decodeInstallationProbeResult(cancelled, req, raw, exit); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
}

// Actual candidate child emits a nonzero exit plus safe typed diagnostics.
// The cross-account path uses this same boundary, but distinct uid and the
// installed sandbox require their separate explicit native qualification.
func TestInstallationProbeCandidateFailure(t *testing.T) {
	binary, digest := os.Getenv("NODRIX_TEST_INSTALL_BINARY"), os.Getenv("NODRIX_TEST_INSTALL_SHA256")
	if binary == "" && digest == "" {
		t.Skip("select exact private candidate executable")
	}
	ctx := context.Background()
	o, err := deployment.Observe(ctx, binary, nil)
	if err != nil || o.Disk.File == nil || o.Disk.File.SHA256 != digest {
		t.Fatal("candidate identity differs", err)
	}
	f := newInstallFixture(t)
	req := installationProbeRequest{Role: deployment.AgentRole,
		Config: filepath.Join(f.dir, "private-missing-config"), Configuration: installIdentity(f.rawConfig),
		UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}
	in, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, binary, "deployment-local", "-prerequisite-probe")
	cmd.Stdin = bytes.NewReader(in)
	raw, processErr := cmd.Output()
	got, err := decodeInstallationProbeResult(ctx, req, raw, processErr)
	if !errors.Is(err, os.ErrNotExist) || got.Registration != nil ||
		bytes.Contains(raw, []byte(req.Config)) || diagnostic.Describe(err).Stage !=
		"deployment.install_account_observation/deployment.application_config_open" {
		t.Fatal("actual candidate failure not safely preserved", err)
	}
	t.Log("ACTUAL_CANDIDATE_PROBE_FAILURE_PASS", digest)
}

// The dedicated child mode cannot elevate an ordinary caller. The real
// root-to-nonroot drop from a 0700 executable is separately qualified
// through the selected installed SSH guest, not by changing test runner
// credentials inside the default suite.
func TestInstallationAccountProbeCannotElevate(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires an ordinary unprivileged test caller")
	}
	var out bytes.Buffer
	err := runInstallationAccountPrerequisiteProbe(context.Background(), bytes.NewReader([]byte(`{"UID":0,"GID":0}`)), &out)
	if !errors.Is(err, os.ErrPermission) || out.Len() != 0 {
		t.Fatal("unprivileged child selected an elevated account", err)
	}
}

// The optional machine listener is a different TLS identity from Agent
// management. Its material must be observed without opening a listener.
func TestInstallationPrerequisiteRemoteAccessTLS(t *testing.T) {
	f := newInstallFixture(t)
	ctx := context.Background()
	trust, err := prepareControllerTrust(ctx, trustFixturePlan(filepath.Join(f.dir, "machine-trust")))
	if err != nil {
		t.Fatal(err)
	}
	good := remoteAccessConfig{Enabled: true, Listen: "127.0.0.1:0", Cert: trust.TLS.Cert, Key: trust.TLS.Key}
	missing := good
	missing.Key = filepath.Join(f.dir, "missing-machine-key")
	mismatch := good
	mismatch.Key = trust.ClientIssuerKey
	relative := good
	relative.Cert = "not-absolute.pem"
	disabled := good
	disabled.Enabled = false
	disabled.Key = missing.Key
	for _, tc := range []struct {
		name   string
		access *remoteAccessConfig
		state  string
	}{
		{"omitted", nil, ""},
		{"disabled", &disabled, ""},
		{"valid", &good, "observed"},
		{"missing", &missing, "unknown"},
		{"mismatch", &mismatch, "unknown"},
		{"invalid_selection", &relative, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{
				"dsn":   "postgres://user@127.0.0.1:not-a-port/db",
				"epoch": "fixture-epoch", "socket": filepath.Join(f.dir, "controller.sock"),
				"request_bytes": 100000, "request_timeout": "1s",
				"tls": trust.TLS, "remote_access": tc.access,
			})
			if err != nil {
				t.Fatal(err)
			}
			f.write(f.config, raw, 0600)
			got, err := inspectInstallationApplication(ctx, installationProbeRequest{Role: deployment.ControllerRole, Config: f.config, Configuration: installIdentity(raw), UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())})
			if err != nil {
				t.Fatal(err)
			}
			if findInstallCheck(t, got.Checks, "tls_material").State != "observed" {
				t.Fatal("independent management trust affected", got.Checks)
			}
			if tc.state == "" {
				for _, check := range got.Checks {
					if strings.HasPrefix(check.Name, "remote_access_") {
						t.Fatal("disabled or absent optional listener imposed a prerequisite", check)
					}
				}
				return
			}
			check := findInstallCheck(t, got.Checks, "remote_access_tls_material")
			if check.State != tc.state {
				t.Fatal(check)
			}
			if tc.name == "missing" && findInstallCheck(t, got.Checks, "remote_access_private_key").State != "missing" {
				t.Fatal("missing key lost")
			}
		})
	}
}

// Optional migration choices remain optional, but their exact executable
// and template are discoverable like default and per-instance selections.
func TestInstallationPrerequisiteNativeMigrationTargets(t *testing.T) {
	f := newInstallFixture(t)
	path, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	template := filepath.Join(f.dir, "native-target.service")
	f.write(template, []byte("synthetic template"), 0600)
	digest := protocol.Digest([]byte("fixture"))
	present := engine.NativeArtifactSelection{Binary: path, Digest: digest, Template: template, TemplateDigest: digest}
	missing := present
	missing.Binary = filepath.Join(f.dir, "missing-native-binary")
	missing.Template = filepath.Join(f.dir, "missing-native-template")
	var r installationComponents
	r.service("backhaul", &nativeServiceConfig{MigrationTargets: []engine.NativeArtifactSelection{present, missing, present}})
	for _, tc := range []struct {
		target engine.NativeArtifactSelection
		state  string
	}{{present, "present"}, {missing, "missing"}} {
		prefix := "backhaul_migration_" + tc.target.ID()
		b := findInstallCheck(t, r.Checks, prefix+"_binary")
		u := findInstallCheck(t, r.Checks, prefix+"_template")
		if b.State != tc.state || u.State != tc.state || b.ExecutableLookup != tc.target.Binary {
			t.Fatal("migration prerequisite observation differs", b, u)
		}
		count := 0
		for _, c := range r.Checks {
			if c.Name == b.Name {
				count++
			}
		}
		if count != 1 {
			t.Fatal("duplicated selection", count)
		}
	}
}

func TestInstallationPrerequisitesObserveRetainedManagedProfiles(t *testing.T) {
	ctx := context.Background()
	path, c, raw := managedRuntimeFixture(t, "")
	m, _, err := newManagedEngineRuntime(ctx, path, c)
	if err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(filepath.Dir(path), "missing-ip")
	if err = m.retain(ctx, managedEngineProfile{Component: "network", IP: missing}); err != nil {
		t.Fatal(err)
	}
	req := installationProbeRequest{Role: deployment.AgentRole, Config: path, Configuration: installIdentity(raw), UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}
	result, err := inspectInstallationApplication(ctx, req)
	if err != nil || len(result.Adapters) != 2 {
		t.Fatal(result, err)
	}
	if check := findInstallCheck(t, result.Checks, "address_ip"); check.State != "missing" || check.Path != missing {
		t.Fatal(check)
	}
	if check := findInstallCheck(t, result.Checks, "route_ip"); check.State != "missing" || check.Path != missing {
		t.Fatal(check)
	}
	for _, file := range []string{c.Journal, c.Journal + "-wal", c.Journal + "-shm", missing} {
		if _, err = os.Stat(file); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("read-only diagnostic initialized or changed local state", file, err)
		}
	}
	// A retained profile belonging to a different identity must not be
	// reported as a verified adapter, or rewritten during observation.
	profilePath := filepath.Join(m.dir, "network", "profile.json")
	stale, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	stale = bytes.Replace(stale, []byte(`"node":"fixture"`), []byte(`"node":"other"`), 1)
	if err = os.WriteFile(profilePath, stale, 0600); err != nil {
		t.Fatal(err)
	}
	result, err = inspectInstallationApplication(ctx, req)
	if err != nil || len(result.Adapters) != 0 || findInstallCheck(t, result.Checks, "configured_adapters").State == "observed" {
		t.Fatal(result, err)
	}
	after, err := os.ReadFile(profilePath)
	if err != nil || !bytes.Equal(after, stale) {
		t.Fatal("diagnostics modified retained profile", err)
	}
}
