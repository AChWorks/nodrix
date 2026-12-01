package controller

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/jackc/pgx/v5"
)

func TestNativeDumpArchiveMagic(t *testing.T) {
	var dest bytes.Buffer
	w := &customDumpWriter{destination: &dest}
	for _, p := range []string{"PG", "D", "MPcontent", "more"} {
		n, err := w.Write([]byte(p))
		if err != nil || n != len(p) {
			t.Fatal("split native header", err)
		}
	}
	if w.header != len("PGDMP") || dest.String() != "PGDMPcontentmore" {
		t.Fatal("native stream altered")
	}
	invalid := &customDumpWriter{destination: io.Discard}
	if _, err := invalid.Write([]byte("unexpected output")); err == nil {
		t.Fatal("non-native dump admitted")
	}
}

func TestNativeDumpPrivatePasswordFile(t *testing.T) {
	f, err := nativePasswordFile("fixture:user", `fixture:\pass`)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := os.Lstat(f.Name()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("named credential retained")
	}
	st, err := f.Stat()
	if err != nil || st.Mode().Perm() != 0600 || !st.Mode().IsRegular() {
		t.Fatal("unprotected native password file", err)
	}
	raw, err := io.ReadAll(f)
	if err != nil || string(raw) != `*:*:*:fixture\:user:fixture\:\\pass`+"\n" {
		t.Fatal("native password-file escaping failed", err)
	}
	if f, err := nativePasswordFile("fixture", "a\nb"); err == nil || f != nil {
		t.Fatal("unrepresentable native password was silently changed")
	}
}

func TestNativeDumpDiagnosticsAndEnvironment(t *testing.T) {
	t.Setenv("PGPASSWORD", "fixture-only-password")
	t.Setenv("PGHOSTADDR", "127.0.0.2")
	t.Setenv("NODRIX_TEST_SECRET", "fixture-only-secret")
	t.Setenv("PGSSLCERT", "/fixture/cert")
	env := strings.Join(nativeDumpEnv(NativeDumpProfile{ServiceFile: "/fixture/service"}), "\n")
	for _, key := range []string{"PGPASSWORD=", "PGHOSTADDR=", "NODRIX_TEST_SECRET="} {
		if strings.Contains(env, key) {
			t.Fatal("unrelated or secret environment forwarded", key)
		}
	}
	if !strings.Contains(env, "PGSSLCERT=/fixture/cert") || !strings.Contains(env, "PGSERVICEFILE=/fixture/service") {
		t.Fatal("native authentication settings lost")
	}
	// Exercise io.Copy's normal optimized interfaces as well as Write.
	// The diagnostic must not inherit bytes.Buffer.ReadFrom.
	d := new(dumpDiagnostic)
	raw := bytes.Repeat([]byte("x"), 128*1024)
	if n, err := io.Copy(d, bytes.NewReader(raw)); err != nil || n != int64(len(raw)) || d.buffer.Len() != 16*1024 {
		t.Fatal("native diagnostic budget bypassed", err)
	}
	if quotePGValue(`a'b\c`) != `'a\'b\\c'` {
		t.Fatal("libpq identity quoting")
	}
}

// Opt-in read-only qualification against the actual recovery fixture
// source connection, not a synthetic TLS config or a Kerberos deployment.
// The companion native restore fixture executes pg_dump with the same
// production argument builder, including a conflicting prefer profile.
func TestNativeDumpTransportPolicy(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_PG_DSN")
	if dsn == "" || os.Getenv("NODRIX_TEST_RECOVERY_RESTORE_DSN") == "" {
		t.Skip("requires disposable recovery PostgreSQL source and target")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_recovery_source" {
		t.Fatal("use the dedicated recovery source fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.connect", err))
	}
	defer conn.Close(ctx)
	_, tlsSource := conn.PgConn().Conn().(*tls.Conn)
	for _, tc := range []struct {
		name, env, service string
		conflict           bool
	}{
		{name: "default"},
		{name: "environment_prefer", env: "prefer"},
		{name: "service_prefer", service: "prefer"},
		{name: "service_disable", env: "require", service: "disable"},
		{name: "service_precedence", env: "require", service: "prefer"},
		{name: "environment_require", env: "require", conflict: true},
		{name: "service_require", env: "disable", service: "require", conflict: true},
		{name: "invalid_mode", env: "invalid", conflict: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PGGSSENCMODE", tc.env)
			var profile NativeDumpProfile
			if tc.service != "" {
				profile.Service = "fixture-native"
				profile.ServiceFile = filepath.Join(t.TempDir(), "native.conf")
				if err := os.WriteFile(profile.ServiceFile, []byte("[fixture-native]\ngssencmode="+tc.service+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			settings, err := nativeProfileSettings(profile)
			if err != nil {
				t.Fatal(err)
			}
			args, err := nativeDumpConnection(conn, cfg.Database, cfg.User, profile, settings)
			if tlsSource && tc.conflict {
				d := diagnostic.Describe(err)
				if err == nil || args != "" || d.Stage != "recovery.native_gssencmode" || d.Class != "configuration" {
					t.Fatal("required TLS conflict did not return explicit configuration diagnostic", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tlsSource {
				if !strings.Contains(args, " sslmode='verify-full'") || !strings.Contains(args, " gssencmode='disable'") {
					t.Fatal("native argument builder did not preserve required TLS")
				}
			} else if strings.Contains(args, " gssencmode=") {
				t.Fatal("non-TLS connection was given a TLS-only GSS encryption override")
			}
		})
	}
	t.Logf("NATIVE_DUMP_TRANSPORT_POLICY_PASS tls_source=%t default_environment_service=checked", tlsSource)
}
