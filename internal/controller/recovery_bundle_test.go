package controller

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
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

type dumpTestWriter func([]byte) (int, error)

func (w dumpTestWriter) Write(p []byte) (int, error) { return w(p) }

func TestNativeDumpOutputFailure(t *testing.T) {
	// A real child can report a nonzero exit even though copying its
	// stdout failed first. A fixture-only path must not leak to logs.
	const secret = "fixture-private-path"
	for _, errno := range []syscall.Errno{syscall.EFBIG, syscall.ENOSPC, syscall.EDQUOT, syscall.EACCES} {
		t.Run(errno.Error(), func(t *testing.T) {
			ctx := context.Background()
			cmd := exec.CommandContext(ctx, "sh", "-c", "printf PGDMPfixture; printf fixture-private-path >&2; exit 23")
			writeErr := &os.PathError{Op: "write", Path: secret, Err: errno}
			err := runNativeDumpCommand(ctx, cmd, dumpTestWriter(func([]byte) (int, error) { return 0, writeErr }))
			d := diagnostic.Describe(err)
			var exit *exec.ExitError
			if !errors.Is(err, errno) || !errors.As(err, &exit) || exit.ExitCode() != 23 ||
				d.Stage != "recovery.pg_dump_output" || d.Class != "system" || d.Cause != errno.Error() ||
				strings.Contains(err.Error(), secret) || !strings.Contains(string(exit.Stderr), secret) {
				t.Fatalf("lost output cause or secondary child evidence: %+v", d)
			}
		})
	}
	ctx := context.Background()
	wrappedShort := &os.PathError{Op: "write", Path: secret, Err: io.ErrShortWrite}
	partialStorage := &os.PathError{Op: "write", Path: secret, Err: syscall.ENOSPC}
	shortNil := dumpTestWriter(func(p []byte) (int, error) { return len(p) - 1, nil })
	for _, tc := range []struct {
		name         string
		writer       io.Writer
		want         error
		original     error
		class, cause string
	}{
		{"short_nil", shortNil, io.ErrShortWrite, nil, "incomplete_io", "short write"},
		{"short_explicit", dumpTestWriter(func(p []byte) (int, error) { return len(p) - 1, io.ErrShortWrite }), io.ErrShortWrite, nil, "incomplete_io", "short write"},
		{"short_wrapped", dumpTestWriter(func(p []byte) (int, error) { return len(p) - 1, wrappedShort }), io.ErrShortWrite, wrappedShort, "incomplete_io", "short write"},
		{"short_multiwriter", io.MultiWriter(io.Discard, shortNil), io.ErrShortWrite, nil, "incomplete_io", "short write"},
		{"partial_storage_error", dumpTestWriter(func(p []byte) (int, error) { return len(p) - 1, partialStorage }), syscall.ENOSPC, partialStorage, "system", syscall.ENOSPC.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.CommandContext(ctx, "sh", "-c", "printf PGDMPfixture; printf fixture-private-path >&2; exit 23")
			err := runNativeDumpCommand(ctx, cmd, tc.writer)
			d := diagnostic.Describe(err)
			var exit *exec.ExitError
			if !errors.Is(err, tc.want) || (tc.original != nil && !errors.Is(err, tc.original)) ||
				!errors.As(err, &exit) || exit.ExitCode() != 23 ||
				!strings.HasPrefix(d.Stage, "recovery.pg_dump_output") || d.Class != tc.class || d.Cause != tc.cause ||
				strings.Contains(err.Error(), secret) || strings.Contains(d.String(), secret) || !strings.Contains(string(exit.Stderr), secret) {
				t.Fatalf("lost short-write or specific storage cause, redaction or secondary child evidence: %+v", d)
			}
		})
	}
	err := runNativeDumpCommand(ctx, exec.CommandContext(ctx, "sh", "-c", "printf invalid; exit 23"), io.Discard)
	if d := diagnostic.Describe(err); d.Class != "native_tool" || !strings.Contains(d.Stage, "recovery.pg_dump_format") {
		t.Fatalf("invalid native format was hidden by child exit: %+v", d)
	}
}

func TestNativeDumpCommandTermination(t *testing.T) {
	ctx := context.Background()
	var dest bytes.Buffer
	if err := runNativeDumpCommand(ctx, exec.CommandContext(ctx, "sh", "-c", "printf PGDMPfixture"), &dest); err != nil || dest.String() != "PGDMPfixture" {
		t.Fatal("successful native stream changed", err)
	}
	for _, tc := range []struct{ script, want string }{
		{"exit 23", "exited with status 23"},
		{"kill -TERM $$", "terminated by signal terminated"},
	} {
		err := runNativeDumpCommand(ctx, exec.CommandContext(ctx, "sh", "-c", tc.script), io.Discard)
		if d := diagnostic.Describe(err); d.Stage != "recovery.pg_dump" || d.Class != "native_tool" || !strings.Contains(d.Cause, tc.want) {
			t.Fatalf("independent native termination not identified: %+v", d)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	err := runNativeDumpCommand(canceled, exec.CommandContext(canceled, "sh", "-c", "printf PGDMPfixture"), io.Discard)
	if !errors.Is(err, context.Canceled) || diagnostic.Describe(err).Class != "canceled" {
		t.Fatal("cancellation no longer identified", err)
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
