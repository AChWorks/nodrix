package diagnostic

import (
	"archive/zip"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"syscall"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestDiagnosticCauseAndTargetedRedaction(t *testing.T) {
	const secret = "fixture-secret-never-log"
	pg := &pgconn.PgError{Code: "23514", Message: secret, Detail: secret, Hint: secret, InternalQuery: secret, Where: secret,
		TableName: "telemetry_observations", ConstraintName: "fixture_no_seven", ColumnName: "bad " + secret}
	err := Wrap("controller.request", Wrap("telemetry.insert_observation", pg))
	var original *pgconn.PgError
	if !errors.As(err, &original) || original != pg {
		t.Fatal("lost exact causal error")
	}
	d := Describe(err)
	if d.Stage != "controller.request/telemetry.insert_observation" || d.Class != "database_constraint" || d.SQLState != "23514" ||
		d.Cause != "check constraint violated" || d.Table != "telemetry_observations" || d.Constraint != "fixture_no_seven" || d.Column != "" ||
		d.ErrorType != "*pgconn.PgError" {
		t.Fatalf("incomplete diagnostic %+v", d)
	}
	for _, value := range []string{fmt.Sprint(err), fmt.Sprint(d.Attrs())} {
		if strings.Contains(value, secret) {
			t.Fatalf("sensitive driver data leaked: %s", value)
		}
	}
	// DSN parse errors may retain the exact original connection string.
	_, parseErr := pgconn.ParseConfig("postgres://user:" + secret + "@localhost:not-a-port/db")
	if parseErr == nil {
		t.Fatal("fixture DSN unexpectedly valid")
	}
	err = Wrap("controller.database.parse_config", parseErr)
	if d = Describe(err); d.Class != "configuration" || !strings.Contains(d.Cause, "connection configuration") || strings.Contains(err.Error(), secret) {
		t.Fatalf("bad DSN diagnostic %+v", d)
	}
	var parse *pgconn.ParseConfigError
	if !errors.As(err, &parse) || !strings.Contains(parse.ConnString, secret) {
		t.Fatal("lost original parse cause")
	}
	// Generic upstream errors are not declared safe merely because they
	// implement error. Authored validation detail remains meaningful.
	raw := errors.New(secret)
	err = WithDetail("validate", "validation", "invalid field structure", raw)
	if !errors.Is(err, raw) || Describe(err).Cause != "invalid field structure" || strings.Contains(err.Error(), secret) {
		t.Fatal("authored detail lost cause or exposed input")
	}
	known := errors.New("positive freshness policy required")
	if got := Describe(Known("validate", "validation", known)); got.Cause != known.Error() {
		t.Fatal(got)
	}
	if strings.Contains(Wrap("upstream", raw).Error(), secret) {
		t.Fatal("unclassified upstream text exposed")
	}
}
func TestDiagnosticClasses(t *testing.T) {
	cases := []struct {
		err                error
		class, cause, code string
	}{
		{context.Canceled, "canceled", "operation canceled", ""},
		{context.DeadlineExceeded, "timeout", "operation deadline exceeded", ""},
		{&pgconn.PgError{Code: "55P03"}, "database_lock", "database lock unavailable", "55P03"},
		{&pgconn.PgError{Code: "57014"}, "database_canceled", "database canceled query", "57014"},
		{&pgconn.PgError{Code: "42501"}, "database_authorization", "database permission denied", "42501"},
		{&pgconn.PgError{Code: "53100"}, "database_capacity", "database disk full", "53100"},
		{&pgconn.PgError{Code: "ZZ999"}, "database", "PostgreSQL rejected the operation", "ZZ999"},
		{&pgconn.PgError{Code: "unsafe raw code"}, "database", "PostgreSQL rejected the operation", ""},
		{syscall.ECONNREFUSED, "system", "connection refused", ""},
		{io.ErrShortWrite, "incomplete_io", "short write", ""},
		{fmt.Errorf("fixture-secret: %w", io.ErrShortWrite), "incomplete_io", "short write", ""},
		{errors.Join(io.ErrShortWrite, syscall.ENOSPC), "system", "no space left on device", ""},
		{x509.UnknownAuthorityError{}, "tls_verification", "certificate authority not trusted", ""},
		{&json.SyntaxError{Offset: 42}, "invalid_json", "invalid JSON at byte 42", ""},
	}
	for _, tc := range cases {
		e := Wrap("fixture.stage", tc.err)
		d := Describe(e)
		if d.Stage != "fixture.stage" || d.Class != tc.class || d.Cause != tc.cause || d.SQLState != tc.code || !errors.Is(e, tc.err) {
			t.Errorf("got %+v for %T", d, tc.err)
		}
	}
	if Wrap("ignored", nil) != nil || Known("ignored", "validation", nil) != nil {
		t.Fatal("nil converted to error")
	}
}
func TestDiagnosticRequestID(t *testing.T) {
	a, b := NewRequestID(), NewRequestID()
	if a == b || !ValidRequestID(a) || !ValidRequestID(b) || ValidRequestID("") || ValidRequestID(strings.ToUpper(a)) || ValidRequestID(a+"1") || ValidRequestID("fixture-raw-secret") {
		t.Fatal("invalid correlation identity")
	}
}

func TestZIPFailureDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{zip.ErrFormat, "invalid or incomplete ZIP"},
		{zip.ErrChecksum, "ZIP checksum mismatch"},
	} {
		err := Wrap("import", fmt.Errorf("private filename: %w", tc.err))
		d := Describe(err)
		if d.Stage != "import" || d.Class != "validation" || !strings.Contains(d.Cause, tc.want) || strings.Contains(d.String(), "private") || !errors.Is(err, tc.err) {
			t.Fatalf("unexpected ZIP diagnostic: %+v", d)
		}
		if d := Describe(errors.New(tc.err.Error())); d.Class != "internal_error" {
			t.Fatalf("untyped error misclassified: %+v", d)
		}
	}
}
