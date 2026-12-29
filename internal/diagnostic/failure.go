// Package diagnostic preserves causal errors and supplies safe operational
// summaries at log/API boundaries. Never stringify driver payloads, DSNs,
// upstream bodies or arbitrary input as a substitute for diagnostics.
package diagnostic

import (
	"archive/zip"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const RequestIDHeader = "X-Request-ID"
const FailureClassHeader = "X-Nodrix-Failure-Class"

// Correlation ID format is 128 random bits encoded as lowercase hex.
// This is an identifier format, not a product/fleet/request limit.
func NewRequestID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
func ValidRequestID(id string) bool {
	if len(id) != 32 || strings.ToLower(id) != id {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

type failure struct {
	stage, class, detail string
	cause                error
}

// Wrap records a developer-defined stage, preserving the original error
// for errors.Is/As. Its text is the safe diagnostic, not raw driver text.
func Wrap(stage string, err error) error {
	if err == nil {
		return nil
	}
	return &failure{stage: stage, cause: err}
}

// Known is for application-authored static, input-independent errors ONLY.
// Use Wrap for driver, external, parser and other potentially sensitive
// errors. Do not mark a formatted upstream message as safe.
func Known(stage, class string, err error) error {
	if err == nil {
		return nil
	}
	return WithDetail(stage, class, err.Error(), err)
}

// WithDetail records a deliberately safe authored description while
// preserving the exact original, potentially sensitive error.
func WithDetail(stage, class, detail string, err error) error {
	if err == nil {
		return nil
	}
	return &failure{stage: stage, class: class, detail: detail, cause: err}
}

func (e *failure) Unwrap() error { return e.cause }
func (e *failure) Error() string { return Describe(e).String() }

type Details struct {
	Stage, Class, Cause, SQLState, ErrorType string
	Table, Column, Constraint                string
	RequestBytesLimit                        *int64
}

func (d Details) String() string {
	s := d.Class + ": " + d.Cause
	if d.SQLState != "" {
		s += " (SQLSTATE " + d.SQLState + ")"
	}
	if d.Stage != "" {
		s = d.Stage + ": " + s
	}
	return s
}

func (d Details) Attrs() []any {
	a := []any{"stage", d.Stage, "class", d.Class, "cause", d.Cause, "error_type", d.ErrorType}
	if d.SQLState != "" {
		a = append(a, "sqlstate", d.SQLState)
	}
	if d.RequestBytesLimit != nil {
		a = append(a, "request_bytes_limit", *d.RequestBytesLimit)
	}
	for _, v := range []struct{ key, value string }{{"table", d.Table}, {"column", d.Column}, {"constraint", d.Constraint}} {
		if v.value != "" {
			a = append(a, v.key, v.value)
		}
	}
	return a
}

// Describe classifies underlying errors without logging arbitrary error
// messages. PostgreSQL error messages/detail/hint/query can contain data
// values; preserve precise stage and SQLSTATE instead. The wrapped cause
// remains available for typed inspection.
func Describe(err error) Details {
	d := Details{Class: "internal_error", Cause: "unexpected failure; inspect stage and error type"}
	var stages []string
	var f *failure
	for current := err; errors.As(current, &f); current = f.cause {
		stages = append(stages, f.stage)
		if f.class != "" && d.Class == "internal_error" {
			d.Class, d.Cause = f.class, f.detail
		}
	}
	d.Stage = strings.Join(stages, "/")
	if err == nil {
		return Details{}
	}
	// Preserve concrete type of the deepest single causal error.
	root := err
	for errors.Unwrap(root) != nil {
		root = errors.Unwrap(root)
	}
	d.ErrorType = fmt.Sprintf("%T", root)
	if d.Class != "internal_error" {
		return d
	}
	var envelope *http.MaxBytesError
	var pg *pgconn.PgError
	var parse *pgconn.ParseConfigError
	var connect *pgconn.ConnectError
	var dns *net.DNSError
	var timeout net.Error
	var errno syscall.Errno
	var syntax *json.SyntaxError
	var mismatch *json.UnmarshalTypeError
	var unknownCA x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalidCert x509.CertificateInvalidError
	var verification *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	switch {
	case errors.Is(err, context.Canceled):
		d.Class, d.Cause = "canceled", "operation canceled"
	case errors.Is(err, context.DeadlineExceeded) || pgconn.Timeout(err):
		d.Class, d.Cause = "timeout", "operation deadline exceeded"
	case errors.As(err, &envelope):
		d.Class, d.Cause = "request_envelope", fmt.Sprintf("request body exceeds configured request_bytes (%d bytes)", envelope.Limit)
		limit := envelope.Limit
		d.RequestBytesLimit = &limit
	case errors.As(err, &pg):
		d.Class, d.Cause = "database", "PostgreSQL rejected the operation"
		if validSQLState(pg.Code) {
			d.SQLState = pg.Code
			d.Class, d.Cause = sqlCondition(pg.Code)
		}
		// PostgreSQL provides these fields as identifiers, separately
		// from value-bearing Message/Detail/Hint/Query. The NODRIX
		// database owns its schema; retain conventional identifiers
		// without admitting arbitrary diagnostic text.
		d.Table = safeIdentifier(pg.TableName)
		d.Column = safeIdentifier(pg.ColumnName)
		d.Constraint = safeIdentifier(pg.ConstraintName)
	case errors.As(err, &parse):
		d.Class, d.Cause = "configuration", "invalid PostgreSQL connection configuration"
	case errors.Is(err, pgx.ErrNoRows):
		d.Class, d.Cause = "not_found", "expected database row not found"
	case errors.Is(err, pgconn.ErrConnClosed):
		d.Class, d.Cause = "database_connection", "database connection closed"
	case errors.As(err, &unknownCA):
		d.Class, d.Cause = "tls_verification", "certificate authority not trusted"
	case errors.As(err, &hostname):
		d.Class, d.Cause = "tls_verification", "certificate does not match configured server name"
	case errors.As(err, &invalidCert):
		d.Class, d.Cause = "tls_verification", "certificate invalid for verification policy"
		if invalidCert.Reason == x509.Expired {
			d.Cause = "certificate expired or not yet valid"
		}
	case errors.As(err, &verification):
		d.Class, d.Cause = "tls_verification", "certificate verification failed"
	case errors.As(err, &record):
		d.Class, d.Cause = "tls_protocol", "invalid TLS record or non-TLS endpoint"
	case errors.As(err, &dns):
		d.Class, d.Cause = "network", "DNS resolution failed"
	case errors.As(err, &timeout) && timeout.Timeout():
		d.Class, d.Cause = "timeout", "network operation timed out"
	case errors.As(err, &errno):
		d.Class, d.Cause = "system", errno.Error()
	case errors.As(err, &connect):
		d.Class, d.Cause = "database_connection", "PostgreSQL connection could not be established"
	case errors.As(err, &syntax):
		d.Class, d.Cause = "invalid_json", fmt.Sprintf("invalid JSON at byte %d", syntax.Offset)
	case errors.As(err, &mismatch):
		d.Class, d.Cause = "invalid_json", fmt.Sprintf("unexpected JSON value type at byte %d", mismatch.Offset)
	case errors.Is(err, zip.ErrFormat):
		d.Class, d.Cause = "validation", "invalid or incomplete ZIP archive. Select a complete ZIP file and try again"
	case errors.Is(err, zip.ErrChecksum):
		d.Class, d.Cause = "validation", "ZIP checksum mismatch. Obtain an intact copy and try again"
	case errors.Is(err, io.ErrShortWrite):
		d.Class, d.Cause = "incomplete_io", "short write"
	case errors.Is(err, io.ErrUnexpectedEOF):
		d.Class, d.Cause = "incomplete_io", "unexpected end of input"
	case errors.Is(err, io.EOF):
		d.Class, d.Cause = "incomplete_io", "end of input"
	}
	return d
}

func safeIdentifier(s string) string {
	for i, r := range s {
		if !(r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || i > 0 && r >= '0' && r <= '9') {
			return ""
		}
	}
	return s
}

func validSQLState(code string) bool {
	if len(code) != 5 {
		return false
	} // intrinsic PostgreSQL SQLSTATE width
	for _, r := range code {
		if !(r >= '0' && r <= '9' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

func sqlCondition(code string) (string, string) {
	switch code {
	case "55P03":
		return "database_lock", "database lock unavailable"
	case "57014":
		return "database_canceled", "database canceled query"
	case "23505":
		return "database_constraint", "unique constraint violated"
	case "23503":
		return "database_constraint", "foreign key constraint violated"
	case "23502":
		return "database_constraint", "required database value missing"
	case "23514":
		return "database_constraint", "check constraint violated"
	case "40001":
		return "database_transaction", "serialization failure"
	case "40P01":
		return "database_transaction", "deadlock detected"
	case "42501":
		return "database_authorization", "database permission denied"
	case "42P01":
		return "database_schema", "required relation not found"
	case "42703":
		return "database_schema", "required column not found"
	case "28P01":
		return "database_authorization", "database authentication failed"
	case "3D000":
		return "database_configuration", "database does not exist"
	case "53100":
		return "database_capacity", "database disk full"
	case "53200":
		return "database_capacity", "database out of memory"
	case "53300":
		return "database_capacity", "database connection capacity exhausted"
	case "57P01":
		return "database_connection", "database shutting down"
	}
	switch code[:2] {
	case "08":
		return "database_connection", "database connection failure"
	case "22":
		return "database_data", "invalid database value or conversion"
	case "23":
		return "database_constraint", "database integrity constraint violated"
	case "28":
		return "database_authorization", "database authorization failed"
	case "40":
		return "database_transaction", "database transaction rolled back"
	case "42":
		return "database_schema", "database statement, schema or access error"
	case "53":
		return "database_capacity", "insufficient database resources"
	}
	return "database", "PostgreSQL rejected the operation"
}
