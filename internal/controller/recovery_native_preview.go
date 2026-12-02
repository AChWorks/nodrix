package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/jackc/pgx/v5"
)

// RestoreNativeProfile is independently selected trusted local destination
// input, never the source archive's native service reference. The optional
// executable is a psql-compatible client, not the restore program.
type RestoreNativeProfile struct {
	Psql, Service, ServiceFile string
}

type RestoreNativeObservation struct {
	State      string    `json:"state"`
	ObservedAt time.Time `json:"observed_at"`
	TLS        *bool     `json:"tls,omitempty"`
	Stage      string    `json:"stage,omitempty"`
	Class      string    `json:"class,omitempty"`
	SQLState   string    `json:"sqlstate,omitempty"`
	ExitCode   *int      `json:"exit_code,omitempty"`
	cause      error
}

// Failure preserves the protected causal error for an authorized local
// diagnostic consumer. Only its diagnostic wrapper is safe for general
// display; an underlying ExitError.Stderr can contain private values.
// It is deliberately not part of JSON or a general-purpose log.
func (o RestoreNativeObservation) Failure() error { return o.cause }

// Observe one actual native-client authentication and role-selection
// session at the explicitly chosen, already observed target. A successful
// read-only psql session does not prove pg_restore compatibility, restore
// privileges, exclusive writer ownership or cluster identity through a proxy.
func observeNativeRestoreConnection(ctx context.Context, conn *pgx.Conn, target *RestoreTarget, profile RestoreNativeProfile) (RestoreNativeObservation, error) {
	executable := profile.Psql
	if executable == "" {
		executable = "psql"
	}
	path, err := exec.LookPath(executable)
	if err != nil {
		return RestoreNativeObservation{}, diagnostic.WithDetail("recovery.preview.find_psql", "configuration", "compatible PostgreSQL psql executable is required for native connection observation", err)
	}
	native := NativeDumpProfile{Service: profile.Service, ServiceFile: profile.ServiceFile}
	connection, pass, err := prepareNativeRecoveryConnection(conn, target.Database, target.Connection.Login, native)
	if err != nil {
		return RestoreNativeObservation{}, err
	}
	if pass != nil {
		defer pass.Close()
	}
	// The role is the independently observed destination's effective
	// role, quoted as an identifier. No source catalog text enters SQL.
	query := "BEGIN READ ONLY; SET LOCAL search_path = pg_catalog; SET LOCAL ROLE " +
		pgx.Identifier{target.Connection.EffectiveRole}.Sanitize() +
		`; SELECT json_build_object('database',current_database(),'database_oid',(SELECT oid::bigint FROM pg_catalog.pg_database WHERE datname=current_database()),'login',session_user,
        'role',current_user,'version',current_setting('server_version_num')::integer,
        'read_only',current_setting('transaction_read_only')='on',
        'tls',(SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid=pg_backend_pid())); ROLLBACK;`
	cmd := exec.CommandContext(ctx, path, "--no-psqlrc", "--no-password", "--quiet", "--tuples-only", "--no-align", "--set=ON_ERROR_STOP=1", "--dbname="+connection, "--command="+query)
	cmd.Env = nativeDumpEnv(native)
	if pass != nil {
		cmd.ExtraFiles = []*os.File{pass}
	}
	var stdout bytes.Buffer
	stderr := new(dumpDiagnostic)
	cmd.Stdout, cmd.Stderr = &stdout, stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			exit.Stderr = stderr.buffer.Bytes()
		}
		if ctx.Err() != nil {
			return RestoreNativeObservation{}, diagnostic.Wrap("recovery.preview.psql", errors.Join(ctx.Err(), err))
		}
		if exit != nil {
			return RestoreNativeObservation{}, diagnostic.WithDetail("recovery.preview.psql", "native_tool", fmt.Sprintf("psql exited with status %d; verify destination native authentication, trust and client compatibility", exit.ExitCode()), exit)
		}
		return RestoreNativeObservation{}, diagnostic.Wrap("recovery.preview.psql", err)
	}
	var got struct {
		Database    string `json:"database"`
		DatabaseOID uint32 `json:"database_oid"`
		Login       string `json:"login"`
		Role        string `json:"role"`
		Version     int    `json:"version"`
		ReadOnly    bool   `json:"read_only"`
		TLS         *bool  `json:"tls"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		return RestoreNativeObservation{}, diagnostic.Wrap("recovery.preview.psql_result", err)
	}
	if got.Database != target.Database || got.DatabaseOID != target.DatabaseOID || got.Login != target.Connection.Login ||
		got.Role != target.Connection.EffectiveRole || got.Version != target.PostgreSQLVersion || !got.ReadOnly ||
		got.TLS == nil || (target.Connection.SourceSSLPolicy != "disable" && !*got.TLS) {
		return RestoreNativeObservation{}, diagnostic.Known("recovery.preview.psql_identity", "conflict", errors.New("native client did not reproduce the observed target identity/read-only session and required TLS transport"))
	}
	return RestoreNativeObservation{State: "observed", TLS: got.TLS, ObservedAt: time.Now().UTC()}, nil
}
