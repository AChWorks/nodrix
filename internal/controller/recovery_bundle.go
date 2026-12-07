package controller

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgservicefile"
	"github.com/jackc/pgx/v5"
)

// NativeDumpProfile supplies compatible libpq-specific settings, e.g. the
// native client CA/certificate paths or service credentials. It is trusted
// local runtime configuration, not archive-controlled input. The observed
// connection supplies the exact database, endpoint and login; backup also
// pins the exported snapshot. Executable selects the native tool for the
// calling operation (pg_dump or pg_restore). Ordinary local/password
// connections do not require a service file.
type NativeDumpProfile struct {
	Executable  string
	Service     string
	ServiceFile string
}

// BackupOptions separates source native-client configuration from the
// independently selected history scope. Zero scope exports all data.
type BackupOptions struct {
	Native       NativeDumpProfile
	HistoryScope recovery.BackupHistoryScope
}

// Read the optional additive writer column without executing a schema
// migration. Older initialized version-1 databases legitimately lack it;
// a recovered version-2 identity must still carry its selected generation.
// This expression is shared by the selected-source observation and the
// actual exported snapshot, so a missing column cannot force an upgrade.
const backupWriterColumn = "to_jsonb(i)->>'writer_generation'"

func backupWriterIdentity(version int, selected *string) (string, error) {
	if selected == nil {
		if !controllerSchemaBound(version) {
			return "", nil
		}
		return "", writerConflict("backup_generation", "selected Controller schema lacks its required writer identity")
	}
	generation := *selected
	if !protocol.ValidWriterGeneration(generation) || (!controllerSchemaBound(version) && generation != "") || (controllerSchemaBound(version) && generation == "") {
		return "", writerConflict("backup_generation", "selected Controller schema and writer identity disagree")
	}
	return generation, nil
}

// CreateRecoveryBundle captures the Controller database, including
// retained history by default, stream frontiers, identity seed, fences and operation
// receipts. PostgreSQL exports a repeatable-read snapshot to its native
// dump tool. It does not pause Agents, take over claims or mutate a writer.
// Material must be the coherent captured runtime config/trust generation.
// No restore/activation is exposed by this operation.
func (s *Store) CreateRecoveryBundle(ctx context.Context, destination string, material recovery.Material, options BackupOptions) (recovery.Manifest, error) {
	r, err := s.createRecoveryBundleWithReceipt(ctx, destination, material, options)
	return r.Manifest, err
}

func (s *Store) createRecoveryBundleWithReceipt(ctx context.Context, destination string, material recovery.Material, options BackupOptions) (recovery.ArchiveReceipt, error) {
	if !options.HistoryScope.Valid() {
		return recovery.ArchiveReceipt{}, diagnostic.Known("recovery.history_scope", "validation", errors.New("unsupported backup history scope"))
	}
	profile := options.Native
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return recovery.ArchiveReceipt{}, diagnostic.Wrap("recovery.begin_snapshot", err)
	}
	defer tx.Rollback(ctx)
	var metadata recovery.Snapshot
	var snapshot, user, role string
	var selectedGeneration *string
	err = tx.QueryRow(ctx, `SELECT epoch,schema_version,current_setting('server_version_num')::integer,
		current_database(),transaction_timestamp(),pg_export_snapshot(),session_user,current_user,`+backupWriterColumn+`
		FROM public.controller_identity i WHERE singleton`).Scan(&metadata.Epoch, &metadata.SchemaVersion, &metadata.PostgreSQLVersion,
		&metadata.Database, &metadata.StartedAt, &snapshot, &user, &role, &selectedGeneration)
	if err != nil {
		return recovery.ArchiveReceipt{}, diagnostic.Wrap("recovery.export_snapshot", err)
	}
	writerGeneration, err := backupWriterIdentity(metadata.SchemaVersion, selectedGeneration)
	if err != nil {
		return recovery.ArchiveReceipt{}, err
	}
	if metadata.Epoch != s.epoch || writerGeneration != s.writerGeneration {
		return recovery.ArchiveReceipt{}, diagnostic.Known("recovery.snapshot_epoch", "conflict", errors.New("live Store and snapshot identity differ"))
	}
	if writerGeneration != "" {
		key, err := writerKeyFromPEM(material.Certificate)
		if err != nil {
			return recovery.ArchiveReceipt{}, err
		}
		if key != writerGeneration {
			return recovery.ArchiveReceipt{}, writerConflict("backup_generation", "loaded recovery certificate differs from the current writer binding")
		}
	}
	metadata.StartedAt = metadata.StartedAt.UTC()
	if options.HistoryScope == recovery.WithoutTelemetryHistory {
		omitted, err := observeTelemetryOmission(ctx, tx)
		if err != nil {
			return recovery.ArchiveReceipt{}, err
		}
		metadata.OmittedTelemetryObservations = &omitted
	}
	material.References, err = sshRecoveryReferences(ctx, tx, material.References)
	if err != nil {
		return recovery.ArchiveReceipt{}, err
	}
	metadata.Dependencies, err = recoveryDependencies(ctx, tx, user, role, profile)
	if err != nil {
		return recovery.ArchiveReceipt{}, err
	}
	return recovery.CreateWithReceipt(ctx, destination, metadata, material, func(ctx context.Context, w io.Writer) error {
		if err := runNativeDump(ctx, tx.Conn(), metadata.Database, user, role, snapshot, options, w); err != nil {
			return err
		}
		// Keep the exporter open until pg_dump completes, then release it
		// before committing the filesystem artifact.
		return diagnostic.Wrap("recovery.end_snapshot", tx.Commit(ctx))
	})
}

// libpq keyword quoting is only applied to nonsecret connection identity
// fields. Passwords are never command arguments or environment values.
func quotePGValue(value string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, "'", `\'`).Replace(value) + "'"
}
func appendPGSetting(parts []string, key, value string) []string {
	return append(parts, key+"="+quotePGValue(value))
}

// Preserve actual encryption and certificate verification of the source
// connection. A native profile may specify stronger policy and its CA/key
// files; an unavailable compatible native client fails rather than silently
// falling back to weaker verification.
func sourceSSLMode(conn *pgx.Conn) (mode, host string) {
	t, ok := conn.PgConn().Conn().(*tls.Conn)
	if !ok {
		return "disable", ""
	}
	state := t.ConnectionState()
	cfg := conn.Config()
	configs := []*tls.Config{cfg.TLSConfig}
	for _, fallback := range cfg.Fallbacks {
		configs = append(configs, fallback.TLSConfig)
	}
	host = state.ServerName
	if host == "" && len(state.VerifiedChains) > 0 && len(state.PeerCertificates) > 0 {
		// Go intentionally omits IP literals from SNI. Recover the
		// configured verified identity, preferring the connected IP
		// when the connection used a fallback configuration.
		for _, candidate := range configs {
			if candidate == nil || candidate.InsecureSkipVerify || candidate.ServerName == "" ||
				state.PeerCertificates[0].VerifyHostname(candidate.ServerName) != nil {
				continue
			}
			if host == "" {
				host = candidate.ServerName
			}
			if addr, ok := t.RemoteAddr().(*net.TCPAddr); ok && net.ParseIP(candidate.ServerName).Equal(addr.IP) {
				host = candidate.ServerName
				break
			}
		}
	}
	if len(state.VerifiedChains) > 0 {
		return "verify-full", host
	}
	// pgx implements verify-ca via a custom peer certificate verifier.
	// When the selected fallback isn't exposed, preserve the strongest
	// configured verification instead of silently discarding it.
	mode = "require"
	for _, candidate := range configs {
		if candidate == nil {
			continue
		}
		needed := "require"
		if !candidate.InsecureSkipVerify {
			needed = "verify-full"
		} else if candidate.VerifyPeerCertificate != nil || candidate.VerifyConnection != nil {
			needed = "verify-ca"
		}
		if sslStrength(needed) > sslStrength(mode) {
			mode = needed
		}
	}
	return mode, host
}
func sslStrength(mode string) int {
	switch mode {
	case "disable":
		return 0
	case "allow", "prefer":
		return 1
	case "require":
		return 2
	case "verify-ca":
		return 3
	case "verify-full":
		return 4
	default:
		return -1
	}
}

func nativeProfileSettings(profile NativeDumpProfile) (map[string]string, error) {
	if profile.Service == "" && profile.ServiceFile == "" {
		return nil, nil
	}
	if profile.Service == "" || profile.ServiceFile == "" {
		return nil, diagnostic.Known("recovery.native_profile", "configuration", errors.New("supply both native service name and service file when using a service profile"))
	}
	f, err := pgservicefile.ReadServicefile(profile.ServiceFile)
	if err != nil {
		return nil, diagnostic.Wrap("recovery.native_service_file", err)
	}
	service, err := f.GetService(profile.Service)
	if err != nil {
		return nil, diagnostic.WithDetail("recovery.native_service", "configuration", "configured native service is missing", err)
	}
	return service.Settings, nil
}

// Build native arguments from the actual live connection rather than
// copying an arbitrary DSN to the process list. The native service is
// allowed to supply authentication/verification options but not redirect
// the snapshot to another database, endpoint or role.
func nativeDumpConnection(conn *pgx.Conn, database, user string, profile NativeDumpProfile, settings map[string]string) (string, error) {
	var parts []string
	if profile.Service != "" {
		parts = appendPGSetting(parts, "service", profile.Service)
	}
	parts = appendPGSetting(parts, "dbname", database)
	parts = appendPGSetting(parts, "user", user)
	mode, verifiedHost := sourceSSLMode(conn)
	if nativeMode := settings["sslmode"]; nativeMode != "" {
		if sslStrength(nativeMode) < 0 {
			return "", diagnostic.Known("recovery.native_sslmode", "configuration", errors.New("invalid native PostgreSQL SSL mode"))
		}
		if sslStrength(nativeMode) > sslStrength(mode) {
			mode = nativeMode
		}
	} else if envMode := os.Getenv("PGSSLMODE"); sslStrength(envMode) > sslStrength(mode) {
		mode = envMode
	}
	var port int
	switch addr := conn.PgConn().Conn().RemoteAddr().(type) {
	case *net.UnixAddr:
		// pgx connects to the concrete PostgreSQL socket file. Derive
		// native directory and port from that endpoint, not from PATH,
		// the current working directory or libpq's default cluster.
		const prefix = ".s.PGSQL."
		base := filepath.Base(addr.Name)
		p, err := strconv.ParseUint(strings.TrimPrefix(base, prefix), 10, 16)
		if !strings.HasPrefix(base, prefix) || err != nil || p == 0 {
			return "", diagnostic.Known("recovery.native_socket", "configuration", errors.New("cannot identify the connected PostgreSQL Unix socket"))
		}
		port = int(p)
		parts = appendPGSetting(parts, "host", filepath.Dir(addr.Name))
		parts = appendPGSetting(parts, "hostaddr", "")
	case *net.TCPAddr:
		// libpq prefers GSS encryption to TLS even with sslmode=verify-full.
		// Bind the required TLS transport explicitly, not just its SSL mode.
		// A native service setting takes precedence over the environment;
		// a required alternative transport is an incompatible policy, not
		// permission to silently replace either trust mechanism. This does
		// not disable GSS authentication over TLS or affect Unix sockets.
		if sslStrength(mode) >= sslStrength("require") {
			gssMode := settings["gssencmode"]
			if gssMode == "" {
				gssMode = os.Getenv("PGGSSENCMODE")
			}
			switch gssMode {
			case "", "prefer", "disable":
				parts = appendPGSetting(parts, "gssencmode", "disable")
			case "require":
				return "", diagnostic.Known("recovery.native_gssencmode", "configuration", errors.New("native PostgreSQL GSS encryption requirement conflicts with required TLS transport"))
			default:
				return "", diagnostic.Known("recovery.native_gssencmode", "configuration", errors.New("invalid native PostgreSQL GSS encryption mode"))
			}
		}
		port = addr.Port
		host := verifiedHost
		if host == "" {
			host = settings["host"]
		}
		if host == "" {
			host = conn.Config().Host
		}
		if host == "" {
			host = addr.IP.String()
		}
		ip := addr.IP.String()
		if addr.Zone != "" {
			ip += "%" + addr.Zone
		}
		parts = appendPGSetting(parts, "host", host)
		parts = appendPGSetting(parts, "hostaddr", ip)
	default:
		return "", diagnostic.Known("recovery.native_endpoint", "configuration", errors.New("native PostgreSQL operation requires a connected Unix or TCP endpoint"))
	}
	parts = appendPGSetting(parts, "port", strconv.Itoa(port))
	parts = appendPGSetting(parts, "sslmode", mode)
	// Preserve explicitly configured authentication/transport requirements
	// of the live Store. Native clients that cannot implement them
	// fail with their real compatibility error, not a weaker retry.
	cfg := conn.Config()
	if cfg.ChannelBinding == "require" {
		parts = appendPGSetting(parts, "channel_binding", cfg.ChannelBinding)
	}
	if cfg.RequireAuth != "" {
		parts = appendPGSetting(parts, "require_auth", cfg.RequireAuth)
	}
	if cfg.SSLNegotiation == "direct" {
		parts = appendPGSetting(parts, "sslnegotiation", cfg.SSLNegotiation)
	}
	return strings.Join(parts, " "), nil
}

// Native diagnostic output can contain arbitrary database values. Keep a
// bounded prefix on the causal ExitError for protected inspection, not in
// general API/log text. This is a diagnostic bound, never a dump-size limit.
type dumpDiagnostic struct{ buffer bytes.Buffer }

func (d *dumpDiagnostic) Write(p []byte) (int, error) {
	const budget = 16 * 1024
	n := len(p)
	if remaining := budget - d.buffer.Len(); remaining > 0 {
		_, _ = d.buffer.Write(p[:min(remaining, len(p))])
	}
	return n, nil
}

func escapePGPass(v string) string {
	return strings.NewReplacer(`\`, `\\`, ":", `\:`).Replace(v)
}

// Reuse the Store's password without a secret argv/environment or a
// named temporary credential left behind by a process crash. The native
// client reads a private unlinked regular file through its inherited fd.
// A native service can supply other authentication material independently.
func nativePasswordFile(user, password string) (*os.File, error) {
	if password == "" {
		return nil, nil
	}
	if strings.ContainsAny(user+password, "\r\n") {
		return nil, diagnostic.Known("recovery.native_password", "configuration", errors.New("password cannot be represented in native password-file format; configure compatible native service authentication"))
	}
	f, err := os.CreateTemp("", "nodrix-recovery-pgpass-")
	if err != nil {
		return nil, diagnostic.Wrap("recovery.create_password_file", err)
	}
	if err = os.Remove(f.Name()); err != nil {
		f.Close()
		return nil, diagnostic.Wrap("recovery.unlink_password_file", err)
	}
	// This file is inherited only by one native invocation already
	// pinned to the exact observed endpoint, database and user.
	if _, err = fmt.Fprintf(f, "*:*:*:%s:%s\n", escapePGPass(user), escapePGPass(password)); err != nil {
		f.Close()
		return nil, diagnostic.Wrap("recovery.write_password_file", err)
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, diagnostic.Wrap("recovery.rewind_password_file", err)
	}
	return f, nil
}

func nativeDumpEnv(profile NativeDumpProfile) []string {
	// Do not forward unrelated application/server credentials, raw
	// PGPASSWORD or implicit service/endpoint overrides to the child.
	// Native libpq certificate/password-file/auth settings remain usable.
	var env []string
	for _, setting := range os.Environ() {
		k, _, _ := strings.Cut(setting, "=")
		switch k {
		case "PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE",
			"PGPASSFILE", "PGSSLROOTCERT", "PGSSLCERT", "PGSSLKEY", "PGSSLCRL", "PGSSLCRLDIR",
			"PGSSLSNI", "PGSSLNEGOTIATION", "PGSSLMINPROTOCOLVERSION", "PGSSLMAXPROTOCOLVERSION",
			"PGCHANNELBINDING", "PGREQUIREAUTH", "PGGSSENCMODE", "PGKRBSRVNAME", "PGCONNECT_TIMEOUT",
			"PGSYSCONFDIR", "KRB5CCNAME", "KRB5_CONFIG":
			env = append(env, setting)
		}
	}
	if profile.ServiceFile != "" {
		env = append(env, "PGSERVICEFILE="+profile.ServiceFile)
	}
	return env
}

// prepareNativeRecoveryConnection binds a native client invocation to an
// already observed connection. The caller owns the returned inherited file.
// Never build these arguments from archive-selected settings.
func prepareNativeRecoveryConnection(conn *pgx.Conn, database, user string, profile NativeDumpProfile) (string, *os.File, error) {
	settings, err := nativeProfileSettings(profile)
	if err != nil {
		return "", nil, err
	}
	connection, err := nativeDumpConnection(conn, database, user, profile, settings)
	if err != nil {
		return "", nil, err
	}
	var pass *os.File
	// Explicit native password or password-file choices take precedence.
	if settings["password"] == "" && settings["passfile"] == "" {
		pass, err = nativePasswordFile(user, conn.Config().Password)
		if err != nil {
			return "", nil, err
		}
		if pass != nil {
			connection += " passfile='/proc/self/fd/3'"
		}
	}
	return connection, pass, nil
}

func runNativeDump(ctx context.Context, conn *pgx.Conn, database, user, role, snapshot string, options BackupOptions, w io.Writer) error {
	profile := options.Native
	executable := profile.Executable
	if executable == "" {
		executable = "pg_dump"
	}
	path, err := exec.LookPath(executable)
	if err != nil {
		return diagnostic.WithDetail("recovery.find_pg_dump", "configuration", "compatible PostgreSQL pg_dump executable is required", err)
	}
	connection, pass, err := prepareNativeRecoveryConnection(conn, database, user, profile)
	if err != nil {
		return err
	}
	if pass != nil {
		defer pass.Close()
	}
	args := []string{"--no-password", "--format=custom", "--snapshot=" + snapshot, "--dbname=" + connection}
	if options.HistoryScope == recovery.WithoutTelemetryHistory {
		// Preserve the exact native schema, sequences, dependencies and
		// all other data. Only this product-owned advisory table's rows
		// are excluded, not an operator-controlled wildcard or schema.
		args = append(args, "--exclude-table-data=public.telemetry_observations")
	}
	// Pin the source's effective role even if a native service includes
	// its own startup options. Login identity alone is insufficient.
	args = append(args, "--role="+role)
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = nativeDumpEnv(profile)
	if pass != nil {
		cmd.ExtraFiles = []*os.File{pass}
	}
	return runNativeDumpCommand(ctx, cmd, w)
}

// os/exec can return the child's nonzero exit instead of the error from
// copying stdout. A failed archive write may itself cause pg_dump to exit
// (for example SIGPIPE). Keep the observed output failure as the primary
// diagnostic, not a misleading native connection or privilege failure.
func runNativeDumpCommand(ctx context.Context, cmd *exec.Cmd, w io.Writer) error {
	output := &customDumpWriter{destination: w}
	cmd.Stdout = output
	stderr := new(dumpDiagnostic)
	cmd.Stderr = stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		exit.Stderr = stderr.buffer.Bytes()
	}
	if output.failure != nil {
		// Retain the native termination as secondary causal evidence, when
		// present, without using its raw stderr as the public diagnostic.
		return diagnostic.Wrap("recovery.pg_dump_output", errors.Join(output.failure, err))
	}
	if err != nil {
		if ctx.Err() != nil {
			return diagnostic.Wrap("recovery.pg_dump", ctx.Err())
		}
		if exit != nil {
			if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
				return diagnostic.WithDetail("recovery.pg_dump", "native_tool", fmt.Sprintf("pg_dump terminated by signal %s; inspect native process and host diagnostics", status.Signal()), exit)
			}
			return diagnostic.WithDetail("recovery.pg_dump", "native_tool", fmt.Sprintf("pg_dump exited with status %d; verify native connection, privileges and tool compatibility", exit.ExitCode()), exit)
		}
		return diagnostic.Wrap("recovery.pg_dump", err)
	}
	if output.header != len("PGDMP") {
		return diagnostic.Known("recovery.pg_dump_format", "native_tool", errors.New("native dump did not return a PostgreSQL custom archive"))
	}
	return nil
}

// Only validate the intrinsic native archive magic, not a home-grown dump
// parser. The native tool's successful exit remains required; the actual
// restore qualification exercises the complete archive.
type customDumpWriter struct {
	destination io.Writer
	header      int
	failure     error // first observed output error, read after cmd.Run returns
}

func (w *customDumpWriter) Write(p []byte) (int, error) {
	if w.failure != nil {
		return 0, w.failure
	}
	const magic = "PGDMP"
	n := min(len(p), len(magic)-w.header)
	if string(p[:n]) != magic[w.header:w.header+n] {
		w.failure = diagnostic.Known("recovery.pg_dump_format", "native_tool", errors.New("native dump did not return a PostgreSQL custom archive"))
		return 0, w.failure
	}
	written, err := w.destination.Write(p)
	w.header += min(written, n)
	if err != nil {
		w.failure = err
	} else if written != len(p) {
		w.failure = diagnostic.Wrap("recovery.native_archive_write", io.ErrShortWrite)
	}
	return written, w.failure
}
