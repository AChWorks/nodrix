package controller

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

const (
	RestoreNotStarted       = "not_started"
	RestoreOutcomeUnknown   = "outcome_unknown"
	RestoreUnverified       = "restored_unverified"
	RestoreIdentityVerified = "restored_identity_verified"
)

// RestoreDatabaseInput is a trusted local execution request for an
// independently prepared, exclusive destination. Expected is the exact
// reviewed/accepted preview, not permission inferred from an archive.
// The caller owns authorization, isolation, dependency preparation and
// rollback. In-place/overwrite recovery needs its own migration plan.
// No user-facing or remote invocation is exposed by this primitive.
type RestoreDatabaseInput struct {
	Expected      RestorePreview
	Target        *pgx.ConnConfig
	ScratchParent string
	Native        NativeDumpProfile // independently selected pg_restore executable/service
}

// RestoreDatabaseResult reports the execution boundary, not fleet or
// activation readiness. Once the tool starts, a failure may include a
// lost commit acknowledgement; never assume rollback from a client error.
// NativeExitCode is the actual process result when available.
type RestoreDatabaseResult struct {
	State                 string            `json:"state"`
	Source                recovery.Manifest `json:"source"`
	Before                *RestoreTarget    `json:"before,omitempty"`
	After                 *RestoreTarget    `json:"after,omitempty"`
	NativeExitCode        *int              `json:"native_exit_code,omitempty"`
	RestoredEpoch         string            `json:"restored_epoch,omitempty"`
	RestoredSchemaVersion int               `json:"restored_schema_version,omitempty"`
}

func nativeExitCode(err error) *int {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return nil
	}
	code := exit.ExitCode()
	return &code
}

func restorePlanMatches(expected, current *RestoreTarget) bool {
	if expected == nil || current == nil {
		return false
	}
	a, b := *expected, *current
	a.ObservedAt = b.ObservedAt
	return reflect.DeepEqual(a, b)
}

func sameRestoreDatabase(a, b *RestoreTarget) bool {
	return a != nil && b != nil &&
		a.DatabaseOID == b.DatabaseOID &&
		a.Database == b.Database &&
		a.PostgreSQLVersion == b.PostgreSQLVersion &&
		a.Connection == b.Connection
}

func restoreConflict(stage, detail string) error {
	return diagnostic.Known("recovery.restore."+stage, "conflict", errors.New(detail))
}

// RestoreRecoveryDatabase verifies and stages the exact trusted archive
// before accessing a target, re-observes the independently selected
// database against the accepted preview, and invokes native pg_restore
// without clean/create in one transaction. It never installs a Controller,
// resets fences, creates/drops a database or treats a successful restore
// as authority to activate a writer. The caller must provide stable target
// routing and exclusive ownership; connection identity and database OID
// are point-in-time observations, not universal cluster authentication.
func RestoreRecoveryDatabase(ctx context.Context, archive string, in RestoreDatabaseInput) (RestoreDatabaseResult, error) {
	return restoreRecoveryDatabase(ctx, archive, in, nil)
}

// The optional write-ahead observer is internal; the durable operation
// wrapper owns its publication and the native executor owns the effect.
func restoreRecoveryDatabase(ctx context.Context, archive string, in RestoreDatabaseInput, beforeNativeStart func(RestoreDatabaseResult) error) (result RestoreDatabaseResult, err error) {
	result.State = RestoreNotStarted
	if err := ctx.Err(); err != nil {
		return result, diagnostic.Wrap("recovery.restore", err)
	}
	if in.Target == nil || in.Expected.Target == nil {
		return result, diagnostic.Known("recovery.restore.plan", "configuration", errors.New("explicit destination and accepted restore preview required"))
	}
	// The scratch parent is chosen by the caller. A new private child
	// is owned by this invocation, never an existing staged directory.
	scratch, err := os.MkdirTemp(in.ScratchParent, "nodrix-native-restore-")
	if err != nil {
		return result, diagnostic.Wrap("recovery.restore.scratch", err)
	}
	defer func() {
		if cleanup := os.RemoveAll(scratch); cleanup != nil {
			err = errors.Join(err, diagnostic.Wrap("recovery.restore.cleanup", cleanup))
		}
	}()
	stage := filepath.Join(scratch, "verified")
	m, err := recovery.Stage(ctx, archive, stage, nil)
	if err != nil {
		return result, err
	}
	result.Source = m
	if !reflect.DeepEqual(in.Expected.Source, m) {
		return result, restoreConflict("source_changed", "verified source no longer matches the accepted preview")
	}
	// Open the verified private native payload once. The native process
	// reads this inherited descriptor via stdin, not a later pathname.
	dump, err := os.Open(filepath.Join(stage, recovery.DatabaseMember))
	if err != nil {
		return result, diagnostic.Wrap("recovery.restore.open_dump", err)
	}
	defer dump.Close()
	executable := in.Native.Executable
	if executable == "" {
		executable = "pg_restore"
	}
	path, err := exec.LookPath(executable)
	if err != nil {
		return result, diagnostic.WithDetail("recovery.restore.find_pg_restore", "configuration", "compatible PostgreSQL pg_restore executable required", err)
	}
	conn, err := pgx.ConnectConfig(ctx, in.Target.Copy())
	if err != nil {
		return result, diagnostic.Wrap("recovery.restore.connect_target", err)
	}
	defer conn.Close(context.Background())
	_, source := restoreSourceCatalog(m)
	target, err := observeRestoreTarget(ctx, conn, source)
	if err != nil {
		return result, err
	}
	result.Before = target
	if !restorePlanMatches(in.Expected.Target, target) {
		return result, restoreConflict("target_changed", "destination observation changed; reconcile a fresh restore preview")
	}
	// This is the non-overwriting independent-database path, not a new
	// general product limit. Counted relations or a Controller identity
	// require a separate migration/replacement plan. Absence is not a
	// certificate of emptiness or exclusivity; native conflicts still fail.
	if target.NonSystemRelations != 0 || target.ControllerIdentityRelation {
		return result, restoreConflict("occupied_target", "selected destination contains existing relations; preserve it and reconcile an independent restore or explicit replacement plan")
	}
	connection, pass, err := prepareNativeRecoveryConnection(conn, target.Database, target.Connection.Login, in.Native)
	if err != nil {
		return result, err
	}
	if pass != nil {
		defer pass.Close()
	}
	cmd := exec.CommandContext(ctx, path, "--exit-on-error", "--single-transaction", "--no-password", "--format=custom", "--role="+target.Connection.EffectiveRole, "--dbname="+connection)
	cmd.Env = nativeDumpEnv(in.Native)
	cmd.Stdin = dump
	if pass != nil {
		cmd.ExtraFiles = []*os.File{pass}
	}
	stderr := new(dumpDiagnostic)
	cmd.Stderr = stderr
	if beforeNativeStart != nil {
		if err := beforeNativeStart(result); err != nil {
			return result, err
		}
	}
	if err := cmd.Start(); err != nil {
		return result, diagnostic.Wrap("recovery.restore.start_pg_restore", err)
	}
	result.State = RestoreOutcomeUnknown
	if err := cmd.Wait(); err != nil {
		result.NativeExitCode = nativeExitCode(err)
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			exit.Stderr = stderr.buffer.Bytes()
			// Keep the exact causal stderr private. Public diagnostics
			// report the native exit code and the uncertain boundary.
			return result, diagnostic.WithDetail("recovery.restore.pg_restore", "restore_outcome_unknown", fmt.Sprintf("pg_restore exited with status %d; reconcile destination before retrying", exit.ExitCode()), errors.Join(err, ctx.Err()))
		}
		return result, diagnostic.WithDetail("recovery.restore.pg_restore", "restore_outcome_unknown", "native restore did not report successful completion; reconcile destination before retrying", err)
	}
	zero := 0
	result.NativeExitCode = &zero
	result.State = RestoreUnverified
	// Verify on the original independently selected observation session.
	// A lost session or wrong epoch/schema remains explicitly unverified,
	// not a reason to rerun or destructively undo the restore.
	observation, err := observeRestoredIdentity(ctx, conn, m, target)
	result.After = observation.Target
	if err != nil {
		return result, err
	}
	switch observation.State {
	case RestoreIdentityMatches:
		result.RestoredEpoch, result.RestoredSchemaVersion = observation.Epoch, observation.SchemaVersion
		result.State = RestoreIdentityVerified
		return result, nil
	case RestoreIdentityDifferent:
		return result, restoreConflict("verify_identity", "restored Controller epoch or schema version differs from the verified bundle")
	default:
		return result, restoreConflict("verify_target", "native restore completion reported but destination identity was not established")
	}
}

// RestoreIdentityObservation is a point-in-time read-only observation,
// not proof that a particular restore caused the data or that a writer
// can safely be activated. State stays unobserved on query/commit failure.
const (
	RestoreIdentityUnobserved = "unobserved"
	RestoreTargetDifferent    = "target_different"
	RestoreIdentityAbsent     = "identity_absent"
	RestoreIdentityDifferent  = "identity_different"
	RestoreIdentityMatches    = "identity_matches"
)

type RestoreIdentityObservation struct {
	State         string         `json:"state"`
	Target        *RestoreTarget `json:"target,omitempty"`
	Epoch         string         `json:"epoch,omitempty"`
	SchemaVersion int            `json:"schema_version,omitempty"`
}

// Share the same snapshot and identity check between native completion
// and later offline reconciliation. Never read identity rows in a
// different observed database or a missing identity relation.
func observeRestoredIdentity(ctx context.Context, conn *pgx.Conn, m recovery.Manifest, expected *RestoreTarget) (RestoreIdentityObservation, error) {
	return observeRestoredIdentityWith(ctx, conn, m, expected, nil)
}

// Additional read-only recovery evidence belongs to the same selected
// database/epoch snapshot. Never call a consumer on a different target.
func observeRestoredIdentityWith(ctx context.Context, conn *pgx.Conn, m recovery.Manifest, expected *RestoreTarget, observe func(pgx.Tx, string) error) (o RestoreIdentityObservation, err error) {
	o.State = RestoreIdentityUnobserved
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return o, diagnostic.Wrap("recovery.restore.verify_begin", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SET LOCAL search_path = pg_catalog"); err != nil {
		return o, diagnostic.Wrap("recovery.restore.verify_search_path", err)
	}
	_, source := restoreSourceCatalog(m)
	o.Target, err = readRestoreTarget(ctx, tx, source)
	if err != nil {
		return o, err
	}
	state := RestoreTargetDifferent
	var epoch string
	var version int
	if sameRestoreDatabase(expected, o.Target) {
		state = RestoreIdentityAbsent
		if o.Target.ControllerIdentityRelation {
			if err := tx.QueryRow(ctx, "SELECT epoch,schema_version FROM public.controller_identity WHERE singleton").Scan(&epoch, &version); err != nil {
				return o, diagnostic.Wrap("recovery.restore.verify_identity", err)
			}
			state = RestoreIdentityDifferent
			if epoch == m.Snapshot.Epoch && version == m.Snapshot.SchemaVersion {
				state = RestoreIdentityMatches
			}
		}
	}
	if state == RestoreIdentityMatches && observe != nil {
		if err := observe(tx, epoch); err != nil {
			return o, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return o, diagnostic.Wrap("recovery.restore.verify_commit", err)
	}
	o.State, o.Epoch, o.SchemaVersion = state, epoch, version
	return o, nil
}
