package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func updateResolutionConflict(detail string) error {
	return diagnostic.Known("agent.update_resolution", "conflict", errors.New(detail))
}

type updateResolutionReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func readUpdateResolution(ctx context.Context, q updateResolutionReader, req protocol.AgentUpdateRequest) (out protocol.AgentUpdateResolution, found bool, err error) {
	var raw, fingerprint string
	err = q.QueryRowContext(ctx, `SELECT r.resolution,a.fingerprint FROM agent_update_resolutions r
 LEFT JOIN agent_update_admissions a USING(operation) WHERE r.operation=?`, req.NativeOperation()).Scan(&raw, &fingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		return out, false, nil
	}
	if err != nil {
		return out, false, sqliteFailure("agent.update_resolution.read", err)
	}
	if json.Unmarshal([]byte(raw), &out) != nil || fingerprint != req.Fingerprint() || out.ValidateFor(req) != nil {
		return out, false, updateResolutionConflict("retained local update resolution differs")
	}
	return out, true, nil
}

func (j *Journal) UpdateResolution(ctx context.Context, req protocol.AgentUpdateRequest) (protocol.AgentUpdateResolution, bool, error) {
	if err := j.checkUpdateRequest(req); err != nil {
		return protocol.AgentUpdateResolution{}, false, err
	}
	return readUpdateResolution(ctx, j.db, req)
}

// ResolveOfflineUpdate is explicitly invoked by the local owner, not by
// the Controller or a remote grant. The caller has independently reconciled
// the selected native worker (including any pending manager job) and service
// state. It cannot start/stop a process, retry an activation or fabricate its
// outcome. Hold the normal exclusive journal lock so the local automatic
// admission path is not running while the decision is recorded. Keep the
// immutable admission and native plan/receipt, even after manual recovery.
// The same exact decision is idempotent and remains deliverable after restart.
func ResolveOfflineUpdate(ctx context.Context, path, node, epoch string, req protocol.AgentUpdateRequest, note string) (out protocol.AgentUpdateResolution, err error) {
	if !filepath.IsAbs(path) || req.Validate() != nil || req.Node != node || req.Epoch != epoch {
		return out, updateResolutionConflict("selected request differs from Agent identity")
	}
	present, err := offlineSQLitePresent(path)
	if err != nil {
		return out, err
	}
	if !present {
		return out, updateResolutionConflict("selected journal does not exist")
	}
	lock, err := lockOwnedSQLite(path, "journal")
	if err != nil {
		return out, offlineLockFailure("agent.update_resolution.lock", err)
	}
	defer lock.Close()
	present, err = offlineSQLitePresent(path)
	if err != nil {
		return out, err
	}
	if !present {
		return out, updateResolutionConflict("selected journal does not exist")
	}
	db, err := openExistingOfflineJournal(path)
	if err != nil {
		return out, sqliteFailure("agent.update_resolution.open", err)
	}
	defer func() { err = errors.Join(err, sqliteFailure("agent.update_resolution.close", db.Close())) }()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return out, sqliteFailure("agent.update_resolution.begin", err)
	}
	defer tx.Rollback()
	_, binding, err := validateSelectedOfflineJournal(ctx, tx, node, epoch)
	if err != nil {
		return out, err
	}
	if binding.Generation != req.WriterGeneration {
		return out, updateResolutionConflict("request belongs to a different writer generation")
	}
	if _, err = tx.ExecContext(ctx, updateSchema+updateResolutionSchema); err != nil {
		return out, sqliteFailure("agent.update_resolution.schema", err)
	}
	actor := "local-uid:" + strconv.Itoa(os.Geteuid())
	saved, found, err := readUpdateResolution(ctx, tx, req)
	if err != nil {
		return out, err
	}
	if found {
		if saved.Actor != actor || saved.Note != note {
			return out, updateResolutionConflict("existing local decision differs")
		}
		return saved, sqliteFailure("agent.update_resolution.replay_commit", tx.Commit())
	}
	// A dispatched request can be lost before reaching this Agent. An
	// admission tombstone for that exact request prevents a later retry,
	// including from the earlier update-capable runtime. Do not replace an
	// existing admission: its store/plan identity is needed for recovery.
	if _, err = tx.ExecContext(ctx, `INSERT INTO agent_update_admissions(operation,fingerprint,store,plan_sha256,failure)
 VALUES(?,?,'','','local_resolution') ON CONFLICT(operation) DO NOTHING`, req.NativeOperation(), req.Fingerprint()); err != nil {
		return out, sqliteFailure("agent.update_resolution.seal", err)
	}
	var a UpdateAdmission
	if err = tx.QueryRowContext(ctx, "SELECT fingerprint,store,plan_sha256,failure FROM agent_update_admissions WHERE operation=?", req.NativeOperation()).Scan(&a.Fingerprint, &a.Store, &a.PlanSHA256, &a.Failure); err != nil {
		return out, err
	}
	if a.Fingerprint != req.Fingerprint() || !a.valid() {
		return out, updateResolutionConflict("retained admission differs")
	}
	out = protocol.AgentUpdateResolution{Operation: req.ID, Fingerprint: req.Fingerprint(), Actor: actor, ResolvedAt: time.Now().UTC(), Note: note}
	raw, err := json.Marshal(out)
	if err != nil {
		return out, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO agent_update_resolutions(operation,resolution) VALUES(?,?)", req.NativeOperation(), string(raw)); err != nil {
		return out, sqliteFailure("agent.update_resolution.record", err)
	}
	if err = tx.Commit(); err != nil {
		return protocol.AgentUpdateResolution{}, sqliteFailure("agent.update_resolution.commit_unknown", err)
	}
	return out, nil
}
