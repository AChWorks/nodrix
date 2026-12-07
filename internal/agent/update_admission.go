package agent

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Only the current authenticated node/writer can admit an update. The
// marker is deliberately independent of the mutable deployment config.
// The first durable commit, not a polling response, permits one submission.
type UpdateAdmission struct {
	Operation   string
	Fingerprint string
	Store       string
	PlanSHA256  string
	Failure     string
}

func (j *Journal) checkUpdateRequest(req protocol.AgentUpdateRequest) error {
	if req.Validate() != nil || req.Node != j.node || req.Epoch != j.epoch || req.WriterGeneration != j.writerGeneration {
		return diagnostic.Known("agent.update_scope", "denied", errors.New("update does not belong to the current journal identity"))
	}
	return nil
}

func (j *Journal) UpdateAdmission(ctx context.Context, req protocol.AgentUpdateRequest) (out UpdateAdmission, found bool, err error) {
	if err = j.checkUpdateRequest(req); err != nil {
		return out, false, err
	}
	out.Operation = req.NativeOperation()
	err = j.db.QueryRowContext(ctx, "SELECT fingerprint,store,plan_sha256,failure FROM agent_update_admissions WHERE operation=?", out.Operation).Scan(&out.Fingerprint, &out.Store, &out.PlanSHA256, &out.Failure)
	if errors.Is(err, sql.ErrNoRows) {
		return UpdateAdmission{}, false, nil
	}
	if err != nil {
		return out, false, sqliteFailure("agent.update_read", err)
	}
	if out.Fingerprint != req.Fingerprint() || !out.valid() {
		return out, false, diagnostic.Known("agent.update_read", "conflict", errors.New("retained update admission differs"))
	}
	return out, true, nil
}

func (a UpdateAdmission) valid() bool {
	if a.Failure != "" {
		return protocol.ValidID(a.Failure) && a.Store == "" && a.PlanSHA256 == ""
	}
	return filepath.IsAbs(a.Store) && protocol.ValidDigest(a.PlanSHA256)
}

func (j *Journal) AdmitUpdate(ctx context.Context, req protocol.AgentUpdateRequest, store, planSHA256 string) (bool, error) {
	return j.recordUpdate(ctx, req, UpdateAdmission{Store: store, PlanSHA256: planSHA256})
}

// Preserve definitive pre-effect rejection through lost acknowledgements,
// later configuration changes and process restarts.
func (j *Journal) RejectUpdate(ctx context.Context, req protocol.AgentUpdateRequest, failure string) error {
	if failure == "" {
		return errors.New("exact rejection reason required")
	}
	_, err := j.recordUpdate(ctx, req, UpdateAdmission{Failure: failure})
	return err
}

func (j *Journal) recordUpdate(ctx context.Context, req protocol.AgentUpdateRequest, a UpdateAdmission) (bool, error) {
	if err := j.checkUpdateRequest(req); err != nil {
		return false, err
	}
	if !a.valid() {
		return false, diagnostic.Known("agent.update_admission", "validation", errors.New("exact protected update plan required"))
	}
	tx, err := j.db.BeginTx(ctx, nil)
	if err != nil {
		return false, sqliteFailure("agent.update_begin", err)
	}
	defer tx.Rollback()
	tag, err := tx.ExecContext(ctx, "INSERT INTO agent_update_admissions(operation,fingerprint,store,plan_sha256,failure) VALUES(?,?,?,?,?) ON CONFLICT(operation) DO NOTHING", req.NativeOperation(), req.Fingerprint(), a.Store, a.PlanSHA256, a.Failure)
	if err != nil {
		return false, sqliteFailure("agent.update_insert", err)
	}
	n, err := tag.RowsAffected()
	if err != nil {
		return false, err
	}
	var fingerprint, savedStore, savedPlan, savedFailure string
	if err = tx.QueryRowContext(ctx, "SELECT fingerprint,store,plan_sha256,failure FROM agent_update_admissions WHERE operation=?", req.NativeOperation()).Scan(&fingerprint, &savedStore, &savedPlan, &savedFailure); err != nil {
		return false, sqliteFailure("agent.update_read", err)
	}
	if fingerprint != req.Fingerprint() || savedStore != a.Store || savedPlan != a.PlanSHA256 || savedFailure != a.Failure {
		return false, diagnostic.Known("agent.update_admission", "conflict", errors.New("retained update admission differs"))
	}
	if err = tx.Commit(); err != nil {
		return false, sqliteFailure("agent.update_commit", err)
	}
	return n == 1, nil
}
