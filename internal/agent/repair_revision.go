package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/protocol"
)

const repairRevisionSQL = `SELECT seq,source,fingerprint FROM operations
 WHERE state='verified' AND json_valid(CAST(command AS TEXT))
 AND json_extract(CAST(command AS TEXT),'$.action') IN ('ensure','adopt','remove','takeover','release','reconcile','route_switch','engine_migrate','certificate_apply','configuration_apply','stl_tune','start','stop','restart','detach')
 AND (json_extract(CAST(command AS TEXT),'$.resource.engine') || ':' || json_extract(CAST(command AS TEXT),'$.resource.instance'))=?
 ORDER BY seq DESC LIMIT 1`

// Derive the revision from the last verified ownership-affecting operation
// in the existing journal. Reconciliation of partial effects is included;
// measurements, rejected attempts and successful repairs do not create a
// new ownership incarnation. A same-spec remove/recreate cannot reuse it.
func (j *Journal) repairRevision(ctx context.Context, tx *sql.Tx, key string, s resourceState) (string, error) {
	if !s.Managed {
		return "", nil
	}
	return j.ownershipRevision(ctx, tx, key, s)
}

// Retired route specifications have an equally meaningful incarnation.
func (j *Journal) ownershipRevision(ctx context.Context, tx *sql.Tx, key string, s resourceState) (string, error) {
	if len(s.Spec) == 0 || s.Pending.Valid {
		return "", nil
	}
	var seq int64
	var source, fp string
	err := tx.QueryRowContext(ctx, repairRevisionSQL, key).Scan(&seq, &source, &fp)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", sqliteFailure("ownership.revision", err)
	}
	if seq <= 0 || !protocol.ValidDigest(fp) || (source != "local" && source != "remote") {
		return "", errors.New("invalid retained ownership operation identity")
	}
	raw, err := json.Marshal(struct {
		Node, Epoch, Writer, Resource, Spec, Source, Fingerprint string
		Fence, Sequence                                          int64
	}{j.node, j.epoch, j.writerGeneration, key, protocol.Digest(s.Spec), source, fp, s.Fence, seq})
	if err != nil {
		return "", err
	}
	return protocol.Digest(raw), nil
}
