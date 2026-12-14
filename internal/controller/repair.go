package controller

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Current verified intent, not a native reservation. A central operation
// at the current fence supersedes the earlier returned state at that fence,
// including a verified removal. The Agent separately owns the local
// incarnation and native repair condition under its existing effect lock.
func checkRepairIntent(ctx context.Context, tx pgx.Tx, c protocol.Command) error {
	return checkCurrentResourceIntent(ctx, tx, c.Node, c.Resource, c.Fence, true)
}

// The same effective-record selection is used for repair and explicitly
// selected composition dependencies. A later central record at this
// fence supersedes the returned record even when the spec is unchanged.
type currentResourceRecord struct {
	spec           []byte
	present        *bool
	source         string
	operation      string
	localAuthority bool
}

const currentResourcePresence = `CASE WHEN d.verified_fence=a.fence THEN d.present WHEN r.fence=a.fence THEN r.present END`
const currentResourceRecordFields = `CASE WHEN d.verified_fence=a.fence THEN d.spec WHEN r.fence=a.fence THEN r.spec END,
 ` + currentResourcePresence + `,
 CASE WHEN d.verified_fence=a.fence THEN 'central' WHEN r.fence=a.fence THEN 'returned' ELSE '' END,
 coalesce(CASE WHEN d.verified_fence=a.fence THEN d.operation_id WHEN r.fence=a.fence THEN r.operation_id END,''),
 a.local_authority`
const currentResourceRecordTables = ` FROM resource_authority a
 LEFT JOIN desired d ON d.node=a.node AND d.resource=a.resource
 LEFT JOIN returned_state r ON r.node=a.node AND r.resource=a.resource
`

func readCurrentResourceRecord(ctx context.Context, reader rowReader, node, key string, fence int64) (currentResourceRecord, error) {
	var r currentResourceRecord
	err := reader.QueryRow(ctx, "SELECT "+currentResourceRecordFields+currentResourceRecordTables+
		" WHERE a.node=$1 AND a.resource=$2 AND a.fence=$3",
		node, key, fence).Scan(&r.spec, &r.present, &r.source, &r.operation, &r.localAuthority)
	return r, err
}

func (r currentResourceRecord) resource(key string) (protocol.Resource, error) {
	var v protocol.Resource
	if json.Unmarshal(r.spec, &v) != nil || v.Validate() != nil || v.Key() != key {
		return v, diagnostic.Known("operation.current_intent", "integrity", errors.New("invalid retained managed intent"))
	}
	return v, nil
}

func checkCurrentResourceIntent(ctx context.Context, tx pgx.Tx, node string, resource protocol.Resource, fence int64, wantPresent bool) error {
	r, err := readCurrentResourceRecord(ctx, tx, node, resource.Key(), fence)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (r.localAuthority || r.present == nil || *r.present != wantPresent) {
		return diagnostic.Known("operation.current_intent", "conflict", ErrConflict)
	}
	if err != nil {
		return diagnostic.Wrap("operation.current_intent", err)
	}
	current, err := r.resource(resource.Key())
	if err != nil {
		return err
	}
	a, _ := json.Marshal(current)
	b, _ := json.Marshal(resource)
	if protocol.Digest(a) != protocol.Digest(b) {
		return diagnostic.Known("operation.current_intent", "conflict", ErrConflict)
	}
	return nil
}
