package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func observeCreationNative(ctx context.Context, a engine.Adapter, v protocol.Resource) (engine.InstanceObservation, error) {
	lifecycle, ok := a.(engine.InstanceLifecycleAdapter)
	if !ok {
		return engine.InstanceObservation{}, errors.New("native incarnation observation unavailable")
	}
	return lifecycle.ObserveInstance(ctx, v)
}

// An ordinary successful Ensure is not proof of creation. Require the
// independently observed fresh incarnation in the immutable original
// receipt, and the exact last ownership-affecting operation. A later
// same-spec Ensure, adoption, local takeover or native change wins.
func (j *Journal) checkCreationCleanupOrigin(ctx context.Context, tx *sql.Tx, c protocol.Command, s resourceState) (string, error) {
	guard := c.CreationCleanup
	const changed = "automatic cleanup skipped: original managed creation is no longer the exact current ownership; inspect or explicitly select ordinary removal"
	if guard == nil || !s.Managed || s.Local || s.Pending.Valid || !sameSpec(s.Spec, c.Resource) {
		return changed, nil
	}
	var origin protocol.Command
	var r protocol.Receipt
	var raw, proof []byte
	var state, fp string
	err := tx.QueryRowContext(ctx, "SELECT command,receipt,state,fingerprint FROM operations WHERE id=? AND source='remote'", operationKey("remote", guard.SourceOperation)).Scan(&raw, &proof, &state, &fp)
	if errors.Is(err, sql.ErrNoRows) {
		return changed, nil
	}
	if err != nil {
		return "", err
	}
	if json.Unmarshal(raw, &origin) != nil || json.Unmarshal(proof, &r) != nil || origin.Validate() != nil ||
		state != "verified" || fp != guard.SourceFingerprint || fp != origin.Fingerprint() ||
		origin.Node != c.Node || origin.Epoch != c.Epoch || origin.WriterGeneration != c.WriterGeneration || origin.Fence != c.Fence ||
		!sameSpec(mustJSON(origin.Resource), c.Resource) || !r.HasCreationProof(origin) ||
		r.CreationNativeIdentity != guard.NativeIdentity || r.CreationNativeRevision != guard.NativeRevision {
		return changed, nil
	}
	var seq int64
	var source, latest string
	err = tx.QueryRowContext(ctx, repairRevisionSQL, c.Resource.Key()).Scan(&seq, &source, &latest)
	if errors.Is(err, sql.ErrNoRows) {
		return changed, nil
	}
	if err != nil {
		return "", err
	}
	if seq <= 0 || source != "remote" || latest != fp {
		return changed, nil
	}
	return "", nil
}

// Capture the last exact managed Ensure before recording the new intent.
// No effect, pending or adopted incarnation is promoted to a retained
// origin. A known native origin witness must also match current readback.
func retainedEnsureOrigin(ctx context.Context, tx *sql.Tx, c protocol.Command) (string, protocol.Receipt, error) {
	var empty protocol.Receipt
	var seq int64
	var source, fp string
	err := tx.QueryRowContext(ctx, repairRevisionSQL, c.Resource.Key()).Scan(&seq, &source, &fp)
	if errors.Is(err, sql.ErrNoRows) || err == nil && source != "remote" {
		return "", empty, nil
	}
	if err != nil {
		return "", empty, err
	}
	read := func(selected string) (protocol.Receipt, bool, error) {
		var raw, receipt []byte
		var state string
		err := tx.QueryRowContext(ctx, "SELECT command,receipt,state FROM operations WHERE source='remote' AND fingerprint=?", selected).Scan(&raw, &receipt, &state)
		if errors.Is(err, sql.ErrNoRows) {
			return empty, false, nil
		}
		if err != nil {
			return empty, false, err
		}
		var prior protocol.Command
		var r protocol.Receipt
		if json.Unmarshal(raw, &prior) != nil || json.Unmarshal(receipt, &r) != nil ||
			prior.Validate() != nil || prior.Fingerprint() != selected || state != "verified" || r.State != state || r.ValidateFor(prior, "remote") != nil ||
			prior.Action != "ensure" || prior.QuickPairing != nil || prior.Node != c.Node || prior.Epoch != c.Epoch || prior.WriterGeneration != c.WriterGeneration ||
			prior.Fence != c.Fence || !sameSpec(mustJSON(prior.Resource), c.Resource) {
			return empty, false, nil
		}
		return r, true, nil
	}
	previous, ok, err := read(fp)
	if err != nil || !ok {
		return "", empty, err
	}
	if protocol.ValidDigest(previous.EnsureContinuity) {
		fp = previous.EnsureContinuity
		origin, ok, err := read(fp)
		if err != nil || !ok {
			return "", empty, err
		}
		if protocol.ValidDigest(origin.EnsureContinuity) {
			return "", empty, nil
		}
		return fp, origin, nil
	}
	return fp, previous, nil
}
