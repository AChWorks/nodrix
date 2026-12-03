package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type measurementTarget struct {
	definition   ProbeSchedule
	ping, origin string
	nativeLink   bool
}

// A measurement is a read-only, exact-revision operation. It persists its
// admission before native I/O but never occupies the resource mutation's
// pending pointer, holds a Journal transaction or blocks a configuration
// change for the duration of the network attempt.
func (j *Journal) executeMeasurement(ctx context.Context, c protocol.Command, source string, authorize func(protocol.Command) error, skip bool) (protocol.Receipt, error) {
	var empty protocol.Receipt
	if c.Action != "measure" || c.Validate() != nil || c.Node != j.node || c.Epoch != j.epoch ||
		c.ValidateSource(source) != nil || (source == "remote" && c.WriterGeneration != j.writerGeneration) {
		return empty, errors.New("invalid measurement command identity")
	}
	// Even an explicit cancellation before admission receives a durable
	// terminal receipt; the acquisition context is separate from DB IO.
	admit := context.WithoutCancel(ctx)
	r, target, err := j.admitMeasurement(admit, c, source, authorize, skip || ctx.Err() != nil)
	if err != nil || target == nil {
		return r, err
	}
	anchor := protocol.SourceAnchor("")
	if a := j.sourceAnchor.Load(); a != nil {
		anchor = *a
	}
	if target.nativeLink {
		attempt := j.captureLinkDiagnosis(ctx, c, anchor)
		r.Detail = "explicit native link diagnosis completed: " + attempt.Outcome + " / " + attempt.Reason
		if attempt.Validate(c.Resource) != nil {
			r.State, r.Detail = "uncertain", "native diagnosis result invalid; no verified result"
		} else {
			r.State, r.LinkDiagnosis = "verified", &attempt
		}
	} else {
		sample := captureProbe(ctx, j.node, j.epoch, target.definition.Spec, target.ping)
		sample.ConfigurationRevision = r.ProbeRevision
		sample.ConfigurationOrigin = target.origin
		sample.SourceAnchor = anchor
		r.Detail = "explicit measurement completed; inspect actual outcome"
		attempt := sample.Attempt()
		if _, err = evidence.TelemetrySampleIdentity(sample); err != nil {
			r.State, r.Detail = "uncertain", "native measurement result invalid; no verified result"
		} else {
			r.State, r.ProbeResult = "verified", &attempt
		}
	}
	if err = r.ValidateFor(c, source); err != nil {
		return empty, err
	}
	tx, err := j.db.BeginTx(admit, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	if err = updateReceipt(admit, tx, source, r); err != nil {
		return empty, err
	}
	return r, tx.Commit()
}

func (j *Journal) admitMeasurement(ctx context.Context, c protocol.Command, source string, authorize func(protocol.Command) error, skip bool) (protocol.Receipt, *measurementTarget, error) {
	var empty protocol.Receipt
	unlock := j.lockResource(c.Resource.Key(), true)
	defer unlock()
	if authorize != nil {
		if err := authorize(c); err != nil {
			return empty, nil, err
		}
	}
	tx, err := j.db.BeginTx(ctx, nil)
	if err != nil {
		return empty, nil, err
	}
	defer tx.Rollback()
	var fp, origin string
	var old []byte
	err = tx.QueryRowContext(ctx, "SELECT fingerprint,source,receipt FROM operations WHERE id=?", operationKey(source, c.ID)).Scan(&fp, &origin, &old)
	if err == nil {
		if fp != c.Fingerprint() || origin != source {
			return empty, nil, errors.New("measurement operation identity conflict")
		}
		if len(old) == 0 {
			return empty, nil, errors.New("measurement already in progress")
		}
		var prior protocol.Receipt
		if err = json.Unmarshal(old, &prior); err != nil {
			return empty, nil, err
		}
		return prior, nil, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return empty, nil, err
	}
	key := c.Resource.Key()
	if _, err = tx.ExecContext(ctx, "INSERT INTO resources(key) VALUES(?) ON CONFLICT DO NOTHING", key); err != nil {
		return empty, nil, err
	}
	s, err := readState(ctx, tx, key)
	if err != nil {
		return empty, nil, err
	}
	// Native link diagnosis shares the same durable admission, replay,
	// cancellation and terminal receipt path as configured probes. Do
	// not use the probe configuration table for native resources.
	if c.Resource.Engine == "stl" {
		reject := func(detail string) (protocol.Receipt, *measurementTarget, error) {
			r := receipt(c, s, "rejected", detail)
			r, err := commitTerminal(ctx, tx, c, source, r)
			return r, nil, err
		}
		switch {
		case skip:
			return reject("measurement canceled before admission; no network attempt")
		case c.Fence != s.Fence:
			return reject("stale resource fence")
		case !s.Managed || !sameSpec(s.Spec, c.Resource):
			return reject("selected managed link unavailable or changed")
		case s.Pending.Valid:
			return reject("selected managed link has unresolved effect")
		}
		if err = insertOperation(ctx, tx, c, source, "pending"); err != nil {
			return empty, nil, err
		}
		if err = tx.Commit(); err != nil {
			return empty, nil, err
		}
		return receipt(c, s, "uncertain", "native link diagnosis admitted"), &measurementTarget{nativeLink: true}, nil
	}
	m, err := readProbeConfigState(ctx, tx, key, s)
	if err != nil {
		return empty, nil, err
	}
	reject := func(detail string) (protocol.Receipt, *measurementTarget, error) {
		r := receipt(c, s, "rejected", detail)
		r.ProbeRevision = m.revision
		r, err := commitTerminal(ctx, tx, c, source, r)
		return r, nil, err
	}
	if skip {
		return reject("measurement canceled before admission; no network attempt")
	}
	if c.Fence != s.Fence {
		return reject("stale resource fence")
	}
	cfg := j.probeControl.Load()
	v, err := projectProbeConfiguration(cfg, c.Resource.Instance, s, m)
	if err != nil {
		return empty, nil, err
	}
	id := probeConfigurationIdentity(v)
	if v.Effective == nil || id.revision != c.PreviousProbeRevision || v.Effective.Digest() != c.Resource.Probe.Digest() {
		return reject("selected effective probe revision unavailable or changed")
	}
	// No fictitious scheduling dependency: paused and local-only
	// definitions can be explicitly measured without enabling telemetry.
	if err = insertOperation(ctx, tx, c, source, "pending"); err != nil {
		return empty, nil, err
	}
	if err = tx.Commit(); err != nil {
		return empty, nil, err
	}
	r := receipt(c, s, "uncertain", "measurement admitted")
	r.ProbeRevision = id.revision
	ping := ""
	if cfg.selection != nil {
		ping = cfg.selection.PingBinary
	}
	def := v.Effective.Clone()
	return r, &measurementTarget{definition: def, ping: ping, origin: id.origin}, nil
}
