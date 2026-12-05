package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// A workload is an independent read-only operation scope, not a fake
// managed resource or a holder of the mutation pending pointer.
func (j *Journal) admitPath(ctx context.Context, c protocol.Command, skip bool) (protocol.Receipt, bool, error) {
	var empty protocol.Receipt
	unlock := j.lockResource(c.Scope(), true)
	defer unlock()
	tx, err := j.db.BeginTx(ctx, nil)
	if err != nil {
		return empty, false, err
	}
	defer tx.Rollback()
	var fp, origin string
	var raw []byte
	err = tx.QueryRowContext(ctx, "SELECT fingerprint,source,receipt FROM operations WHERE id=?", operationKey("remote", c.ID)).Scan(&fp, &origin, &raw)
	if err == nil {
		if fp != c.Fingerprint() || origin != "remote" {
			return empty, false, errors.New("workload operation identity conflict")
		}
		if len(raw) == 0 {
			return empty, false, errors.New("workload already admitted")
		}
		var prior protocol.Receipt
		if err = json.Unmarshal(raw, &prior); err != nil {
			return empty, false, err
		}
		return prior, false, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return empty, false, err
	}
	if skip {
		r := protocol.NewReceipt(c, "rejected", "workload canceled or selected coordination window unavailable before admission")
		r, err = commitTerminal(ctx, tx, c, "remote", r)
		return r, false, err
	}
	if err = insertOperation(ctx, tx, c, "remote", "pending"); err != nil {
		return empty, false, err
	}
	return protocol.NewReceipt(c, "uncertain", "workload admitted"), true, tx.Commit()
}

// Bound each selected local component to its exact owned native intent.
// No database transaction or dependency lock spans the traffic workload.
// These boundary observations do not establish uninterrupted traversal.
func (j *Journal) pathDependencyReason(ctx context.Context, t protocol.PathTask) string {
	reason, _, _ := j.pathDependencySelection(ctx, t, false)
	return reason
}

func (j *Journal) pathDependencySelection(ctx context.Context, t protocol.PathTask, allowSTL bool) (reason, selection string, native *engine.STLPathSender) {
	selection = "generic_native"
	for _, d := range t.Endpoint().Dependencies {
		v, reason, err := j.managedObservationSpec(ctx, d.Resource, protocol.TelemetryKind(d.Resource))
		if err != nil || reason != "" {
			return "selected_dependency_unavailable", selection, nil
		}
		unlock, ok := j.tryReadOperation(v)
		if !ok {
			return "selected_dependency_effect_in_progress", selection, nil
		}
		fence, digest, reason, err := j.managedObservationIntent(ctx, v, "selected_dependency_changed", nil)
		if err != nil || reason != "" || fence == nil || *fence != d.Fence || digest != d.SpecSHA256 {
			unlock()
			return "selected_dependency_changed", selection, nil
		}
		a, err := j.adapterFor(ctx, v)
		if err != nil {
			unlock()
			return "selected_dependency_adapter_unavailable", selection, nil
		}
		observed, err := a.Inspect(ctx, v)
		unlock()
		if err != nil || !observed.Present || !observed.Exact {
			return "selected_dependency_native_unqualified", selection, nil
		}
		// Use only an independently exact managed link and provider selection.
		// Capability discovery is non-traffic; the provider rechecks this
		// immutable token and attachment before its own preflight.
		if v.Link != nil && observed.PassiveLink != nil {
			local, le := netip.ParsePrefix(v.Link.Local)
			peer, pe := netip.ParsePrefix(v.Link.Peer)
			end := t.Endpoint()
			other := t.Direction.Receiver
			if t.Role == "receiver" {
				other = t.Direction.Sender
			}
			src, se := protocol.ParseProbeAddress(end.Address)
			dst, de := protocol.ParseProbeAddress(other.Address)
			if le == nil && pe == nil && se == nil && de == nil && local.Addr() == src && peer.Addr() == dst && end.Interface == observed.PassiveLink.Interface {
				selection = "stl_exact_dispatch_unqualified"
				if allowSTL && t.Role == "sender" && len(t.Endpoint().Dependencies) == 1 && t.Direction.Service == nil {
					if adapter, ok := a.(engine.STL); ok {
						native = adapter.SelectPathSender(ctx, t, observed)
					}
				}
			}
		}
	}
	return "", selection, native
}

type pathRunner interface {
	Run(context.Context, protocol.PathTask, string, func(string)) protocol.PathAttempt
}

func (j *Journal) executePath(ctx context.Context, c protocol.Command, runner pathRunner, d protocol.PathDispatch, ready func(string), allowSTL bool) (protocol.Receipt, error) {
	var empty protocol.Receipt
	if !c.IsPathWorkload() || c.Validate() != nil || c.Node != j.node || c.Epoch != j.epoch || c.WriterGeneration != j.writerGeneration {
		return empty, errors.New("invalid coordinated workload command identity")
	}
	skip := !d.StartAllowed || ctx.Err() != nil
	if c.Path.IsConnector() {
		deadline, ok := ctx.Deadline()
		skip = skip || !ok || !protocol.ValidDigest(d.ReceiverProcess) || time.Until(deadline) < time.Duration(c.Path.Direction.DurationSeconds)*time.Second
	}
	persist := context.WithoutCancel(ctx)
	r, admitted, err := j.admitPath(persist, c, skip)
	if err != nil || !admitted {
		return r, err
	}
	t := *c.Path
	a := protocol.PathAttempt{StartedAt: time.Now().UTC(), Outcome: "scope_changed", Cleanup: "not_started", ReceiverProcess: d.ReceiverProcess}
	// Preserve explicit iperf3 overrides and custom test runners.
	if runner != nil {
		r, ok := runner.(engine.PathRunner)
		allowSTL = allowSTL && ok && r.IPerf == ""
	}
	if reason, selection, native := j.pathDependencySelection(ctx, t, allowSTL); reason != "" {
		a.Reason = reason
		a.ObservedAt = time.Now().UTC()
	} else {
		if runner == nil {
			runner = engine.PathRunner{}
		}
		if native != nil {
			a = native.Run(ctx, t, d.ReceiverProcess, ready)
		} else {
			a = runner.Run(ctx, t, d.ReceiverProcess, ready)
		}
		if a.Native != nil && a.Native.Executor == "iperf3" {
			a.Native.Selection = selection
		}
		if ready != nil {
			ready("")
		}
		if a.Outcome == "completed" {
			if _, err := evidence.DecodePathReport(t, c.Epoch, a); err != nil {
				a.Outcome, a.Reason = "unqualified", "native_report_scope_unqualified"
			}
		}
		if a.Outcome == "completed" {
			if reason := j.pathDependencyReason(ctx, t); reason != "" {
				a.Outcome, a.Reason = "scope_changed", reason
			}
		}
	}
	if a.Validate(t) != nil {
		r.State, r.Detail = "uncertain", "native workload attempt invalid; no qualified result"
	} else {
		r.State, r.Detail, r.PathResult = "verified", "explicit path workload: "+a.Outcome+" / "+a.Reason, &a
	}
	if err = r.ValidateFor(c, "remote"); err != nil {
		return empty, err
	}
	tx, err := j.db.BeginTx(persist, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	if err = updateReceipt(persist, tx, "remote", r); err != nil {
		return empty, err
	}
	return r, tx.Commit()
}
