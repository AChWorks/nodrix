package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Local file declarations remain operator-owned. A central configuration
// can use an overlapping identity only after an exact explicit adoption.
// This immutable startup snapshot is shared by the local API and collector.
type probeControlConfig struct {
	known, sampling bool
	selection       *ReachabilitySelection
	local           map[string]ProbeSchedule
	reserved        map[string]bool
}

// ConfigureProbeControl is called before starting the Agent's local API,
// synchronization and collector. Omitted monitoring settings may still
// accept durable configuration and explicit local measurement, but cannot
// claim scheduled collection. An unreadable local catalog is not absence.
func (j *Journal) ConfigureProbeControl(selection *ReachabilitySelection, known, sampling bool) {
	if selection.Validate() != nil {
		known = false
	}
	c := &probeControlConfig{known: known, sampling: known && sampling, selection: selection.clone(), local: map[string]ProbeSchedule{}, reserved: map[string]bool{}}
	if c.selection != nil {
		for _, id := range c.selection.DeclaredIDs {
			c.reserved[id] = true
		}
		for _, p := range c.selection.Probes {
			c.local[p.Spec.ID] = p.Clone()
			c.reserved[p.Spec.ID] = true
		}
	}
	j.probeControl.Store(c)
	j.probeChange.Add(1)
}
func (j *Journal) SupportsProbeControl() bool {
	c := j.probeControl.Load()
	return c != nil
}

type probeConfigState struct {
	revision, adopted string
}

func validateProbeConfigState(s resourceState, m probeConfigState) error {
	if (len(s.Spec) != 0) != (m.revision != "") || (s.Managed && len(s.Spec) == 0) ||
		(m.revision != "" && !protocol.ValidDigest(m.revision)) ||
		(m.adopted != "" && (!protocol.ValidDigest(m.adopted) || m.revision == "")) {
		return errors.New("inconsistent persisted probe configuration metadata")
	}
	return nil
}
func readProbeConfigState(ctx context.Context, tx *sql.Tx, key string, s resourceState) (probeConfigState, error) {
	var m probeConfigState
	err := tx.QueryRowContext(ctx, "SELECT revision,adopted_local FROM probe_config_state WHERE resource=?", key).Scan(&m.revision, &m.adopted)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return m, err
	}
	return m, validateProbeConfigState(s, m)
}
func (c *probeControlConfig) localClaim(id string, m probeConfigState) (definition ProbeSchedule, valid, reserved, adopted bool) {
	if c == nil {
		return
	}
	definition, valid = c.local[id]
	reserved = c.reserved[id]
	adopted = valid && m.adopted != "" && definition.Digest() == m.adopted
	return
}

// No engine adapter, extra command queue or external mutation is needed.
// Configuration, exact revision, authority and terminal receipt commit in
// one existing Journal transaction. The collector observes that state,
// and a committed operation is not a successful network measurement.
func (j *Journal) executeProbeConfiguration(ctx context.Context, tx *sql.Tx, c protocol.Command, source string, s resourceState) (protocol.Receipt, error) {
	key := c.Resource.Key()
	m, err := readProbeConfigState(ctx, tx, key, s)
	if err != nil {
		return protocol.Receipt{}, err
	}
	finish := func(state, detail, observed, revision string) (protocol.Receipt, error) {
		r := receipt(c, s, state, detail)
		r.Observed, r.ProbeRevision = observed, revision
		if err := r.ValidateFor(c, source); err != nil {
			return protocol.Receipt{}, err
		}
		return commitTerminal(ctx, tx, c, source, r)
	}
	reject := func(detail string) (protocol.Receipt, error) { return finish("rejected", detail, "", m.revision) }
	cfg := j.probeControl.Load()
	if cfg == nil || !cfg.known {
		return reject("local probe configuration unavailable; cannot establish ownership")
	}
	if s.Pending.Valid {
		return reject("unresolved prior operation; inspect journal")
	}
	var stored protocol.Resource
	if len(s.Spec) != 0 {
		if json.Unmarshal(s.Spec, &stored) != nil || stored.Key() != key || stored.Validate() != nil {
			return protocol.Receipt{}, errors.New("invalid persisted probe configuration")
		}
	}
	local, valid, reserved, adopted := cfg.localClaim(c.Resource.Instance, m)
	foreign := reserved && !adopted
	exactStored := len(s.Spec) != 0 && sameSpec(s.Spec, c.Resource)
	switch c.Action {
	case "takeover":
		if s.Local {
			return reject("already under local authority")
		}
		if _, err = tx.ExecContext(ctx, "UPDATE resources SET fence=fence+1,local_authority=1 WHERE key=?", key); err != nil {
			return protocol.Receipt{}, err
		}
		s.Fence++
		s.Local = true
		return finish("verified", "local monitoring configuration authority admitted", "", m.revision)
	case "inspect":
		if foreign {
			if !valid || local.Digest() != c.Resource.Probe.Digest() {
				return reject("local file definition is ambiguous or differs from selected definition")
			}
			return finish("verified", "exact local file definition; no managed configuration change", "present", m.revision)
		}
		if s.Managed {
			if !exactStored {
				return reject("persisted configuration differs from selected definition")
			}
			return finish("verified", "exact persisted configuration; measurement not performed", "present", m.revision)
		}
		return finish("verified", "no effective managed definition", "absent", m.revision)
	case "release":
		if foreign {
			return reject("local file definition must be explicitly reconciled before returning managed authority")
		}
		if len(s.Spec) != 0 && !exactStored {
			return reject("return requires the exact persisted configuration")
		}
		if !s.Local {
			return reject("resource is not under local authority")
		}
		if _, err = tx.ExecContext(ctx, "UPDATE resources SET fence=fence+1,local_authority=0 WHERE key=?", key); err != nil {
			return protocol.Receipt{}, err
		}
		s.Fence++
		s.Local = false
		observed := "absent"
		if s.Managed {
			observed = "present"
		}
		return finish("verified", "returned monitoring configuration authority", observed, m.revision)
	case "reconcile":
		return reject("transactional monitoring configuration has no unresolved external effect")
	case "ensure", "adopt", "remove":
		if c.PreviousProbeRevision != m.revision {
			return reject("selected probe configuration revision changed; reload before applying")
		}
		if c.Action == "adopt" {
			if !foreign || !valid || local.Digest() != c.Resource.Probe.Digest() {
				return reject("adoption requires the exact independently configured local definition")
			}
			m.adopted = local.Digest()
		} else if foreign {
			return reject("local file owns this probe identity; explicitly adopt or reconcile")
		}
		if c.Action == "remove" && (!s.Managed || !exactStored) {
			return reject("retirement requires the exact managed configuration")
		}
		if err = finishResource(ctx, tx, c, true); err != nil {
			return protocol.Receipt{}, err
		}
		m.revision = c.Fingerprint()
		if _, err = tx.ExecContext(ctx, "INSERT INTO probe_config_state(resource,revision,adopted_local) VALUES(?,?,?) ON CONFLICT(resource) DO UPDATE SET revision=excluded.revision,adopted_local=excluded.adopted_local", key, m.revision, m.adopted); err != nil {
			return protocol.Receipt{}, err
		}
		observed, detail := "present", "monitoring definition committed; measurement not performed"
		if c.Action == "remove" {
			observed, detail = "absent", "monitoring definition retired; retained observations unchanged"
		} else if c.Resource.Probe.Paused {
			detail = "monitoring definition paused; retained observations unchanged"
		} else if !cfg.sampling {
			detail = "monitoring definition committed; scheduled collection is not configured"
		}
		r, err := finish("verified", detail, observed, m.revision)
		// Re-read even after an uncertain local commit outcome.
		j.probeChange.Add(1)
		return r, err
	default:
		return reject("unsupported monitoring configuration operation")
	}
}

// Applied state is not observation history. A conflict preserves both the
// last verified managed revision and the current local declaration. The
// latter retains local authority; no two definitions run under one ID.
// ScheduledCollection describes eligible configured scheduling, not a
// health verdict or proof that the collector is currently running.
type ProbeConfiguration struct {
	ID                  string         `json:"id"`
	Revision            string         `json:"revision,omitempty"`
	Fence               int64          `json:"fence"`
	LocalAuthority      bool           `json:"local_authority"`
	State               string         `json:"state"`
	ScheduledCollection bool           `json:"scheduled_collection"`
	Managed             *ProbeSchedule `json:"managed,omitempty"`
	Local               *ProbeSchedule `json:"local,omitempty"`
	Effective           *ProbeSchedule `json:"effective,omitempty"`
}

func projectProbeConfiguration(cfg *probeControlConfig, id string, s resourceState, m probeConfigState) (ProbeConfiguration, error) {
	out := ProbeConfiguration{ID: id, Revision: m.revision, Fence: s.Fence, LocalAuthority: s.Local, State: "absent"}
	if err := validateProbeConfigState(s, m); err != nil {
		return out, err
	}
	if len(s.Spec) != 0 {
		var stored protocol.Resource
		if json.Unmarshal(s.Spec, &stored) != nil || stored.Key() != protocol.TelemetryProbePrefix+id || stored.Validate() != nil {
			return out, errors.New("invalid persisted probe configuration")
		}
		if s.Managed {
			def := stored.Probe.Clone()
			out.Managed = &def
			out.State = "managed"
		} else {
			out.State = "retired"
		}
	}
	if cfg == nil || !cfg.known {
		out.State = "unavailable"
		return out, nil
	}
	local, valid, reserved, adopted := cfg.localClaim(id, m)
	if valid {
		def := local.Clone()
		out.Local = &def
	}
	if reserved && !adopted {
		if m.revision != "" || !valid {
			out.State = "conflict"
		} else {
			out.State = "local"
		}
		if valid {
			def := local.Clone()
			out.Effective = &def
		}
	} else if out.Managed != nil {
		def := out.Managed.Clone()
		out.Effective = &def
	}
	out.ScheduledCollection = cfg.sampling && out.Effective != nil && !out.Effective.Paused
	return out, nil
}

func (v ProbeConfiguration) runIdentity() probeRunIdentity {
	if v.Effective == nil {
		return probeRunIdentity{}
	}
	if v.State == "managed" {
		return probeRunIdentity{v.Revision, "managed"}
	}
	return probeRunIdentity{v.Effective.Digest(), "local"}
}

func (j *Journal) readProbeConfiguration(ctx context.Context, id string) (ProbeConfiguration, error) {
	if !protocol.ValidID(id) {
		return ProbeConfiguration{}, errors.New("invalid probe identity")
	}
	tx, err := j.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ProbeConfiguration{}, err
	}
	defer tx.Rollback()
	key := protocol.TelemetryProbePrefix + id
	s, err := readState(ctx, tx, key)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ProbeConfiguration{}, err
	}
	m, err := readProbeConfigState(ctx, tx, key, s)
	if err != nil {
		return ProbeConfiguration{}, err
	}
	out, err := projectProbeConfiguration(j.probeControl.Load(), id, s, m)
	if err != nil {
		return out, err
	}
	return out, tx.Commit()
}

func (j *Journal) effectiveProbeSelection(ctx context.Context) (*ReachabilitySelection, error) {
	cfg := j.probeControl.Load()
	if cfg == nil || !cfg.known || !cfg.sampling {
		return nil, nil
	}
	out := &ReachabilitySelection{}
	if cfg.selection != nil {
		out.PingBinary, out.Parallelism = cfg.selection.PingBinary, cfg.selection.Parallelism
	}
	defs := make(map[string]ProbeSchedule, len(cfg.local))
	out.identities = make(map[string]probeRunIdentity, len(cfg.local))
	for id, p := range cfg.local {
		defs[id] = p.Clone()
		out.identities[p.Spec.Resource()] = probeRunIdentity{p.Digest(), "local"}
	}
	rows, err := j.db.QueryContext(ctx, `SELECT r.key,r.fence,r.local_authority,r.managed,r.spec,coalesce(m.revision,''),coalesce(m.adopted_local,'')
FROM resources r LEFT JOIN probe_config_state m ON m.resource=r.key WHERE r.key>=? AND r.key<?`, protocol.TelemetryProbePrefix, "probe;")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var s resourceState
		var m probeConfigState
		if err = rows.Scan(&key, &s.Fence, &s.Local, &s.Managed, &s.Spec, &m.revision, &m.adopted); err != nil {
			return nil, err
		}
		id := strings.TrimPrefix(key, protocol.TelemetryProbePrefix)
		v, e := projectProbeConfiguration(cfg, id, s, m)
		if e != nil {
			return nil, fmt.Errorf("probe %s: %w", id, e)
		}
		delete(defs, id)
		delete(out.identities, key)
		if v.Effective != nil {
			defs[id] = v.Effective.Clone()
			out.identities[key] = v.runIdentity()
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for _, p := range defs {
		out.Probes = append(out.Probes, p)
	}
	sort.Slice(out.Probes, func(i, j int) bool { return out.Probes[i].Spec.ID < out.Probes[j].Spec.ID })
	return out, out.Validate()
}
