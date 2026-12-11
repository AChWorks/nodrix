package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type migrationRowReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// Only exact prepared operations use the new tables. Empty additive
// metadata is compatible with earlier readers; an admitted or rejected
// command of the new action requires the data-dependent schema marker.
func nativeMigrationNamespace(ctx context.Context, tx *sql.Tx, version int) (bool, error) {
	present := 0
	for _, name := range []string{"native_engine_migrations", "native_engine_selections"} {
		var kind string
		err := tx.QueryRowContext(ctx, "SELECT type FROM sqlite_schema WHERE name=? COLLATE NOCASE", name).Scan(&kind)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return false, err
		}
		if kind != "table" {
			return false, errors.New("invalid native engine migration metadata object")
		}
		present++
	}
	if present == 1 || present == 0 && journalSchemaNativeMigration(version) {
		return false, errors.New("native engine migration metadata is incomplete")
	}
	return present == 2, nil
}

func decodeNativeMigrationPlan(raw []byte, c protocol.Command) (engine.NativeMigrationPlan, error) {
	var p engine.NativeMigrationPlan
	if c.Action != protocol.EngineMigrateAction || c.EngineMigration == nil || c.Validate() != nil ||
		json.Unmarshal(raw, &p) != nil || p.ValidateFor(c.Resource, *c.EngineMigration) != nil {
		return p, errors.New("invalid retained native engine migration plan")
	}
	return p, nil
}

func readNativeMigrationPlan(ctx context.Context, q migrationRowReader, key string, c protocol.Command) (engine.NativeMigrationPlan, error) {
	var raw []byte
	err := q.QueryRowContext(ctx, "SELECT plan FROM native_engine_migrations WHERE operation=?", key).Scan(&raw)
	if err != nil {
		return engine.NativeMigrationPlan{}, err
	}
	return decodeNativeMigrationPlan(raw, c)
}

func decodeNativeSelection(binding, plan, command []byte, state string, v protocol.Resource) (engine.NativeVersionBinding, error) {
	var b engine.NativeVersionBinding
	var c protocol.Command
	if json.Unmarshal(binding, &b) != nil || b.ValidateFor(v) != nil || json.Unmarshal(command, &c) != nil ||
		(state != "verified" && state != "rejected") {
		return b, errors.New("invalid retained native engine selection")
	}
	if c.IsSnapshotApplication() {
		p, err := decodeCertificatePlan(plan, c)
		if err != nil {
			return b, err
		}
		expected, spec, outcome := p.Plan.Source, c.Resource, "source"
		if state == "verified" {
			expected, outcome = p.Plan.Target, "target"
			spec, err = c.SnapshotTarget()
			if err != nil {
				return b, err
			}
		}
		if b != expected || p.Outcome != outcome || !sameSpec(mustJSON(spec), v) {
			return b, errors.New("effective native selection lacks exact terminal certificate application evidence")
		}
		return b, nil
	}
	if !sameSpec(mustJSON(c.Resource), v) {
		return b, errors.New("retained native engine selection differs from current spec")
	}
	p, err := decodeNativeMigrationPlan(plan, c)
	if err != nil {
		return b, err
	}
	if (state == "verified" && b != p.Target) || (b != p.Source && b != p.Target) {
		return b, errors.New("effective native selection lacks exact terminal migration evidence")
	}
	return b, nil
}

func readNativeSelection(ctx context.Context, q migrationRowReader, v protocol.Resource) (engine.NativeVersionBinding, bool, error) {
	var binding, plan, command []byte
	var state string
	err := q.QueryRowContext(ctx, `SELECT s.binding,m.plan,o.command,coalesce(o.state,'')
FROM native_engine_selections s LEFT JOIN native_engine_migrations m ON m.operation=s.operation
LEFT JOIN operations o ON o.id=s.operation WHERE s.resource=?`, v.Key()).Scan(&binding, &plan, &command, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return engine.NativeVersionBinding{}, false, nil
	}
	if err != nil {
		return engine.NativeVersionBinding{}, false, err
	}
	b, err := decodeNativeSelection(binding, plan, command, state, v)
	return b, err == nil, err
}

// This uses the existing Registry and operation lock, not a process-local
// cache. In particular an ambiguous SQLite commit cannot leave a stale
// in-memory adapter active; the next operation reads the durable selection.
func (j *Journal) adapterFor(ctx context.Context, v protocol.Resource) (engine.Adapter, error) {
	return j.adapterForSelection(ctx, j.db, v)
}

// The caller may already hold the journal's sole SQLite connection.
func (j *Journal) adapterForSelection(ctx context.Context, q migrationRowReader, v protocol.Resource) (engine.Adapter, error) {
	base, err := j.adapterRegistry().For(v)
	if err != nil || (v.Engine != "frp" && v.Engine != "backhaul") {
		return base, err
	}
	b, found, err := readNativeSelection(ctx, q, v)
	if err != nil {
		return nil, err
	}
	if !found {
		return base, nil
	}
	a, ok := base.(engine.NativeVersionAdapter)
	if !ok {
		return nil, errors.New("retained native selection adapter unavailable")
	}
	return engine.BindNativeVersion(a, v, b)
}

// Expose exact selection identifiers, not private paths or material proof.
// The choices are locally configured candidates, not readiness/traffic
// claims. A pending operation continues to appear in ordinary Status.
func (j *Journal) nativeSelectionStatus(ctx context.Context, tx *sql.Tx, s resourceState, v protocol.Resource, a engine.NativeVersionAdapter, out map[string]any) error {
	b, found, err := readNativeSelection(ctx, tx, v)
	if err != nil {
		return err
	}
	origin := "journal"
	if !found {
		origin = "local_config"
		b, err = a.NativeBinding(v)
		if err != nil {
			out["engine_selection"] = map[string]any{"origin": "unavailable"}
			return nil
		}
	}
	choices, err := a.NativeChoices(v)
	if err != nil {
		return err
	}
	type choice struct {
		ID             string `json:"id"`
		BinarySHA256   string `json:"binary_sha256"`
		TemplateSHA256 string `json:"template_sha256"`
	}
	options := make([]choice, 0, len(choices))
	for _, c := range choices {
		options = append(options, choice{c.ID(), c.Digest, c.TemplateDigest})
	}
	status := map[string]any{"selected": b.Selection.ID(), "origin": origin, "configured_choices": options}
	if s.Pending.Valid {
		status["pending_effect"] = true
		var raw []byte
		if err = tx.QueryRowContext(ctx, "SELECT command FROM operations WHERE id=?", s.Pending.String).Scan(&raw); err != nil {
			return err
		}
		var c protocol.Command
		if err = json.Unmarshal(raw, &c); err != nil {
			return err
		}
		if c.Action == protocol.EngineMigrateAction {
			p, err := readNativeMigrationPlan(ctx, tx, s.Pending.String, c)
			if err != nil {
				return err
			}
			status["pending_from"] = p.Source.Selection.ID()
			status["pending_to"] = p.Target.Selection.ID()
		}
	}
	out["engine_selection"] = status
	return nil
}

// Validate the new private records on both normal reopen and offline
// capture/staging. Legacy journals without metadata remain restorable.
// Do not derive a missing plan from a visible owner marker or rewrite
// pending/terminal evidence while checking structural integrity.
func validateNativeMigrationState(ctx context.Context, tx *sql.Tx, version int) error {
	present, err := nativeMigrationNamespace(ctx, tx, version)
	if err != nil {
		return err
	}
	if !journalSchemaNativeMigration(version) {
		var incompatible bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM operations WHERE json_valid(CAST(command AS TEXT))
AND json_extract(CAST(command AS TEXT),'$.action') IN (?,?,?))`, protocol.EngineMigrateAction, protocol.CertificateApplyAction, protocol.NativeConfigurationAction).Scan(&incompatible)
		if err != nil {
			return err
		}
		if present {
			var rows bool
			if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM native_engine_migrations UNION ALL SELECT 1 FROM native_engine_selections)`).Scan(&rows); err != nil {
				return err
			}
			incompatible = incompatible || rows
		}
		if incompatible {
			return errors.New("native migration records exist in an incompatible declared journal schema")
		}
		return nil
	}
	// Check only engine migration history, not every historical operation.
	// Also catch a plan incorrectly attached to a different action.
	rows, err := tx.QueryContext(ctx, `SELECT o.id,o.source,o.fingerprint,o.command,o.state,m.plan,o.receipt
FROM operations o LEFT JOIN native_engine_migrations m ON m.operation=o.id
WHERE m.operation IS NOT NULL OR (json_valid(CAST(o.command AS TEXT)) AND json_extract(CAST(o.command AS TEXT),'$.action') IN (?,?,?))`, protocol.EngineMigrateAction, protocol.CertificateApplyAction, protocol.NativeConfigurationAction)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, source, fp, state string
		var raw, plan, receipt []byte
		var c protocol.Command
		if err = rows.Scan(&id, &source, &fp, &raw, &state, &plan, &receipt); err != nil {
			rows.Close()
			return err
		}
		if json.Unmarshal(raw, &c) != nil || (c.Action != protocol.EngineMigrateAction && !c.IsSnapshotApplication()) || c.Validate() != nil ||
			c.ValidateSource(source) != nil || id != operationKey(source, c.ID) || fp != c.Fingerprint() {
			rows.Close()
			return errors.New("invalid retained native engine migration operation")
		}
		if c.IsSnapshotApplication() && version < journalCertificateApplication {
			rows.Close()
			return errors.New("certificate application history requires compatible journal schema")
		}
		if len(plan) == 0 {
			if state != "rejected" {
				rows.Close()
				return errors.New("admitted native engine migration lacks preparation")
			}
		} else if c.IsSnapshotApplication() {
			p, e := decodeCertificatePlan(plan, c)
			if e != nil || version < journalCertificateApplication || state == "verified" && p.Outcome != "target" || state == "rejected" && p.Outcome != "source" {
				rows.Close()
				return errors.Join(errors.New("invalid retained certificate application outcome"), e)
			}
			if state == "verified" {
				var r protocol.Receipt
				if json.Unmarshal(receipt, &r) != nil || r.ValidateFor(c, source) != nil || r.PreviousCertificateGeneration != p.Plan.PreviousGeneration {
					rows.Close()
					return errors.New("certificate receipt and retained previous generation differ")
				}
			}
		} else if _, err = decodeNativeMigrationPlan(plan, c); err != nil {
			rows.Close()
			return err
		}
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	rows, err = tx.QueryContext(ctx, `SELECT s.resource,r.managed,r.spec,s.binding,m.plan,o.command,coalesce(o.state,'')
FROM native_engine_selections s LEFT JOIN resources r ON r.key=s.resource
LEFT JOIN native_engine_migrations m ON m.operation=s.operation LEFT JOIN operations o ON o.id=s.operation`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key, state string
		var managed bool
		var spec, binding, plan, command []byte
		var v protocol.Resource
		if err = rows.Scan(&key, &managed, &spec, &binding, &plan, &command, &state); err != nil {
			return err
		}
		if !managed {
			intent, e := instanceIntent(ctx, tx, key, false)
			if e != nil {
				return e
			}
			if intent != protocol.InstanceDetached {
				return errors.New("native version selection lacks managed or detached resource")
			}
		}
		if json.Unmarshal(spec, &v) != nil || v.Key() != key {
			return errors.New("native version selection lacks managed resource")
		}
		if _, err = decodeNativeSelection(binding, plan, command, state, v); err != nil {
			return err
		}
	}
	return rows.Err()
}

func storeNativeSelection(ctx context.Context, tx *sql.Tx, operation, key string, b engine.NativeVersionBinding) error {
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO native_engine_selections(resource,operation,binding) VALUES(?,?,?)
ON CONFLICT(resource) DO UPDATE SET operation=excluded.operation,binding=excluded.binding`, key, operation, raw)
	return err
}

func (j *Journal) migrationPreconditions(ctx context.Context, tx *sql.Tx, c protocol.Command, s resourceState, a engine.Adapter) (string, error) {
	if !s.Managed || s.Pending.Valid || !sameSpec(s.Spec, c.Resource) {
		return "engine migration requires exact existing managed intent without unresolved effect", nil
	}
	revision, err := j.ownershipRevision(ctx, tx, c.Resource.Key(), s)
	if err != nil {
		return "", err
	}
	if revision == "" || revision != c.EngineMigration.Revision {
		return "managed native revision changed", nil
	}
	if conflict, err := checkAddressDependencies(ctx, tx, c); err != nil || conflict != "" {
		return conflict, err
	}
	for _, claim := range a.Claims(c.Resource) {
		var owner string
		err = tx.QueryRowContext(ctx, "SELECT resource FROM claims WHERE key=?", claim).Scan(&owner)
		if errors.Is(err, sql.ErrNoRows) || err == nil && owner != c.Resource.Key() {
			return "exact managed native claim unavailable: " + claim, nil
		}
		if err != nil {
			return "", err
		}
		conflict, err := overlappingBindClaim(ctx, tx, claim, c.Resource.Key())
		if err != nil {
			return "", err
		}
		if conflict != "" {
			return "conflicting local bind claim: " + conflict, nil
		}
	}
	return "", nil
}

// The ordinary resource lock, grant and fence are already held/checked.
// No additional lock family or parallel authority path exists.
func (j *Journal) executeNativeMigration(ctx context.Context, tx *sql.Tx, c protocol.Command, source string, s resourceState, a engine.Adapter, authorize func(protocol.Command) error) (protocol.Receipt, error) {
	var empty protocol.Receipt
	reject := func(detail string) (protocol.Receipt, error) {
		return terminal(ctx, tx, c, source, s, "rejected", detail)
	}
	native, ok := a.(engine.NativeVersionAdapter)
	baseAdapter, baseErr := j.adapterRegistry().For(c.Resource)
	base, baseOK := baseAdapter.(engine.NativeVersionAdapter)
	if !ok || baseErr != nil || !baseOK {
		return reject("native engine version migration capability unavailable")
	}
	reason, err := j.migrationPreconditions(ctx, tx, c, s, a)
	if err != nil {
		return empty, err
	}
	if reason != "" {
		return reject(reason)
	}
	from, err := native.NativeBinding(c.Resource)
	if err != nil || from.ValidateFor(c.Resource) != nil || from.Selection.ID() != c.EngineMigration.From {
		return reject("selected source native engine identity changed or unavailable")
	}
	choices, err := base.NativeChoices(c.Resource)
	if err != nil {
		return reject("locally selected native engine choices unavailable")
	}
	var target engine.NativeArtifactSelection
	for _, choice := range choices {
		if choice.ID() == c.EngineMigration.To {
			target = choice
			break
		}
	}
	if target.ID() == "" {
		return reject("target native artifact/template selection not locally configured for this role and instance")
	}
	if err = tx.Commit(); err != nil {
		return empty, err
	}
	// No SQLite transaction is held across native preflight.
	plan, prepErr := native.PrepareNativeMigration(ctx, c.Resource, target)
	tx, err = j.db.BeginTx(ctx, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	current, err := readState(ctx, tx, c.Resource.Key())
	if err != nil {
		return empty, err
	}
	if current.Fence != s.Fence || current.Local != s.Local {
		return terminal(ctx, tx, c, source, current, "rejected", "resource authority changed during native preparation")
	}
	s = current
	if authorize != nil && authorize(c) != nil {
		return reject("local grant no longer permits migration")
	}
	if reason, err = j.migrationPreconditions(ctx, tx, c, s, a); err != nil {
		return empty, err
	}
	if reason != "" {
		return reject(reason)
	}
	if prepErr != nil {
		return reject("native migration preparation unavailable: " + prepErr.Error())
	}
	if plan.ValidateFor(c.Resource, *c.EngineMigration) != nil || plan.Source != from || plan.Target.Selection != target {
		return reject("prepared native migration differs from exact authorized selections")
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		return empty, err
	}
	op := operationKey(source, c.ID)
	// The compatibility marker, operation, exact private preparation and
	// pending resource reference are durable in ONE existing SQL transaction.
	if err = insertOperation(ctx, tx, c, source, "pending"); err != nil {
		return empty, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO native_engine_migrations(operation,plan) VALUES(?,?)", op, raw); err != nil {
		return empty, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE resources SET pending=? WHERE key=?", op, c.Resource.Key()); err != nil {
		return empty, err
	}
	if err = tx.Commit(); err != nil {
		return empty, err
	}
	// Never automatically repeat a durable command. A crash or lost
	// response is resolved through the ordinary explicit reconcile action.
	effectErr := base.ApplyNativeMigration(ctx, c.Resource, plan)
	binding, observed, readErr := base.ObserveNativeMigration(ctx, c.Resource, plan)
	result, detail := "uncertain", "native engine migration requires exact explicit reconciliation"
	if readErr == nil && binding == plan.Target && observed.Present && observed.Owned && observed.Exact {
		result, detail = "verified", "selected native engine identity and retained snapshot verified; peer traffic independently unmeasured"
	} else if engine.IsNoEffect(effectErr) && readErr == nil && binding == plan.Source && observed.Present && observed.Owned && observed.Exact {
		result, detail = "rejected", "no native migration effect attempted; original owned snapshot and selected source verified"
	} else if effectErr != nil {
		detail += ": " + effectErr.Error()
	} else if readErr != nil {
		detail += ": " + readErr.Error()
	}
	persist := context.WithoutCancel(ctx)
	tx, err = j.db.BeginTx(persist, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	s, err = readState(persist, tx, c.Resource.Key())
	if err != nil {
		return empty, err
	}
	if s.Pending.String != op || s.Fence != c.Fence || !s.Managed || !sameSpec(s.Spec, c.Resource) {
		return empty, errors.New("native migration pending journal identity changed")
	}
	r := receipt(c, s, result, detail)
	if result != "uncertain" {
		if err = storeNativeSelection(persist, tx, op, c.Resource.Key(), binding); err != nil {
			return empty, err
		}
		if err = finishResource(persist, tx, c, result == "verified"); err != nil {
			return empty, err
		}
		r.Observed = "present"
	}
	if err = updateReceipt(persist, tx, source, r); err != nil {
		return empty, err
	}
	return r, tx.Commit()
}

func (j *Journal) reconcileNativeMigration(ctx context.Context, tx *sql.Tx, c protocol.Command, source string, s resourceState, old protocol.Command, oldSource string, authorize func(protocol.Command) error) (protocol.Receipt, error) {
	var empty protocol.Receipt
	reject := func(detail string) (protocol.Receipt, error) {
		return terminal(ctx, tx, c, source, s, "rejected", detail)
	}
	op := s.Pending.String
	if op != operationKey(oldSource, old.ID) || s.Fence != old.Fence || !s.Managed || !sameSpec(s.Spec, old.Resource) {
		return reject("retained migration intent or fence differs")
	}
	plan, err := readNativeMigrationPlan(ctx, tx, op, old)
	if err != nil {
		return empty, err
	}
	a, err := j.adapterRegistry().For(old.Resource)
	native, ok := a.(engine.NativeVersionAdapter)
	if err != nil || !ok {
		return reject("native migration reconciliation capability unavailable")
	}
	if err = tx.Commit(); err != nil {
		return empty, err
	}
	binding, o, readErr := native.ObserveNativeMigration(ctx, old.Resource, plan)
	persist := context.WithoutCancel(ctx)
	tx, err = j.db.BeginTx(persist, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	current, err := readState(persist, tx, c.Resource.Key())
	if err != nil {
		return empty, err
	}
	if current.Pending.String != op || current.Fence != s.Fence || current.Local != s.Local ||
		!current.Managed || !sameSpec(current.Spec, old.Resource) {
		return empty, errors.New("native migration pending journal identity changed")
	}
	s = current
	if authorize != nil && authorize(c) != nil {
		return terminal(persist, tx, c, source, s, "rejected", "local grant no longer permits reconciliation")
	}
	if readErr != nil || !o.Present || !o.Owned || (binding != plan.Source && binding != plan.Target) {
		return terminal(persist, tx, c, source, s, "rejected", "pending native engine migration remains unknown; selection and claims retained")
	}
	result, detail := "rejected", "original migration not completed; exact owned selection retained for explicit repair or reverse migration"
	if binding == plan.Target && o.Exact {
		result, detail = "verified", "explicit readback confirms selected target and exact retained snapshot"
	}
	if err = storeNativeSelection(persist, tx, op, c.Resource.Key(), binding); err != nil {
		return empty, err
	}
	if err = finishResource(persist, tx, old, result == "verified"); err != nil {
		return empty, err
	}
	prior := receipt(old, s, result, detail)
	prior.Observed = observed(o)
	if err = updateReceipt(persist, tx, oldSource, prior); err != nil {
		return empty, err
	}
	r := receipt(c, s, "verified", "pending native engine migration reconciled: "+result)
	r.Observed = observed(o)
	return commitTerminal(persist, tx, c, source, r)
}
