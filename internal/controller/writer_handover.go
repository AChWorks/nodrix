package controller

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

// Selected public client identity, not an identity inferred from an archive.
// An absent/un-enrolled historical node uses the existing one-use
// registration contract when the caller explicitly selects enrollment.
// Never resurrect a revoked node as an incidental recovery effect.
type WriterHandoverSelection struct {
	CertificateSHA256 string
	Registration      *protocol.NodeRegistration
}

type WriterHandoverResult struct {
	ManifestSHA256        string `json:"manifest_sha256"`
	Node                  string `json:"node"`
	Generation            string `json:"writer_generation"`
	JournalSHA256         string `json:"journal_sha256"`
	State                 string `json:"state"`
	Enrolled              bool   `json:"enrolled"`
	Revoked               bool   `json:"revoked"`
	RetiredUnresolvedJobs int64  `json:"retired_unresolved_jobs"`
}

// AdmitWriterHandover consumes the trusted local selection produced by
// StageWriterHandover from the actual selected stopped Agent, after its
// durable new writer binding. The caller owns stable exclusive Agent
// identity, has verified actual effects/required trust and selects the
// client credential. This is not an untrusted network enrollment API.
// Import saved history and authority atomically with a single node's
// eligibility; no inferred receipt, replay, lowered fence, discarded
// claim, telemetry mutation, global fencing claim or automatic revival.
// Other nodes remain independent and may be reconciled later.
func (s *Store) AdmitWriterHandover(ctx context.Context, h recovery.WriterHandover, selection WriterHandoverSelection) (out WriterHandoverResult, err error) {
	node := h.Manifest.Node
	out = WriterHandoverResult{Node: node, Generation: s.writerGeneration, State: "not_admitted"}
	if s.writerGeneration == "" || h.Generation != s.writerGeneration || h.Manifest.Epoch != s.epoch ||
		!protocol.ValidWriterGeneration(h.PreviousGeneration) || h.PreviousGeneration == h.Generation ||
		!protocol.ValidDigest(selection.CertificateSHA256) {
		return out, writerConflict("handover_selection", "handover does not select this writer, epoch or client identity")
	}
	if err := recovery.ValidateAgentStateManifest(h.Manifest); err != nil {
		return out, err
	}
	journalVersion := h.Manifest.Components[0].SchemaVersion
	if !recovery.AgentJournalSchemaBound(journalVersion) {
		return out, writerConflict("handover_binding", "verified bound journal required")
	}
	out.JournalSHA256 = h.Manifest.Components[0].SHA256
	manifestBytes, err := json.Marshal(h.Manifest)
	if err != nil {
		return out, diagnostic.Wrap("recovery.writer.handover.manifest", err)
	}
	out.ManifestSHA256 = protocol.Digest(manifestBytes)
	if selection.Registration != nil {
		reg := *selection.Registration
		if reg.Node != node || reg.CertificateSHA256 != selection.CertificateSHA256 {
			return out, writerConflict("handover_registration", "explicit registration and selected client identity differ")
		}
	}
	tx, err := s.beginPathWrite(ctx, true)
	if err != nil {
		return out, diagnostic.Wrap("recovery.writer.handover.begin", err)
	}
	defer tx.Rollback(ctx)
	if err := requireDurableCommit(ctx, tx); err != nil {
		return out, diagnostic.Wrap("recovery.writer.handover.durability", err)
	}
	var current string
	if err := tx.QueryRow(ctx, "SELECT writer_generation FROM public.controller_identity WHERE singleton FOR SHARE").Scan(&current); err != nil {
		return out, diagnostic.Wrap("recovery.writer.handover.current", err)
	}
	if current != s.writerGeneration {
		return out, writerConflict("handover_generation", "selected Store is no longer the current writer")
	}
	// Serialize registration, revocation and handover of this exact node.
	var enrolled, revoked bool
	var certificate, activeCertificate, generation string
	err = tx.QueryRow(ctx, "SELECT enrolled,revoked,certificate,coalesce(active_certificate,certificate),writer_generation FROM public.nodes WHERE id=$1 FOR UPDATE", node).Scan(&enrolled, &revoked, &certificate, &activeCertificate, &generation)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if selection.Registration == nil {
			return out, writerConflict("handover_registration", "node absent from restored snapshot; select explicit enrollment")
		}
		reg := selection.Registration
		expiry, err := registrationExpiry(*reg)
		if err != nil {
			return out, err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO public.nodes(id,certificate,join_digest,join_expires) VALUES($1,$2,$3,$4)", node, reg.CertificateSHA256, reg.JoinSHA256, expiry); err != nil {
			return out, diagnostic.Wrap("recovery.writer.handover.register", err)
		}
	case err != nil:
		return out, diagnostic.Wrap("recovery.writer.handover.node", err)
	default:
		var priorDigest, priorManifest, priorCertificate, priorGeneration string
		err := tx.QueryRow(ctx, "SELECT journal_sha256,manifest_sha256,certificate,previous_generation FROM public.writer_handover_receipts WHERE generation=$1 AND node=$2", s.writerGeneration, node).Scan(&priorDigest, &priorManifest, &priorCertificate, &priorGeneration)
		if err == nil {
			if generation != s.writerGeneration || certificate != selection.CertificateSHA256 ||
				priorDigest != out.JournalSHA256 || priorManifest != out.ManifestSHA256 || priorCertificate != selection.CertificateSHA256 || priorGeneration != h.PreviousGeneration {
				return out, writerConflict("handover_receipt", "node already has a different accepted handover; reconcile current state")
			}
			out.Enrolled, out.Revoked, out.State = enrolled, revoked, "already_admitted"
			if err := countRetiredJobs(ctx, tx, node, s.writerGeneration, &out.RetiredUnresolvedJobs); err != nil {
				return out, err
			}
			return out, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return out, diagnostic.Wrap("recovery.writer.handover.receipt", err)
		}
		if revoked {
			return out, writerConflict("handover_revoked", "restored node is revoked; explicit identity resolution required")
		}
		if generation == s.writerGeneration && enrolled {
			return out, writerConflict("handover_active", "node already enrolled in this writer; do not import stale state")
		}
		if !enrolled {
			if selection.Registration == nil {
				return out, writerConflict("handover_registration", "node is not enrolled; select explicit enrollment")
			}
			reg := selection.Registration
			expiry, err := registrationExpiry(*reg)
			if err != nil {
				return out, err
			}
			if generation == s.writerGeneration {
				// The ordinary registration already exists. Reconcile its
				// exact credential and deadline under the same row lock.
				if activeCertificate != certificate || certificate != reg.CertificateSHA256 {
					return out, writerConflict("handover_registration", "pending client identity differs")
				}
				if err := s.registerFrom(ctx, tx, *reg); err != nil {
					return out, err
				}
			} else if _, err := tx.Exec(ctx, "UPDATE public.nodes SET join_digest=$2,join_expires=$3 WHERE id=$1", node, reg.JoinSHA256, expiry); err != nil {
				return out, diagnostic.Wrap("recovery.writer.handover.registration", err)
			}
		}
	}
	selectedAuthority, err := indexWriterAuthority(h.Resources)
	if err != nil {
		return out, err
	}
	if err := s.importWriterHistory(ctx, tx, h, selectedAuthority); err != nil {
		return out, err
	}
	if err := reconcileWriterAuthority(ctx, tx, node, selectedAuthority); err != nil {
		return out, err
	}
	// Recover a missing derived projection only for an exact settled
	// pairing stage that was already admitted in the saved workflow.
	// Existing desired/returned rows and unrelated history stay intact.
	pairingReceipts := selectedPairingReceipts(selectedAuthority, h.Operations)
	if err := restoreMissingPairingProjections(ctx, tx, selectedAuthority, h.Operations, pairingReceipts); err != nil {
		return out, err
	}
	// Eligibility is the final effect of the same transaction. Historical
	// last contact is not fresh contact under the newly selected writer.
	// Do not carry a pending proof across a writer change or reactivate
	// a retired credential from the restored history.
	if activeCertificate != selection.CertificateSHA256 {
		// The backup can predate proof on the source. Accept precisely
		// that reserved candidate only when this stopped Agent explicitly
		// selected it in the new writer handover.
		tag, err := tx.Exec(ctx, `UPDATE public.node_credentials SET activated_at=clock_timestamp()
   WHERE node=$1 AND certificate=$2 AND previous=$3 AND writer_generation=$4 AND activated_at IS NULL AND superseded_at IS NULL`,
			node, selection.CertificateSHA256, activeCertificate, generation)
		if err != nil {
			return out, err
		}
		if tag.RowsAffected() == 0 {
			if err := reserveInitialCredential(ctx, tx, node, s.writerGeneration, selection.CertificateSHA256); err != nil {
				return out, err
			}
		}
	}
	if _, err := tx.Exec(ctx, "UPDATE public.node_credentials SET superseded_at=clock_timestamp() WHERE node=$1 AND activated_at IS NULL AND superseded_at IS NULL", node); err != nil {
		return out, err
	}
	if _, err := tx.Exec(ctx, "UPDATE public.nodes SET certificate=$2,active_certificate=NULL,writer_generation=$3 WHERE id=$1", node, selection.CertificateSHA256, s.writerGeneration); err != nil {
		return out, diagnostic.Wrap("recovery.writer.handover.bind_node", err)
	}
	if _, err := tx.Exec(ctx, "INSERT INTO public.writer_handover_receipts(generation,node,journal_sha256,manifest_sha256,certificate,previous_generation,pairing_receipts) VALUES($1,$2,$3,$4,$5,$6,$7)", s.writerGeneration, node, out.JournalSHA256, out.ManifestSHA256, selection.CertificateSHA256, h.PreviousGeneration, pairingReceipts); err != nil {
		return out, diagnostic.Wrap("recovery.writer.handover.record", err)
	}
	if err := countRetiredJobs(ctx, tx, node, s.writerGeneration, &out.RetiredUnresolvedJobs); err != nil {
		return out, err
	}
	out.State = "commit_unknown"
	if err := tx.Commit(ctx); err != nil {
		return out, diagnostic.Wrap("recovery.writer.handover.commit_unknown", err)
	}
	out.State, out.Enrolled = "admitted", enrolled
	return out, nil
}

func countRetiredJobs(ctx context.Context, tx pgx.Tx, node, generation string, out *int64) error {
	return diagnostic.Wrap("recovery.writer.handover.retired_jobs", tx.QueryRow(ctx, `SELECT count(*) FROM public.jobs
WHERE node=$1 AND state IN ('queued','dispatched','uncertain') AND coalesce(command->>'writer_generation','')<>$2`, node, generation).Scan(out))
}

// Index the current authority once. Both the validated retained receipts
// and the restored Controller must agree with this same selected state.
func indexWriterAuthority(resources []recovery.ManagementAuthority) (map[string]recovery.ManagementAuthority, error) {
	selected := make(map[string]recovery.ManagementAuthority, len(resources))
	for _, r := range resources {
		engine, instance, ok := strings.Cut(r.Resource, ":")
		_, duplicate := selected[r.Resource]
		if !ok || !protocol.ValidID(engine) || !protocol.ValidID(instance) || !r.AuthorityKnown || r.Local == nil || r.Fence < 0 || duplicate {
			return nil, writerConflict("handover_authority", "invalid or duplicate saved resource authority")
		}
		selected[r.Resource] = r
	}
	return selected, nil
}

func reconcileWriterAuthority(ctx context.Context, tx pgx.Tx, node string, selected map[string]recovery.ManagementAuthority) error {
	type authority struct {
		fence int64
		local bool
	}
	rows, err := tx.Query(ctx, "SELECT resource,fence,local_authority FROM public.resource_authority WHERE node=$1", node)
	if err != nil {
		return diagnostic.Wrap("recovery.writer.handover.authority", err)
	}
	central := map[string]authority{}
	for rows.Next() {
		var key string
		var a authority
		if err := rows.Scan(&key, &a.fence, &a.local); err != nil {
			rows.Close()
			return diagnostic.Wrap("recovery.writer.handover.authority", err)
		}
		central[key] = a
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return diagnostic.Wrap("recovery.writer.handover.authority", err)
	}
	for key, r := range selected {
		old, exists := central[key]
		if exists && (old.fence > r.Fence || (old.fence == r.Fence && old.local != r.LocalAuthority)) {
			return writerConflict("handover_authority", "saved Agent authority regresses or contradicts restored authority; preserve both for explicit reconciliation")
		}
		if !exists || old.fence < r.Fence {
			if _, err := tx.Exec(ctx, `INSERT INTO public.resource_authority(node,resource,fence,local_authority) VALUES($1,$2,$3,$4)
ON CONFLICT(node,resource) DO UPDATE SET fence=excluded.fence,local_authority=excluded.local_authority`, node, r.Resource, r.Fence, r.LocalAuthority); err != nil {
				return diagnostic.Wrap("recovery.writer.handover.authority_update", err)
			}
		}
	}
	for key, old := range central {
		if _, exists := selected[key]; !exists && (old.fence > 0 || old.local) {
			return writerConflict("handover_authority", "restored noninitial authority is absent from selected Agent; reconcile missing local evidence")
		}
	}
	return nil
}

// Check retained authority evidence only at handover admission. A receipt
// describes its recorded fence, not a current host effect. Older fences
// may have different authority; equal fences must agree. Never infer or
// repair the selected journal's current authority from receipt history.
func checkWriterReceiptAuthority(selected map[string]recovery.ManagementAuthority, r protocol.Receipt) error {
	current, exists := selected[r.Resource]
	switch {
	case !exists:
		return writerConflict("handover_receipt_authority", "retained receipt has no corresponding selected current resource authority; reconcile the original journal")
	case r.CurrentFence > current.Fence:
		return writerConflict("handover_receipt_authority", "retained receipt fence exceeds selected current resource fence; reconcile the original journal")
	case r.CurrentFence == current.Fence && r.LocalAuthority != current.LocalAuthority:
		return writerConflict("handover_receipt_authority", "retained receipt contradicts selected local authority at the same fence; reconcile the original journal")
	default:
		return nil
	}
}

func (s *Store) importWriterHistory(ctx context.Context, tx pgx.Tx, h recovery.WriterHandover, selected map[string]recovery.ManagementAuthority) error {
	node := h.Manifest.Node
	seen := map[recovery.OperationIdentity]bool{}
	runs := map[string]bool{}
	for _, op := range h.Operations {
		ev := op.Evidence
		if seen[ev.Identity] {
			return writerConflict("handover_history", "duplicate saved operation identity")
		}
		seen[ev.Identity] = true
		projected, err := recovery.ProjectManagementOperation(ev.Identity, node, s.epoch, ev.State, &ev.Resource, &ev.Fingerprint, op.Command, op.Receipt, ev.Sent)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(projected, ev) {
			return writerConflict("handover_history", "saved operation projection differs from selected evidence")
		}
		var c protocol.Command
		if err := json.Unmarshal(op.Command, &c); err != nil {
			return diagnostic.Wrap("recovery.writer.handover.command", err)
		}
		if !protocol.ValidWriterGeneration(c.WriterGeneration) || c.WriterGeneration == s.writerGeneration ||
			c.ValidateSource(ev.Identity.Source) != nil {
			return writerConflict("handover_history", "selected history contains an incompatible writer generation")
		}
		var r *protocol.Receipt
		if len(op.Receipt) != 0 {
			r = &protocol.Receipt{}
			if err := json.Unmarshal(op.Receipt, r); err != nil {
				return diagnostic.Wrap("recovery.writer.handover.receipt_decode", err)
			}
			if r.ValidateFor(c, ev.Identity.Source) != nil {
				return writerConflict("handover_history", "saved receipt contradicts operation authority")
			}
			if !c.IsPathWorkload() {
				if err := checkWriterReceiptAuthority(selected, *r); err != nil {
					return err
				}
			}
		} else if ev.State != "pending" {
			return writerConflict("handover_history", "saved operation lacks its required receipt")
		}
		if c.IsPathWorkload() && !h.RetiredWriters[c.WriterGeneration] {
			return writerConflict("handover_history", "saved workload does not belong to a previous journal writer")
		}
		if ev.Identity.Source == "remote" {
			if c.IsPathWorkload() {
				runs[c.Path.RunID] = true
			}
			if err := importRemoteHistory(ctx, tx, c, ev, r, op); err != nil {
				return err
			}
		} else if err := importLocalHistory(ctx, tx, c, r, op); err != nil {
			return err
		}
	}
	// Compare all saved members, including a peer imported independently.
	for id := range runs {
		rows, err := tx.Query(ctx, pathRunSQL, id)
		if err != nil {
			return diagnostic.Wrap("recovery.writer.handover.path_run", err)
		}
		run, _, err := s.scanPathMembers(rows, id)
		if err != nil {
			return diagnostic.Wrap("recovery.writer.handover.path_run", err)
		}
		// A single saved report must pass the same native decoder as
		// receipt intake. Peer correlation is a separate read-time proof.
		for _, child := range run.Children {
			r := child.Receipt
			if r != nil && r.PathResult != nil && r.PathResult.Outcome == "completed" {
				if _, err := evidence.DecodePathReport(*child.Command.Path, child.Command.Epoch, *r.PathResult); err != nil {
					return writerConflict("handover_history", "invalid retained workload report")
				}
			}
		}
	}
	rows, err := tx.Query(ctx, `SELECT 'remote',id FROM public.jobs WHERE node=$1 AND receipt IS NOT NULL
UNION ALL SELECT 'local',id FROM public.local_evidence WHERE node=$1`, node)
	if err != nil {
		return diagnostic.Wrap("recovery.writer.handover.required_history", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id recovery.OperationIdentity
		if err := rows.Scan(&id.Source, &id.ID); err != nil {
			return diagnostic.Wrap("recovery.writer.handover.required_history", err)
		}
		if !seen[id] {
			return writerConflict("handover_history", "restored receipt is absent from selected Agent history; reconcile the actual journal")
		}
	}
	return diagnostic.Wrap("recovery.writer.handover.required_history", rows.Err())
}

// Imported history never updates desired/returned state or creates an
// executable current-generation job. Import timestamps are arrival
// observations, not fabricated original execution times.
func importRemoteHistory(ctx context.Context, tx pgx.Tx, c protocol.Command, ev recovery.ManagementOperation, r *protocol.Receipt, op recovery.SavedWriterOperation) error {
	var old protocol.Command
	var node, resource, state, fp string
	var prior []byte
	err := tx.QueryRow(ctx, "SELECT node,resource,command,fingerprint,state,receipt FROM public.jobs WHERE id=$1 FOR UPDATE", c.ID).Scan(&node, &resource, &old, &fp, &state, &prior)
	newState := "dispatched"
	if r != nil {
		newState = r.State
	}
	if errors.Is(err, pgx.ErrNoRows) {
		_, err = tx.Exec(ctx, `INSERT INTO public.jobs(id,node,resource,command,fingerprint,state,receipt,finished_at)
VALUES($1,$2,$3,$4,$5,$6,$7,CASE WHEN $7::jsonb IS NULL THEN NULL ELSE clock_timestamp() END)`, c.ID, c.Node, ev.Resource, op.Command, ev.Fingerprint, newState, nullableJSON(op.Receipt))
		return diagnostic.Wrap("recovery.writer.handover.remote_insert", err)
	}
	if err != nil {
		return diagnostic.Wrap("recovery.writer.handover.remote_read", err)
	}
	if node != c.Node || resource != ev.Resource || fp != ev.Fingerprint || old.Fingerprint() != fp {
		return writerConflict("handover_history", "restored remote operation identity or fingerprint differs")
	}
	equal, err := compareImportedReceipt(c, "remote", state, prior, r)
	if err != nil {
		return err
	}
	if equal && (state != "queued" || newState != "dispatched") {
		return nil
	}
	_, err = tx.Exec(ctx, `UPDATE public.jobs SET state=$2,receipt=$3,
finished_at=CASE WHEN $3::jsonb IS NULL THEN finished_at ELSE clock_timestamp() END WHERE id=$1`, c.ID, newState, nullableJSON(op.Receipt))
	return diagnostic.Wrap("recovery.writer.handover.remote_update", err)
}

func importLocalHistory(ctx context.Context, tx pgx.Tx, c protocol.Command, r *protocol.Receipt, op recovery.SavedWriterOperation) error {
	var old protocol.Command
	var prior []byte
	err := tx.QueryRow(ctx, "SELECT command,receipt FROM public.local_evidence WHERE node=$1 AND id=$2 FOR UPDATE", c.Node, c.ID).Scan(&old, &prior)
	if errors.Is(err, pgx.ErrNoRows) {
		if r == nil {
			return nil
		} // unresolved local claim remains in the journal
		_, err = tx.Exec(ctx, "INSERT INTO public.local_evidence(node,id,command,receipt) VALUES($1,$2,$3,$4)", c.Node, c.ID, op.Command, op.Receipt)
		return diagnostic.Wrap("recovery.writer.handover.local_insert", err)
	}
	if err != nil {
		return diagnostic.Wrap("recovery.writer.handover.local_read", err)
	}
	if old.Fingerprint() != c.Fingerprint() {
		return writerConflict("handover_history", "restored local operation fingerprint differs")
	}
	var previous protocol.Receipt
	if err := json.Unmarshal(prior, &previous); err != nil {
		return diagnostic.Wrap("recovery.writer.handover.local_receipt", err)
	}
	equal, err := compareImportedReceipt(c, "local", previous.State, prior, r)
	if err != nil || equal {
		return err
	}
	_, err = tx.Exec(ctx, "UPDATE public.local_evidence SET receipt=$3,received_at=clock_timestamp() WHERE node=$1 AND id=$2", c.Node, c.ID, op.Receipt)
	return diagnostic.Wrap("recovery.writer.handover.local_update", err)
}

func compareImportedReceipt(c protocol.Command, source, state string, raw []byte, next *protocol.Receipt) (bool, error) {
	if len(raw) == 0 {
		if state != "queued" && state != "dispatched" {
			return false, writerConflict("handover_history", "restored operation lacks its required receipt")
		}
		return next == nil, nil
	}
	var previous protocol.Receipt
	if err := json.Unmarshal(raw, &previous); err != nil {
		return false, diagnostic.Wrap("recovery.writer.handover.previous_receipt", err)
	}
	if previous.State != state || previous.ValidateFor(c, source) != nil {
		return false, writerConflict("handover_history", "restored receipt is inconsistent")
	}
	if next == nil {
		return false, writerConflict("handover_history", "selected Agent lacks a retained Controller receipt")
	}
	if previous.Equal(*next) {
		return true, nil
	}
	if c.IsPathWorkload() || !canAdvanceReceipt(previous, *next) {
		return false, writerConflict("handover_history", "selected Agent and restored terminal receipts conflict")
	}
	return false, nil
}

func nullableJSON(raw []byte) any {
	if len(raw) == 0 {
		return nil
	}
	return raw
}
