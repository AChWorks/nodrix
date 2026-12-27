package controller

import (
	"context"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// List evidence describes individual selected members, not end-to-end health.
type ConnectionListMember struct {
	Node             string    `json:"node"`
	Resource         string    `json:"resource"`
	Mode             string    `json:"mode,omitempty"`
	Role             string    `json:"role,omitempty"`
	State            string    `json:"state"`
	Reason           string    `json:"reason"`
	SourceFreshness  string    `json:"source_freshness,omitempty"`
	ReceiptFreshness string    `json:"receipt_freshness,omitempty"`
	ReceivedAt       time.Time `json:"received_at,omitempty"`
}

type connectionListRecord struct {
	fence            int64
	writer           string
	current          currentResourceRecord
	desiredLifecycle string
	receiptExists    bool
}

// Only an identical current selection can supply facts for an association.
func connectionListRecordMatches(sel InspectSelection, epoch, writer string, r connectionListRecord) bool {
	current := InspectSelection{Node: sel.Node, Resource: sel.Resource, Epoch: epoch, WriterGeneration: writer, Fence: r.fence, Source: r.current.source, OperationID: r.current.operation}
	return r.writer == writer && r.current.present != nil && r.current.source != "" && r.receiptExists && samePairSelection(sel, current)
}

func nativeListResource(resource string) bool {
	switch protocol.TelemetryKind(resource) {
	case protocol.TelemetrySTL, protocol.TelemetryBackhaul, protocol.TelemetryFRP:
		return true
	}
	return false
}

func connectionListCandidateMatches(v RuntimeSelection) bool {
	if v.Candidate == nil {
		return false
	}
	e := v.Expectation
	matches := func(node, epoch, resource string, fence *int64, digest string) bool {
		return node == e.Node && epoch == e.Epoch && resource == e.Resource && fence != nil && *fence == e.Fence && digest == e.SpecSHA256
	}
	switch sample := v.Candidate.Observation.(type) {
	case evidence.ManagedLinkEvidence:
		return matches(sample.Node, sample.Epoch, sample.Resource, sample.Fence, sample.SpecSHA256)
	case evidence.ManagedBackhaulEvidence:
		return matches(sample.Node, sample.Epoch, sample.Resource, sample.Fence, sample.SpecSHA256)
	case evidence.ManagedFRPEvidence:
		return matches(sample.Node, sample.Epoch, sample.Resource, sample.Fence, sample.SpecSHA256)
	}
	return false
}

// All reads share the list snapshot and are bounded by visible membership.
// No inventory, inspection, management or traffic reads are performed.
func (s *Store) fillConnectionListEvidence(ctx context.Context, tx pgx.Tx, at time.Time, rows []ConnectionSummary, members [][]CreationPairMember, canEvidence func(InspectSelection) bool) error {
	var keys []accessPair
	seen := map[accessPair]bool{}
	for i, group := range members {
		for _, member := range group {
			sel := member.Selection
			if !nativeListResource(sel.Resource) {
				continue
			}
			entry := ConnectionListMember{Node: sel.Node, Resource: sel.Resource, State: "unknown", Reason: "unobserved"}
			if canEvidence != nil && !canEvidence(sel) {
				entry.State, entry.Reason = "not_read", "monitoring_diagnosis_scope"
			} else if sel.Epoch != s.epoch || sel.WriterGeneration != s.writerGeneration {
				entry.Reason = "historical_writer"
			} else {
				key := accessPair{sel.Node, sel.Resource}
				if !seen[key] {
					seen[key] = true
					keys = append(keys, key)
				}
			}
			rows[i].NativeEvidence = append(rows[i].NativeEvidence, entry)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	records := make(map[accessPair]connectionListRecord, len(keys))
	query := "SELECT a.node,a.resource,a.fence,n.writer_generation," + currentResourceRecordFields + `,
 CASE WHEN d.verified_fence=a.fence THEN coalesce(j.receipt->>'desired_lifecycle','') WHEN r.fence=a.fence THEN coalesce(le.receipt->>'desired_lifecycle','') ELSE '' END,
 CASE WHEN d.verified_fence=a.fence THEN j.id IS NOT NULL WHEN r.fence=a.fence THEN le.id IS NOT NULL ELSE false END` + currentResourceRecordTables + `
 JOIN nodes n ON n.id=a.node
 JOIN jsonb_to_recordset($1::jsonb) AS k(node text,resource text) ON k.node=a.node AND k.resource=a.resource
 LEFT JOIN jobs j ON j.id=d.operation_id
 LEFT JOIN local_evidence le ON le.node=r.node AND le.id=r.operation_id`
	result, err := tx.Query(ctx, query, keys)
	if err != nil {
		return err
	}
	for result.Next() {
		var key accessPair
		var r connectionListRecord
		if err = result.Scan(&key.Node, &key.Resource, &r.fence, &r.writer, &r.current.spec, &r.current.present, &r.current.source, &r.current.operation, &r.current.localAuthority, &r.desiredLifecycle, &r.receiptExists); err != nil {
			result.Close()
			return err
		}
		records[key] = r
	}
	result.Close()
	if err = result.Err(); err != nil {
		return err
	}
	var expected []evidence.RuntimeExpectation
	var targets [][]*ConnectionListMember
	runtimeIndex := map[accessPair]int{}
	for i, group := range members {
		index := 0
		for _, member := range group {
			sel := member.Selection
			if !nativeListResource(sel.Resource) {
				continue
			}
			entry := &rows[i].NativeEvidence[index]
			index++
			if entry.State == "not_read" || entry.Reason == "historical_writer" {
				continue
			}
			r, ok := records[accessPair{sel.Node, sel.Resource}]
			if !ok {
				continue
			}
			if !connectionListRecordMatches(sel, s.epoch, s.writerGeneration, r) {
				entry.Reason = "selection_changed"
				continue
			}
			spec, e := r.current.resource(sel.Resource)
			if e != nil {
				return e
			}
			entry.Mode, entry.Role = monitoringInstanceRecordedModeRole(spec)
			switch {
			case r.desiredLifecycle == protocol.InstanceStopped:
				entry.Reason = "intentionally_stopped"
			case r.desiredLifecycle == protocol.InstanceDetached:
				entry.Reason = "detached"
			case !*r.current.present:
				entry.Reason = "managed_configuration_absent"
			default:
				key := accessPair{sel.Node, sel.Resource}
				if index, ok := runtimeIndex[key]; ok {
					targets[index] = append(targets[index], entry)
					continue
				}
				expectation, e := runtimeExpectationForRecord(sel, inspectionRecord{Spec: spec, RecordedFence: r.fence, Present: true, LocalAuthority: r.current.localAuthority})
				if e != nil {
					return e
				}
				runtimeIndex[key] = len(expected)
				expected = append(expected, expectation)
				targets = append(targets, []*ConnectionListMember{entry})
			}
		}
	}
	runtime, err := s.readNativeRuntimeBatch(ctx, tx, at, DefaultDiscoveryPolicy(), expected)
	if err != nil {
		return err
	}
	for i, observation := range runtime {
		for _, entry := range targets[i] {
			entry.State, entry.Reason = selectedLocalRuntime(observation)
			if connectionListCandidateMatches(observation) {
				entry.SourceFreshness = observation.Candidate.Source.State
				entry.ReceiptFreshness = observation.Candidate.Receipt.State
				entry.ReceivedAt = observation.Candidate.Receipt.ReceivedAt
			}
		}
	}
	return nil
}
