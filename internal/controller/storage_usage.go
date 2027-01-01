package controller

import (
	"context"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// Categories describe storage attribution, not eligibility for deletion.
// Stream frontiers, incident checkpoints, policies and current authority
// remain operational data; raw observations and transitions are history.
const (
	storageHistory     = "telemetry_history"
	storageOperational = "operational_data"
)

type ControllerRelationStorage struct {
	Table    string `json:"table"`
	Category string `json:"category"`
	// Native relation size includes indexes, TOAST and auxiliary forks.
	// Nil means not observed, not zero bytes or safe to remove.
	TotalBytes *int64 `json:"total_bytes,omitempty"`
}

type ControllerStorageCategory struct {
	Category            string `json:"category"`
	ObservedBytes       int64  `json:"observed_bytes"`
	ObservedRelations   int    `json:"observed_relations"`
	UnobservedRelations int    `json:"unobserved_relations"`
}

type ControllerStorageUsage struct {
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	// pg_database_size includes the connected database's other objects
	// and system catalogs, across its tablespaces. It excludes shared
	// cluster storage, WAL, logs and backups. This is a separate native
	// file-length observation, not physical device allocation.
	DatabaseBytes *int64                      `json:"database_bytes,omitempty"`
	Relations     []ControllerRelationStorage `json:"relations"`
	Categories    []ControllerStorageCategory `json:"categories"`
}

// Use the owned schema, not arbitrary same-host databases or extension
// objects. An unknown table is not silently classified as NODRIX history.
func controllerStorageRelations() []ControllerRelationStorage {
	return []ControllerRelationStorage{
		{Table: "controller_identity", Category: storageOperational},
		{Table: "nodes", Category: storageOperational},
		{Table: "node_credentials", Category: storageOperational},
		{Table: "node_metadata", Category: storageOperational},
		{Table: "services", Category: storageOperational},
		{Table: "service_revisions", Category: storageOperational},
		{Table: "ssh_bootstrap_credentials", Category: storageOperational},
		{Table: "api_clients", Category: storageOperational},
		{Table: "human_accounts", Category: storageOperational},
		{Table: "agent_updates", Category: storageOperational},
		{Table: "agent_rollouts", Category: storageOperational},
		{Table: "writer_transitions", Category: storageOperational},
		{Table: "writer_handover_receipts", Category: storageOperational},
		{Table: "resource_authority", Category: storageOperational},
		{Table: "jobs", Category: storageOperational},
		{Table: "creation_materials", Category: storageOperational},
		{Table: "creation_workflow_stages", Category: storageOperational},
		{Table: "creation_workflow_plans", Category: storageOperational},
		{Table: "connection_revisions", Category: storageOperational},
		{Table: "connection_workflow_names", Category: storageOperational},
		{Table: "protected_handoffs", Category: storageOperational},
		{Table: "desired", Category: storageOperational},
		{Table: "local_evidence", Category: storageOperational},
		{Table: "returned_state", Category: storageOperational},
		{Table: "telemetry_streams", Category: storageOperational},
		{Table: "telemetry_observations", Category: storageHistory},
		{Table: "incident_policy_revisions", Category: storageOperational},
		{Table: "incident_domains", Category: storageOperational},
		{Table: "incident_transitions", Category: storageHistory},
		{Table: "alert_deliveries", Category: storageOperational},
		{Table: "alert_delivery_attempts", Category: storageHistory},
		// Manual request receipts and the scheduler's policy and latest
		// endpoint state are operational, including pending reservations.
		{Table: "external_checks", Category: storageOperational},
		{Table: "automatic_policy", Category: storageOperational},
		{Table: "automatic_checks", Category: storageOperational},
	}
}

func summarizeControllerStorage(relations []ControllerRelationStorage) []ControllerStorageCategory {
	out := []ControllerStorageCategory{{Category: storageHistory}, {Category: storageOperational}}
	for _, relation := range relations {
		for i := range out {
			category := &out[i]
			if relation.Category != category.Category {
				continue
			}
			if relation.TotalBytes == nil {
				category.UnobservedRelations++
			} else {
				category.ObservedRelations++
				category.ObservedBytes += *relation.TotalBytes
			}
		}
	}
	return out
}

// InspectStorage uses native read-only size functions through the existing
// Store pool. It does not count/scan data rows, acquire writer locks, reset
// statistics, vacuum or change database state. Native sizes can change
// during concurrent intake/maintenance; totals are not an atomic storage
// snapshot, a reclaim estimate or a quota. Preserve independent successful
// observations on failure and return the diagnostic to the caller.
func (s *Store) InspectStorage(ctx context.Context) (out ControllerStorageUsage, err error) {
	out.StartedAt = time.Now().UTC()
	out.Relations = controllerStorageRelations()
	defer func() {
		out.Categories = summarizeControllerStorage(out.Relations)
		out.FinishedAt = time.Now().UTC()
	}()
	var size int64
	if e := s.db.QueryRow(ctx, "SELECT pg_catalog.pg_database_size(pg_catalog.current_database())").Scan(&size); e != nil {
		err = diagnostic.Wrap("storage.controller.database_size", e)
	} else {
		out.DatabaseBytes = &size
	}
	names := make([]string, len(out.Relations))
	byName := make(map[string]int, len(names))
	for i, relation := range out.Relations {
		names[i] = relation.Table
		byName[relation.Table] = i
	}
	rows, e := s.db.Query(ctx, `
SELECT c.relname::text, pg_catalog.pg_total_relation_size(c.oid)
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
WHERE n.nspname='public' AND c.relkind='r' AND c.relname::text=ANY($1::text[])
`, names)
	if e != nil {
		return out, errors.Join(err, diagnostic.Wrap("storage.controller.relation_sizes", e))
	}
	defer rows.Close()
	for rows.Next() {
		var table string
		var bytes *int64
		if e := rows.Scan(&table, &bytes); e != nil {
			return out, errors.Join(err, diagnostic.Wrap("storage.controller.read_relation_size", e))
		}
		out.Relations[byName[table]].TotalBytes = bytes
	}
	return out, errors.Join(err, diagnostic.Wrap("storage.controller.relation_sizes", rows.Err()))
}
