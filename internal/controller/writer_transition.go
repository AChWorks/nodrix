package controller

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"reflect"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

type WriterTransition struct {
	RestoreOperation string `json:"restore_operation"`
	Epoch            string `json:"epoch"`
	Generation       string `json:"writer_generation"`
	PredecessorKey   string `json:"predecessor_key"`
	State            string `json:"state"`
}

// The caller selects the exact recorded restore and has independently
// resolved any uncertain native process/outcome, exclusive stopped
// destination ownership, actual data/trust/deployment requirements and
// the fresh key. A matching database identity is not that authorization.
// The original certificate bytes are checked against the accepted manifest;
// the new public certificate is independently selected, not archived.
type WriterTransitionInput struct {
	Expected             RestoreOperation
	SourceCertificatePEM []byte            `json:"-"`
	SelectedCertificate  *x509.Certificate `json:"-"`
}

func writerConflict(stage, detail string) error {
	return diagnostic.Known("recovery.writer."+stage, "conflict", errors.New(detail))
}

func originalWriterKey(m recovery.Manifest, certPEM []byte) (string, error) {
	for _, c := range m.Components {
		if c.Name != recovery.CertMember {
			continue
		}
		if uint64(len(certPEM)) != c.Bytes || protocol.Digest(certPEM) != c.SHA256 {
			return "", writerConflict("source_certificate", "selected original certificate differs from accepted restore material")
		}
		return writerKeyFromPEM(certPEM)
	}
	return "", writerConflict("source_certificate", "accepted original certificate member missing")
}

func writerKeyFromPEM(certPEM []byte) (string, error) {
	for {
		block, rest := pem.Decode(certPEM)
		if block == nil {
			return "", writerConflict("source_certificate", "accepted original certificate is unavailable")
		}
		if block.Type != "CERTIFICATE" {
			certPEM = rest
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return "", diagnostic.Wrap("recovery.writer.source_certificate", err)
		}
		return protocol.WriterKey(cert), nil
	}
}

// PrepareRestoredWriter changes only the independently selected, exclusive
// restored database. A new key-bound generation starts with no recovered
// node admitted. Preserve original commands, receipts, fences, telemetry,
// node registrations and revocations. No network listener, Agent/host
// mutation, credential generation or old-Controller contact. The
// transition row is the durable commit evidence, not the old restore
// record. Reobserving the exact same selection is safe after uncertainty.
func PrepareRestoredWriter(ctx context.Context, recordPath string, target *pgx.ConnConfig, in WriterTransitionInput) (out WriterTransition, err error) {
	record, err := ReadRestoreOperation(recordPath)
	if err != nil {
		return out, err
	}
	if record.Intent == nil || record.State == RestoreNotStarted || !reflect.DeepEqual(record, in.Expected) || target == nil {
		return out, writerConflict("restore_selection", "select the exact accepted recorded restore and independent destination")
	}
	oldKey, err := originalWriterKey(record.Intent.Source, in.SourceCertificatePEM)
	if err != nil {
		return out, err
	}
	newKey := protocol.WriterKey(in.SelectedCertificate)
	if !protocol.ValidDigest(oldKey) || !protocol.ValidDigest(newKey) || oldKey == newKey {
		return out, writerConflict("generation", "selected recovered writer must have a fresh independently trusted key")
	}
	out = WriterTransition{RestoreOperation: record.Start.ID, Epoch: record.Intent.Source.Snapshot.Epoch, Generation: newKey, PredecessorKey: oldKey, State: "not_prepared"}
	conn, err := pgx.ConnectConfig(ctx, target.Copy())
	if err != nil {
		return out, diagnostic.Wrap("recovery.writer.connect", err)
	}
	defer conn.Close(context.Background())
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return out, diagnostic.Wrap("recovery.writer.begin", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SET LOCAL search_path=pg_catalog"); err != nil {
		return out, diagnostic.Wrap("recovery.writer.search_path", err)
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", schemaMigrationLock); err != nil {
		return out, diagnostic.Wrap("recovery.writer.schema_lock", err)
	}
	_, source := restoreSourceCatalog(record.Intent.Source)
	actual, err := readRestoreTarget(ctx, tx, source)
	if err != nil {
		return out, err
	}
	if !sameRestoreDatabase(record.Intent.Target, actual) || !actual.ControllerIdentityRelation {
		return out, writerConflict("target", "observed destination differs from recorded restore target")
	}
	var epoch string
	var version int
	if err := tx.QueryRow(ctx, "SELECT epoch,schema_version FROM public.controller_identity WHERE singleton FOR UPDATE").Scan(&epoch, &version); err != nil {
		return out, diagnostic.Wrap("recovery.writer.identity", err)
	}
	if epoch != out.Epoch || !SupportsControllerSchema(version) {
		return out, writerConflict("identity", "restored epoch or schema is incompatible with selected transition")
	}
	// A version-1 archive predating this implementation may not contain
	// the additive metadata. Use the same schema as ordinary startup.
	if _, err := tx.Exec(ctx, writerSchema); err != nil {
		return out, diagnostic.Wrap("recovery.writer.schema", err)
	}
	var current string
	if err := tx.QueryRow(ctx, "SELECT writer_generation FROM public.controller_identity WHERE singleton").Scan(&current); err != nil {
		return out, diagnostic.Wrap("recovery.writer.current", err)
	}
	if current == newKey && controllerSchemaBound(version) {
		var previous, operation string
		if err := tx.QueryRow(ctx, "SELECT predecessor_key,restore_operation FROM public.writer_transitions WHERE generation=$1", current).Scan(&previous, &operation); err != nil {
			return out, diagnostic.Wrap("recovery.writer.transition", err)
		}
		if previous != oldKey || operation != record.Start.ID {
			return out, writerConflict("transition", "existing writer belongs to a different restore transition")
		}
		// No mutation on repeat; the existing marker is the evidence.
		out.State = "already_prepared"
		return out, nil
	}
	if version != record.Intent.Source.Snapshot.SchemaVersion ||
		(!controllerSchemaBound(version) && current != "") || (controllerSchemaBound(version) && current != oldKey) {
		return out, writerConflict("predecessor", "restored writer differs from selected source generation")
	}
	var reused bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM public.writer_transitions WHERE generation=$1 OR predecessor_key=$1)", newKey).Scan(&reused); err != nil {
		return out, diagnostic.Wrap("recovery.writer.previous_keys", err)
	}
	if reused {
		return out, writerConflict("generation", "previously recorded writer key cannot be reused")
	}
	// Keep retired generation keys and exact operation provenance. A
	// conflicting key/record cannot overwrite an existing transition.
	if err := requireDurableCommit(ctx, tx); err != nil {
		return out, diagnostic.Wrap("recovery.writer.durability", err)
	}
	if _, err := tx.Exec(ctx, "INSERT INTO public.writer_transitions(generation,predecessor_key,restore_operation) VALUES($1,$2,$3)", newKey, oldKey, record.Start.ID); err != nil {
		return out, diagnostic.Wrap("recovery.writer.insert_transition", err)
	}
	if version == 1 {
		if _, err := tx.Exec(ctx, `ALTER TABLE public.controller_identity DROP CONSTRAINT IF EXISTS controller_identity_schema_version_check;
ALTER TABLE public.controller_identity ADD CONSTRAINT controller_identity_schema_version_check CHECK(schema_version IN (1,2))`); err != nil {
			return out, diagnostic.Wrap("recovery.writer.schema_version", err)
		}
	}
	nextVersion := 2
	if version >= 19 {
		nextVersion = 20
	} else if version >= 17 {
		nextVersion = 18
	} else if version >= 15 {
		nextVersion = 16
	} else if version >= 13 {
		nextVersion = 14
	} else if version >= 11 {
		nextVersion = 12
	} else if version >= 9 {
		nextVersion = 10
	} else if version >= 7 {
		nextVersion = 8
	} else if version >= 5 {
		nextVersion = 6
	} else if version >= 3 {
		nextVersion = 4
	}
	if _, err := tx.Exec(ctx, "UPDATE public.controller_identity SET schema_version=$2,writer_generation=$1 WHERE singleton", newKey, nextVersion); err != nil {
		return out, diagnostic.Wrap("recovery.writer.bind", err)
	}
	out.State = "commit_unknown"
	if err := tx.Commit(ctx); err != nil {
		return out, diagnostic.Wrap("recovery.writer.commit_unknown", err)
	}
	out.State = "prepared"
	return out, nil
}
