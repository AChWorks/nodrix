package agent

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"os"
	"slices"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The monitoring spool is intentionally not an operation/receipt store.
// Only immutable observations are lossy under its explicit byte budget.
type TelemetrySpool struct {
	db       *sql.DB
	lock     *os.File
	node     string
	epoch    string
	maxBytes int64
	// Accessed only by the single sender. Fail closed on a known 409 even
	// if the durable conflict update temporarily fails.
	conflictPending bool
}

// Stream identifies this durable spool incarnation, not a kernel counter
// lineage. Sequence is publication order; acquisition order is in Payload.
type TelemetryRecord struct {
	Stream   string          `json:"stream"`
	Sequence int64           `json:"sequence"`
	Payload  json.RawMessage `json:"observation"`
}

type TelemetryStats struct {
	Stream       string
	LastSequence int64
	Dropped      int64
	QueuedBytes  int64
}

// OpenTelemetrySpool uses a separate SQLite file/connection/lock from the
// management Journal. maxBytes bounds queued serialized payload bytes, not
// the filesystem's allocation or WAL overhead. A reduced budget trims only
// monitoring data, and never deletes operation receipts. One immutable
// delivery snapshot (bounded by one record at its original queue budget)
// may additionally survive eviction or a later policy shrink.
func OpenTelemetrySpool(ctx context.Context, journalPath, node, epoch string, maxBytes int64) (*TelemetrySpool, error) {
	if !protocol.ValidID(node) || !protocol.ValidID(epoch) || maxBytes <= 0 {
		return nil, errors.New("telemetry requires node, epoch and positive buffer bytes")
	}
	db, lock, err := openOwnedSQLite(journalPath+".telemetry", "telemetry spool")
	if err != nil {
		return nil, err
	}
	s := &TelemetrySpool{db: db, lock: lock, node: node, epoch: epoch, maxBytes: maxBytes}
	if err = s.init(ctx); err != nil {
		s.Close()
		return nil, err
	}
	var mode string
	if err = s.db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&mode); err != nil || mode != "wal" {
		s.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("telemetry WAL unavailable")
	}
	return s, nil
}

func (s *TelemetrySpool) Close() { s.db.Close(); s.lock.Close() }

const telemetrySchemaV1 = `
CREATE TABLE telemetry_identity (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 node TEXT NOT NULL, epoch TEXT NOT NULL, stream TEXT NOT NULL,
 last_sequence INTEGER NOT NULL CHECK(last_sequence>=0),
 dropped INTEGER NOT NULL CHECK(dropped>=0 AND dropped<=last_sequence),
 queued_bytes INTEGER NOT NULL CHECK(queued_bytes>=0)
);
CREATE TABLE telemetry_outbox (
 seq INTEGER PRIMARY KEY CHECK(seq>0), payload BLOB NOT NULL CHECK(length(payload)>0)
);
`

const telemetrySchemaDelivery = `
CREATE TABLE telemetry_delivery (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 publication BLOB NOT NULL CHECK(length(publication)>0),
 recorded_at TEXT NOT NULL,
 conflicted_at TEXT
);
`

func (s *TelemetrySpool) init(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if err = validateTelemetryApplication(ctx, tx); err != nil {
		return err
	}
	switch version {
	case 0:
		var count int
		if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master").Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return errors.New("unowned existing telemetry database")
		}
		if _, err = tx.ExecContext(ctx, telemetrySchemaV1+"PRAGMA user_version=1;"); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO telemetry_identity VALUES(1,?,?,?,0,0,0)", s.node, s.epoch, rand.Text()); err != nil {
			return err
		}
	case 1, 2, telemetryTyped, telemetryRegistration:
	default:
		return unsupportedSQLiteSchema("telemetry.schema", version)
	}
	stats, err := readTelemetryRecoveryStats(ctx, tx, s.node, s.epoch)
	if err != nil {
		return err
	}
	// Upgrade only after verifying the existing file and its identity.
	// One extra immutable in-flight snapshot survives a process crash
	// and any FIFO eviction, so a known 409 cannot disappear on restart.
	if version < 2 {
		if _, err = tx.ExecContext(ctx, telemetrySchemaDelivery+"PRAGMA user_version=2;"); err != nil {
			return err
		}
	}
	if err = validateTelemetryRecoveryDelivery(ctx, tx, s.node, s.epoch, stats); err != nil {
		return err
	}
	if err = trimTelemetry(ctx, tx, &stats, s.maxBytes); err != nil {
		return err
	}
	if err = writeTelemetryStats(ctx, tx, stats); err != nil {
		return err
	}
	return tx.Commit()
}

// The read-only recovery preconditions are shared by ordinary startup and
// offline capture/staging. Migration, trimming and ACKs stay in runtime.
func validateTelemetryApplication(ctx context.Context, q telemetryQuery) error {
	// NODRIX has not assigned an SQLite application_id to this spool
	// schema. A nonzero ID independently identifies another application;
	// do not claim it even if user_version or table names happen to match.
	var applicationID int64
	if err := q.QueryRowContext(ctx, "PRAGMA application_id").Scan(&applicationID); err != nil {
		return err
	}
	if applicationID != 0 {
		return diagnostic.Known("telemetry.application_identity", "validation", errors.New("foreign telemetry database application identity"))
	}
	return nil
}

func readTelemetryRecoveryStats(ctx context.Context, q telemetryQuery, node, epoch string) (TelemetryStats, error) {
	var actualNode, actualEpoch, stream string
	if err := q.QueryRowContext(ctx, "SELECT node,epoch,stream FROM telemetry_identity WHERE singleton=1").Scan(&actualNode, &actualEpoch, &stream); err != nil {
		return TelemetryStats{}, err
	}
	if actualNode != node || actualEpoch != epoch || !protocol.ValidID(stream) {
		return TelemetryStats{}, diagnostic.Known("telemetry.identity", "conflict", errors.New("telemetry spool identity mismatch"))
	}
	stats, err := readTelemetryStats(ctx, q)
	if err != nil {
		return TelemetryStats{}, err
	}
	// Verify stored accounting at reopen, including rollback/restored copies.
	var bytes, highest int64
	if err = q.QueryRowContext(ctx, "SELECT coalesce(sum(length(payload)),0),coalesce(max(seq),0) FROM telemetry_outbox").Scan(&bytes, &highest); err != nil {
		return TelemetryStats{}, err
	}
	if bytes != stats.QueuedBytes || highest > stats.LastSequence {
		return TelemetryStats{}, diagnostic.Known("telemetry.accounting", "validation", errors.New("inconsistent telemetry spool accounting"))
	}
	return stats, nil
}

func validateTelemetryRecoveryDelivery(ctx context.Context, q telemetryQuery, node, epoch string, stats TelemetryStats) error {
	pending, _, exists, err := readDelivery(ctx, q)
	if err != nil {
		return err
	}
	if exists && (pending.Validate() != nil || pending.Node != node || pending.Epoch != epoch ||
		pending.Stream != stats.Stream || pending.LastSequence > stats.LastSequence || pending.Dropped > stats.Dropped) {
		return diagnostic.Known("telemetry.delivery_evidence", "validation", errors.New("inconsistent telemetry delivery evidence"))
	}
	return nil
}

type telemetryQuery interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func readTelemetryStats(ctx context.Context, q telemetryQuery) (v TelemetryStats, err error) {
	err = q.QueryRowContext(ctx, "SELECT stream,last_sequence,dropped,queued_bytes FROM telemetry_identity WHERE singleton=1").Scan(&v.Stream, &v.LastSequence, &v.Dropped, &v.QueuedBytes)
	return
}
func writeTelemetryStats(ctx context.Context, tx *sql.Tx, v TelemetryStats) error {
	_, err := tx.ExecContext(ctx, "UPDATE telemetry_identity SET last_sequence=?,dropped=?,queued_bytes=? WHERE singleton=1", v.LastSequence, v.Dropped, v.QueuedBytes)
	return err
}

func trimTelemetry(ctx context.Context, tx *sql.Tx, v *TelemetryStats, target int64) error {
	// Evict FIFO only as needed. Normally each append removes at most the
	// bytes it introduces; a policy reduction can trim more at reopen.
	for v.QueuedBytes > target {
		var size int64
		err := tx.QueryRowContext(ctx, "DELETE FROM telemetry_outbox WHERE seq=(SELECT min(seq) FROM telemetry_outbox) RETURNING length(payload)").Scan(&size)
		if err != nil {
			return err
		}
		v.QueuedBytes -= size
		v.Dropped++
	}
	return nil
}

// Append preserves the full typed observation, including failed acquisitions,
// nil counters, uint64 values, clock windows and retired lineages. It does
// not infer continuity or rates from publication sequence. Oversized records
// consume a sequence and increment loss rather than erasing the whole queue.
func (s *TelemetrySpool) Append(ctx context.Context, sample evidence.TelemetrySample) (stats TelemetryStats, lost bool, err error) {
	id, err := evidence.TelemetrySampleIdentity(sample)
	if err != nil {
		return stats, false, err
	}
	if id.Node != s.node || id.Epoch != s.epoch {
		return stats, false, errors.New("foreign telemetry observation")
	}
	payload, err := json.Marshal(sample)
	if err != nil {
		return stats, false, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return stats, false, err
	}
	defer tx.Rollback()
	stats, err = readTelemetryStats(ctx, tx)
	if err != nil {
		return stats, false, err
	}
	if stats.LastSequence == math.MaxInt64 {
		return stats, false, errors.New("telemetry sequence exhausted")
	}
	before := stats.Dropped
	stats.LastSequence++
	size := int64(len(payload))
	if size > s.maxBytes {
		stats.Dropped++
	} else {
		// Avoid temporary budget overshoot and signed integer overflow.
		if err = trimTelemetry(ctx, tx, &stats, s.maxBytes-size); err != nil {
			return stats, false, err
		}
		if v, ok := sample.(evidence.ManagedFRPEvidence); ok && v.Reading != nil && v.Reading.Registration != nil {
			if err = requireRegistrationTelemetry(ctx, tx); err != nil {
				return stats, false, err
			}
		} else if sampleRequiresExtendedStorage(sample) {
			if err = requireTypedTelemetry(ctx, tx); err != nil {
				return stats, false, err
			}
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO telemetry_outbox(seq,payload) VALUES(?,?)", stats.LastSequence, payload); err != nil {
			return stats, false, err
		}
		stats.QueuedBytes += size
	}
	if err = writeTelemetryStats(ctx, tx, stats); err != nil {
		return stats, false, err
	}
	if err = tx.Commit(); err != nil {
		return stats, false, err
	}
	return stats, stats.Dropped != before, nil
}

func (s *TelemetrySpool) Stats(ctx context.Context) (TelemetryStats, error) {
	return readTelemetryStats(ctx, s.db)
}

// Peek returns the next retained record without removing it. The consumer
// must acknowledge only a successful durable acceptance of this exact ID.
// It may still be evicted by a later append while transmission is in flight.
func (s *TelemetrySpool) Peek(ctx context.Context) (TelemetryRecord, bool, error) {
	p, err := s.publication(ctx)
	if err != nil || p.Sequence == 0 {
		return TelemetryRecord{}, false, err
	}
	return TelemetryRecord{Stream: p.Stream, Sequence: p.Sequence, Payload: p.Observation}, true, nil
}

// publication takes a single SQLite snapshot of progress and the FIFO head.
// No SQL transaction or resource lock survives the network request. Even
// an empty queue can report cumulative local loss and its stream identity.
func (s *TelemetrySpool) publication(ctx context.Context) (p protocol.TelemetryPublication, err error) {
	return s.publicationFrom(ctx, s.db)
}

func (s *TelemetrySpool) publicationFrom(ctx context.Context, q telemetryQuery) (p protocol.TelemetryPublication, err error) {
	p.Version, p.Node, p.Epoch = protocol.Version, s.node, s.epoch
	var payload []byte
	err = q.QueryRowContext(ctx, `SELECT i.stream,i.last_sequence,i.dropped,coalesce(o.seq,0),o.payload
FROM telemetry_identity i LEFT JOIN telemetry_outbox o ON o.seq=(SELECT min(seq) FROM telemetry_outbox)
WHERE i.singleton=1`).Scan(&p.Stream, &p.LastSequence, &p.Dropped, &p.Sequence, &payload)
	if err != nil {
		return p, sqliteFailure("telemetry.read_publication", err)
	}
	if p.Sequence > 0 {
		p.Observation = payload
		p.PayloadSHA256 = protocol.Digest(payload)
		p.TypedRouteAttachment, p.ResourceFeature = protocol.ObservationCompatibility(payload)
	}
	return
}

// Ack never removes another record or implicitly advances a cumulative
// acknowledgment. Retrying an ack or acknowledging an already evicted
// record is harmless. A foreign stream or unallocated sequence is rejected.
func (s *TelemetrySpool) Ack(ctx context.Context, stream string, sequence int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = s.ack(ctx, tx, stream, sequence); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *TelemetrySpool) ack(ctx context.Context, tx *sql.Tx, stream string, sequence int64) error {
	stats, err := readTelemetryStats(ctx, tx)
	if err != nil {
		return sqliteFailure("telemetry.ack.read_accounting", err)
	}
	if stream != stats.Stream || sequence <= 0 || sequence > stats.LastSequence {
		return errors.New("invalid telemetry acknowledgment identity")
	}
	var size int64
	err = tx.QueryRowContext(ctx, "DELETE FROM telemetry_outbox WHERE seq=? RETURNING length(payload)", sequence).Scan(&size)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return sqliteFailure("telemetry.ack.delete_record", err)
	}
	stats.QueuedBytes -= size
	if err = writeTelemetryStats(ctx, tx, stats); err != nil {
		return sqliteFailure("telemetry.ack.update_accounting", err)
	}
	return nil
}

func sampleRequiresExtendedStorage(sample evidence.TelemetrySample) bool {
	switch v := sample.(type) {
	case evidence.ManagedBackhaulEvidence:
		return v.Reading != nil && protocol.BackhaulTelemetryFeature(v.Reading.Transport) != ""
	case evidence.ManagedFRPEvidence:
		return true
	case evidence.ProbeEvidence:
		return v.Spec.UsesFRPDependencies()
	case evidence.CapabilityEvidence:
		return slices.Contains(v.Configured, "frp")
	case evidence.ManagedRouteEvidence:
		return v.Route != nil && v.Route.AttachmentRef != nil
	case evidence.ManagedLinkEvidence:
		return protocol.STLResourceFeature(v.Backend) != ""
	}
	return false
}
