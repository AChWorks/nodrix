package agent

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

func TestStageOfflineTelemetry(t *testing.T) {
	for _, mode := range []string{"legacy", "retained", "evicted-conflicted", "status-pending", "invalid-head"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			path := filepath.Join(root, "source.db")
			j := open(t, path, &fakeEngine{state: map[string]bool{}})
			j.Close()
			sample := fixtureObservation()
			raw, err := json.Marshal(sample)
			if err != nil {
				t.Fatal(err)
			}
			s := openSpool(t, path, int64(len(raw)))
			defer func() {
				if s != nil {
					s.Close()
				}
			}()
			var pending protocol.TelemetryPublication
			if mode == "status-pending" {
				p, fresh, send, err := s.prepareDelivery(ctx, protocol.TelemetryPosition{})
				if err != nil || !fresh || !send || p.Sequence != 0 {
					t.Fatal("status-only durable attempt", err)
				}
				pending = p
			}
			if _, _, err = s.Append(ctx, sample); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "legacy":
				if _, err := s.db.ExecContext(ctx, "DROP TABLE telemetry_delivery; PRAGMA user_version=1"); err != nil {
					t.Fatal(err)
				}
			case "retained", "evicted-conflicted":
				p, fresh, send, err := s.prepareDelivery(ctx, protocol.TelemetryPosition{})
				if err != nil || !fresh || !send {
					t.Fatal("durable attempt", err)
				}
				pending = p
				if mode == "evicted-conflicted" {
					if _, lost, err := s.Append(ctx, sample); err != nil || !lost {
						t.Fatal("eviction", err)
					}
					if err := s.markConflict(ctx); err != nil {
						t.Fatal(err)
					}
				}
			case "invalid-head":
				// Native structural and byte-accounting validity alone
				// need not establish usable historical queue evidence.
				if _, err := s.db.ExecContext(ctx, "UPDATE telemetry_outbox SET payload=CAST('fixture-private-invalid-head' AS BLOB); UPDATE telemetry_identity SET queued_bytes=(SELECT sum(length(payload)) FROM telemetry_outbox)"); err != nil {
					t.Fatal(err)
				}
			}
			s.Close()
			s = nil
			original := fileDigest(t, path+".telemetry")
			archive, stage := filepath.Join(root, "archive"), filepath.Join(root, "stage")
			m, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", archive)
			if err != nil {
				t.Fatal(err)
			}
			obs, err := StageOfflineManagement(ctx, archive, stage, m)
			if err != nil || obs.Evidence == nil || obs.Telemetry == nil {
				t.Fatal("independent staged observation", err)
			}
			if mode == "invalid-head" {
				if obs.Telemetry.State != "spool_evidence_unavailable" || obs.Telemetry.Evidence != nil || obs.Telemetry.FailureStage == "" {
					t.Fatal("malformed queue observation invented", obs.Telemetry)
				}
			} else {
				v := obs.Telemetry.Evidence
				if obs.Telemetry.State != "spool_observed" || v == nil || v.QueuedCount != 1 || v.QueuedBytes != int64(len(raw)) || v.Next.Sequence != v.HighestQueued {
					t.Fatal("missing saved spool evidence", obs.Telemetry)
				}
				switch mode {
				case "legacy":
					if v.SchemaVersion != 1 || v.Pending != nil || v.Next.Sequence != 1 {
						t.Fatal("legacy evidence invented", v)
					}
				case "retained":
					if v.SchemaVersion != 2 || v.Pending == nil || v.Pending.Position != pending.TelemetryPosition ||
						v.Next != pending.TelemetryPosition || v.Pending.Conflicted || v.Pending.QueueState != "matching_retained_digest" {
						t.Fatal("retained pending attempt identity", v)
					}
				case "evicted-conflicted":
					if v.SchemaVersion != 2 || v.Pending == nil || v.Pending.Position != pending.TelemetryPosition || !v.Pending.Conflicted || v.Pending.QueueState != "not_retained" || v.Next.Sequence != 2 || v.Next.Dropped != 1 {
						t.Fatal("lost conflicted evicted attempt", v)
					}
				case "status-pending":
					if v.Pending == nil || v.Pending.Position != pending.TelemetryPosition || v.Pending.QueueState != "status_only" || v.Pending.Conflicted || v.Next.Sequence != 1 {
						t.Fatal("lost status-only attempt", v)
					}
				}
			}
			if fileDigest(t, path+".telemetry") != original || fileDigest(t, filepath.Join(stage, recovery.AgentTelemetryMember)) != m.Components[1].SHA256 || fileDigest(t, filepath.Join(archive, recovery.AgentTelemetryMember)) != m.Components[1].SHA256 {
				t.Fatal("observation changed source or saved evidence")
			}
			encoded, err := json.Marshal(obs)
			if err != nil || strings.Contains(string(encoded), "fixture-private-invalid-head") || strings.Contains(string(encoded), "counter_lineage_retired") {
				t.Fatal("raw telemetry payload leaked")
			}
		})
	}
}
