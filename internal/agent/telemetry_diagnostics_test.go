package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"modernc.org/sqlite"
)

// A writer that cancels the worker after its synchronous warning is emitted.
// No goroutine or logger remains live when the test inspects the buffer.
type stopAfterLog struct {
	bytes.Buffer
	stop context.CancelFunc
}

func (w *stopAfterLog) Write(p []byte) (int, error) {
	n, err := w.Buffer.Write(p)
	w.stop()
	return n, err
}

func TestTelemetryDeliveryDiagnosticFailures(t *testing.T) {
	const secret = "private_fixture_marker"
	for _, tc := range []struct {
		name, stage, setup, restore string
		remote                      bool
	}{
		{"publication", "telemetry.read_publication", "ALTER TABLE telemetry_outbox RENAME TO fixture_saved_outbox; CREATE VIEW telemetry_outbox AS SELECT seq,payload FROM " + secret, "DROP VIEW telemetry_outbox; ALTER TABLE fixture_saved_outbox RENAME TO telemetry_outbox", false},
		{"ack_read_accounting", "telemetry.ack.read_accounting", "ALTER TABLE telemetry_identity RENAME TO fixture_saved_identity; CREATE VIEW telemetry_identity AS SELECT * FROM " + secret, "DROP VIEW telemetry_identity; ALTER TABLE fixture_saved_identity RENAME TO telemetry_identity", true},
		{"ack_delete", "telemetry.ack.delete_record", "CREATE TRIGGER fixture_fail BEFORE DELETE ON telemetry_outbox BEGIN SELECT RAISE(ABORT,'" + secret + "'); END", "DROP TRIGGER fixture_fail", true},
		{"ack_accounting", "telemetry.ack.update_accounting", "CREATE TRIGGER fixture_fail BEFORE UPDATE OF queued_bytes ON telemetry_identity BEGIN SELECT RAISE(ABORT,'" + secret + "'); END", "DROP TRIGGER fixture_fail", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "journal.db")
			j := open(t, path, &fakeEngine{state: map[string]bool{}})
			defer j.Close()
			sample := fixtureObservation()
			raw, _ := json.Marshal(sample)
			sp := openSpool(t, path, int64(len(raw)))
			defer func() { sp.Close() }()
			if _, _, err := sp.Append(ctx, sample); err != nil {
				t.Fatal(err)
			}
			original, err := sp.publication(ctx)
			if err != nil {
				t.Fatal(err)
			}
			before, err := sp.Stats(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var requests atomic.Int32
			syncer := telemetryFixtureSyncer(t, j, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var p protocol.TelemetryPublication
				if r.URL.Path != "/v1/telemetry" || json.NewDecoder(r.Body).Decode(&p) != nil || !reflect.DeepEqual(p, original) {
					t.Error("publication changed on retry")
					http.Error(w, "invalid fixture request", 400)
					return
				}
				// Install ACK faults only after the actual durable prepare
				// and authenticated fixture request, before sending a valid ACK.
				if requests.Add(1) == 1 && tc.remote {
					if _, err := sp.db.Exec(tc.setup); err != nil {
						t.Error("inject ACK persistence failure:", err)
						http.Error(w, "fixture setup failure", 500)
						return
					}
				}
				json.NewEncoder(w).Encode(p.TelemetryPosition)
			}))
			if !tc.remote {
				if _, err = sp.db.Exec(tc.setup); err != nil {
					t.Fatal(err)
				}
			}
			var prev protocol.TelemetryPosition
			next, err := syncer.publishTelemetry(ctx, sp, prev)
			var cause *sqlite.Error
			if next != prev || !errors.As(err, &cause) || !errors.Is(err, cause) || !strings.Contains(cause.Error(), secret) {
				t.Fatalf("expected exact real driver failure containing synthetic marker: %v", err)
			}
			d := diagnostic.Describe(err)
			if d.Stage != tc.stage || d.Class != "sqlite" || !strings.Contains(d.Cause, fmt.Sprint(cause.Code())) || strings.Contains(err.Error(), secret) {
				t.Fatalf("unsafe or imprecise failure: %+v %v", d, err)
			}
			// Exercise the real worker's logging path on a second failure, not
			// a manually constructed log event. Its context is canceled by the writer.
			loop, stop := context.WithTimeout(ctx, 3*time.Second)
			defer stop()
			log := &stopAfterLog{stop: stop}
			old := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(log, nil)))
			syncer.telemetryReady = make(chan struct{}, 1)
			syncer.telemetryReady <- struct{}{}
			syncer.RunTelemetry(loop, sp)
			slog.SetDefault(old)
			var entry map[string]any
			if err = json.Unmarshal(log.Bytes(), &entry); err != nil {
				t.Fatal("worker warning missing", err, log.String())
			}
			if entry["stage"] != tc.stage || entry["class"] != "sqlite" || !strings.Contains(fmt.Sprint(entry["cause"]), fmt.Sprint(cause.Code())) || strings.Contains(log.String(), secret) {
				t.Fatal("incorrect worker diagnostic", entry)
			}
			if tc.remote && (entry["stream"] != original.Stream || entry["sequence"] != float64(original.Sequence)) {
				t.Fatal("known ACK identity missing", entry)
			}
			if _, err = sp.db.Exec(tc.restore); err != nil {
				t.Fatal(err)
			}
			after, err := sp.Stats(ctx)
			if err != nil || after != before {
				t.Fatal("failed attempt changed queue accounting", after, before, err)
			}
			p, conflict, exists, err := readDelivery(ctx, sp.db)
			wantRequests := int32(0)
			if tc.remote {
				wantRequests = 2
			}
			if err != nil || conflict || exists != tc.remote || exists && !reflect.DeepEqual(p, original) || requests.Load() != wantRequests {
				t.Fatal("incorrect durable evidence or requests", exists, conflict, requests.Load(), err)
			}
			rec, ok, err := sp.Peek(ctx)
			if err != nil || !ok || rec.Sequence != original.Sequence || !bytes.Equal(rec.Payload, raw) {
				t.Fatal("failed completion lost original row", rec, err)
			}
			sp.Close()
			sp = openSpool(t, path, int64(len(raw)))
			next, err = syncer.publishTelemetry(ctx, sp, prev)
			if err != nil || next != original.TelemetryPosition || requests.Load() != wantRequests+1 {
				t.Fatal("exact retry failed", next, err)
			}
			after, err = sp.Stats(ctx)
			if err != nil || after.QueuedBytes != 0 || after.LastSequence != before.LastSequence || after.Dropped != before.Dropped {
				t.Fatal("incorrect final accounting", after, err)
			}
			if _, _, exists, err = readDelivery(ctx, sp.db); err != nil || exists {
				t.Fatal("successful ACK left pending snapshot", err)
			}
			t.Logf("actual SQLite %s failure code=%d; safe worker stage=%s; exact retry and durable rollback PASS", tc.name, cause.Code(), tc.stage)
		})
	}
}
