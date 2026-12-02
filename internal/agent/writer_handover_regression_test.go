package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

func writerUnclaimedResource() protocol.Resource {
	return link("44444444444444444444444444444444", "10.0.3.1/30", "10.0.3.2/30")
}

// Only copies of the selected native bound journal are altered. Each
// variant remains structurally valid, with an independently accepted
// manifest, real retained post-snapshot receipt, and contradictory current
// authority. Capture and ordinary staging must preserve that evidence.
func testContradictoryWriterJournal(t *testing.T, ctx context.Context, dir string, conn *pgx.Conn, s *controller.Store, h recovery.WriterHandover, selection controller.WriterHandoverSelection) {
	t.Helper()
	v, _ := recoveryResources()
	unclaimed := writerUnclaimedResource()
	originalArchive := filepath.Join(dir, "node-a-bound")
	originalStage := filepath.Join(dir, "node-a-handover")
	originalPath := filepath.Join(dir, "node-a.db")
	originalDigest := fileDigest(t, originalPath)
	originalSpoolDigest := fileDigest(t, originalPath+".telemetry")
	for _, tc := range []struct {
		name, statement, resource, operation string
		fence                                int64
		local                                bool
	}{
		{"regressed_fence", "UPDATE resources SET fence=2,local_authority=0 WHERE key=?", v.Key(), "newer-take", 3, true},
		{"same_fence_conflict", "UPDATE resources SET local_authority=0 WHERE key=?", v.Key(), "newer-take", 3, true},
		{"missing_authority", "DELETE FROM resources WHERE key=?", unclaimed.Key(), "migration-unclaimed-take", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(dir, "contradictory-"+tc.name)
			if err := StageOfflineState(ctx, originalArchive, root, h.Manifest); err != nil {
				t.Fatal("private native fixture copy", err)
			}
			path := filepath.Join(root, recovery.AgentJournalMember)
			db, err := sql.Open("sqlite", sqliteRecoveryURI(path, "rw", false))
			if err != nil {
				t.Fatal(err)
			}
			tag, err := db.ExecContext(ctx, tc.statement, tc.resource)
			if err != nil {
				db.Close()
				t.Fatal(err)
			}
			n, err := tag.RowsAffected()
			if err != nil || n != 1 {
				db.Close()
				t.Fatal("fixture did not change exact resource", err)
			}
			var integrity string
			if err := db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
				db.Close()
				t.Fatal("fixture native integrity", err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			sourceDigest := fileDigest(t, path)
			archive := root + "-archive"
			manifest, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", archive)
			if err != nil {
				t.Fatal("ordinary capture must retain contradiction", err)
			}
			stage := root + "-stage"
			bad, err := StageWriterHandover(ctx, archive, stage, manifest)
			if err != nil {
				t.Fatal("verified projection must retain contradiction for diagnosis", err)
			}
			found := false
			for _, op := range bad.Operations {
				if op.Evidence.Identity.Source != "local" || op.Evidence.Identity.ID != tc.operation {
					continue
				}
				var c protocol.Command
				var r protocol.Receipt
				if err := errors.Join(json.Unmarshal(op.Command, &c), json.Unmarshal(op.Receipt, &r)); err != nil || r.ValidateFor(c, "local") != nil || r.CurrentFence != tc.fence || r.LocalAuthority != tc.local || r.Resource != tc.resource {
					t.Fatal("legitimate post-snapshot receipt not preserved", err)
				}
				found = true
			}
			if !found {
				t.Fatal("missing valid receipt evidence")
			}
			before := databaseContent(t, ctx, conn)
			result, err := s.AdmitWriterHandover(ctx, bad, selection)
			if err == nil {
				t.Fatal("contradictory native journal admitted", tc.name, result.State)
			}
			info := diagnostic.Describe(err)
			if info.Class != "conflict" || info.Stage != "recovery.writer.handover_receipt_authority" {
				t.Fatal("wrong rejection cause", info.Stage, info.Class)
			}
			if result.State != "not_admitted" || !reflect.DeepEqual(before, databaseContent(t, ctx, conn)) {
				t.Fatal("rejected admission changed restored tables or eligibility")
			}
			if _, err := s.Authenticate(ctx, selection.CertificateSHA256); !errors.Is(err, controller.ErrDenied) {
				t.Fatal("contradictory node authenticated", err)
			}
			if fileDigest(t, path) != sourceDigest || fileDigest(t, originalPath) != originalDigest || fileDigest(t, originalPath+".telemetry") != originalSpoolDigest {
				t.Fatal("source bytes changed")
			}
			for _, member := range manifest.Components {
				for _, parent := range []string{archive, stage} {
					if fileDigest(t, filepath.Join(parent, member.Name)) != member.SHA256 {
						t.Fatal("selected recovery bytes changed", member.Name)
					}
				}
			}
			for _, member := range h.Manifest.Components {
				for _, parent := range []string{originalArchive, originalStage} {
					if fileDigest(t, filepath.Join(parent, member.Name)) != member.SHA256 {
						t.Fatal("original accepted artifact changed", member.Name)
					}
				}
			}
		})
		if t.Failed() {
			t.FailNow()
		}
	}
	t.Log("RESTORED_WRITER_RECEIPT_AUTHORITY_PASS regressed=true same_fence_conflict=true missing=true artifacts_preserved=true atomic_rejection=true")
}

// Send syntactically valid but source-inconsistent release evidence over
// the actual authenticated Controller HTTP path. The valid ordinary local
// release has already been generated by the real selected Journal; do not
// invent a different authority transition or change the actual journal.
func testWriterLocalEvidenceGeneration(t *testing.T, ctx context.Context, conn *pgx.Conn, s *controller.Store, syncer *Syncer, c protocol.Command, r protocol.Receipt, generation string) {
	t.Helper()
	before := databaseContent(t, ctx, conn)
	for _, gen := range []string{generation, protocol.Digest([]byte("other-writer-fixture"))} {
		bad := c
		bad.WriterGeneration = gen
		bad.ID = "inconsistent-local-" + gen[:12]
		receipt := r
		receipt.ID = bad.ID
		receipt.Fingerprint = bad.Fingerprint()
		if bad.Validate() != nil || !receipt.Match(bad) {
			t.Fatal("malformed fixture")
		}
		err := syncer.request(ctx, "POST", "/v1/local-evidence", protocol.LocalEvidence{Command: bad, Receipt: receipt}, nil)
		if !errors.Is(err, httpStatus(403)) {
			t.Fatal("inconsistent local generation not denied", err)
		}
		if !reflect.DeepEqual(before, databaseContent(t, ctx, conn)) {
			t.Fatal("invalid local evidence changed restored tables")
		}
	}
	// Historical remote receipt reobservation remains valid even though
	// it belongs to a different writer. The original desired state is
	// not rewritten by a historical receipt.
	job, err := s.Job(ctx, "lost-receipt")
	if err != nil || job.Receipt == nil || job.Command.WriterGeneration == generation {
		t.Fatal("missing historical remote receipt", err)
	}
	if err := syncer.request(ctx, "POST", "/v1/receipt", job.Receipt, nil); err != nil {
		t.Fatal("historical remote receipt rejected", err)
	}
	if !reflect.DeepEqual(before, databaseContent(t, ctx, conn)) {
		t.Fatal("historical duplicate receipt changed saved state")
	}
}
