package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Actual PostgreSQL, TLS handlers, sync client and SQLite Journal. The
// deterministic adapter isolates protocol/authority/recovery from service
// availability; the installed FRP/Backhaul qualification is separate.
func testNativeEngineMigrationMTLS(t *testing.T, ctx context.Context, s *controller.Store, n *fixtureNode, serverCert tls.Certificate, caDER []byte) {
	t.Helper()
	currentURL := n.sync.c.URL
	legacyURL := ""
	if binary := os.Getenv("NODRIX_TEST_PRE_MIGRATION_CONTROLLER"); binary != "" {
		url, stop := startFixtureController(t, ctx, os.Getenv("NODRIX_TEST_PG_DSN"), binary, os.Getenv("NODRIX_TEST_PRE_MIGRATION_CONTROLLER_SHA256"), serverCert, caDER)
		defer stop()
		legacyURL = url
	}
	defer func() { n.sync.c.URL = currentURL }()
	backhaul := migrationResource("migration-backhaul", "39721")
	frp := frpServerResource("migration-frp", "127.0.0.1:39722", "127.0.0.2", protocol.FRPPortRange{Start: 39723, End: 39724})
	for _, v := range []protocol.Resource{backhaul, frp} {
		t.Run(v.Engine, func(t *testing.T) {
			a := newMigrationFixture(t.TempDir())
			n.registry[v.Engine] = a
			n.reopen(t, ctx)
			old, next := a.choices[0], a.choices[1]
			id := func(suffix string) string { return "migration-" + v.Engine + "-" + suffix }
			command := func(suffix, action string, fence int64) protocol.Command {
				c := cmd(id(suffix), action, v, fence)
				c.Node = n.id
				c.WriterGeneration = n.j.writerGeneration
				return c
			}
			migration := func(suffix string, fence int64, fromOld bool) protocol.Command {
				t.Helper()
				from, to := old, next
				if !fromOld {
					from, to = to, from
				}
				c := migrationCommand(t, n.j, id(suffix), v, from, to, fence)
				c.Node = n.id
				return c
			}
			enqueue := func(c protocol.Command) protocol.Command {
				t.Helper()
				if err := s.Enqueue(ctx, c, c.Actor); err != nil {
					t.Fatal(err)
				}
				j, err := s.Job(ctx, c.ID)
				if err != nil {
					t.Fatal(err)
				}
				return j.Command
			}
			job := func(c protocol.Command, state string) controller.Job {
				t.Helper()
				j, err := s.Job(ctx, c.ID)
				if err != nil || j.State != state || j.Command.Fingerprint() != c.Fingerprint() ||
					(state == "verified" || state == "uncertain" || state == "rejected") && (j.Receipt == nil || !j.Receipt.Match(c)) {
					t.Fatal("migration job identity or state changed", c.ID, state, j, err)
				}
				return j
			}
			cycle := func() {
				t.Helper()
				if err := n.sync.cycle(ctx); err != nil {
					t.Fatal(err)
				}
			}
			outbox := func(want int) []Evidence {
				t.Helper()
				out, err := n.j.Outbox(ctx)
				if err != nil || len(out) != want {
					t.Fatal("migration outbox", out, err)
				}
				return out
			}
			ensure := enqueue(command("ensure", "ensure", 0))
			cycle()
			job(ensure, "verified")
			verifyMigrationSelection(t, n.j, v, old)
			head := enqueue(migration("head", 0, true))
			successor := enqueue(command("successor", "inspect", 0))
			sibling := enqueue(n.command(id("independent"), "ensure", 0))

			// Use the actual authenticated HTTP poll with the preceding
			// wire feature set, not a new Agent's advertised capabilities.
			previous := protocol.ResourceFeatures()
			previous = slices.DeleteFunc(previous, func(feature string) bool { return feature == protocol.ResourceFeatureEngineMigration })
			report := protocol.PollRequest{Version: protocol.Version, Node: n.id, Epoch: n.j.epoch, WriterGeneration: n.j.writerGeneration,
				ConfiguredAdapters: n.j.adapterRegistry().Configured(), TypedRouteAttachment: true, ResourceFeatures: previous}
			var polled protocol.PollResult
			pollIndependent := func() {
				t.Helper()
				if err := n.sync.request(ctx, "POST", "/v1/poll", report, &polled); err != nil ||
					len(polled.Commands) != 1 || polled.Commands[0].ID != sibling.ID {
					t.Fatal("incompatible migration head must hold its successor, not independent work", polled, err)
				}
				job(head, "queued")
				job(successor, "queued")
			}
			pollIndependent()
			if v.Engine == "frp" {
				// The action feature alone cannot authorize a base
				// resource representation that the peer cannot decode.
				report.ResourceFeatures = slices.DeleteFunc(protocol.ResourceFeatures(), func(feature string) bool { return feature == protocol.ResourceFeatureFRP })
				pollIndependent()
			}
			if legacyURL != "" {
				n.sync.c.URL = legacyURL
				cycle()
				n.sync.c.URL = currentURL
				// A previous Controller can dispatch the opaque action
				// after decoding away its fields; it may mark dispatched,
				// but must not change the retained command or apply it.
				j, err := s.Job(ctx, head.ID)
				if err != nil || (j.State != "queued" && j.State != "dispatched") || j.Receipt != nil ||
					j.Command.Fingerprint() != head.Fingerprint() || a.control.prepared != 0 || a.control.applied != 0 {
					t.Fatal("legacy Controller altered migration intent or caused an effect", j, err, a.control)
				}
				job(successor, "queued")
				job(sibling, "verified")
				t.Log("PRE_MIGRATION_CONTROLLER_COMMAND_DEFERRED", v.Engine)
			} else {
				// Complete the independent job selected by the real
				// legacy-shaped poll before injecting a lost migration ACK.
				execute(t, n.j, polled.Commands[0], "remote", "verified")
				if err := n.sync.flush(ctx); err != nil {
					t.Fatal(err)
				}
			}

			// The Controller commits the receipt, then the response is
			// deliberately lost. Reopening the Journal must preserve the
			// exact pending upload and never replay the native effect.
			n.fault.loseReceipt = true
			if err := n.sync.cycle(ctx); err == nil || n.fault.loseReceipt {
				t.Fatal("expected loss of committed migration receipt response", err)
			}
			committed := job(head, "verified")
			if committed.Receipt.Observed != "present" || a.control.applied != 1 {
				t.Fatal("migration was not verified exactly once", committed, a.control)
			}
			n.reopen(t, ctx)
			verifyMigrationSelection(t, n.j, v, next)
			retained := outbox(1)[0]
			if retained.Command.Fingerprint() != head.Fingerprint() || !retained.Receipt.Equal(*committed.Receipt) {
				t.Fatal("lost ACK changed retained evidence", retained)
			}
			if legacyURL != "" {
				n.sync.c.URL = legacyURL
				cycle()
				n.sync.c.URL = currentURL
				still := outbox(1)[0]
				if !still.Receipt.Equal(retained.Receipt) || still.Command.Fingerprint() != head.Fingerprint() {
					t.Fatal("legacy Controller discarded incompatible receipt", still)
				}
				job(successor, "verified")
				t.Log("PRE_MIGRATION_CONTROLLER_RECEIPT_RETAINED", v.Engine)
			}
			cycle()
			outbox(0)
			job(successor, "verified")
			if !job(head, "verified").Receipt.Equal(*committed.Receipt) || a.control.applied != 1 {
				t.Fatal("receipt replay changed terminal result or repeated effect", a.control)
			}

			// A genuine uncertain native result is not a retry. The
			// explicit ordinary reconcile operation advances the earlier
			// receipt in both stores after exact selected-state readback.
			a.control.mode = "lost"
			reverse := enqueue(migration("reverse-uncertain", 0, false))
			cycle()
			job(reverse, "uncertain")
			a.control.mode = ""
			reconcile := enqueue(command("reconcile", "reconcile", 0))
			cycle()
			job(reverse, "verified")
			job(reconcile, "verified")
			verifyMigrationSelection(t, n.j, v, old)
			if a.control.applied != 2 {
				t.Fatal("uncertain migration was replayed", a.control)
			}

			// Local authority is the existing Journal grant/fence
			// boundary. The selected native version does not create a
			// second authority or permit a stale remote mutation.
			local := func(c protocol.Command) protocol.Receipt {
				t.Helper()
				c.WriterGeneration = ""
				return execute(t, n.j, c, "local", "verified")
			}
			local(command("takeover", "takeover", 0))
			cycle()
			if err := s.Enqueue(ctx, migration("local-authority-remote-denied", 1, true), "local-uid:0"); !errors.Is(err, controller.ErrConflict) {
				t.Fatal("remote migration under local authority admitted", err)
			}
			offline := migration("local-migrate", 1, true)
			offline.WriterGeneration = ""
			r := local(offline)
			if legacyURL != "" {
				n.sync.c.URL = legacyURL
				cycle()
				n.sync.c.URL = currentURL
				o := outbox(1)[0]
				if o.Source != "local" || o.Command.Fingerprint() != offline.Fingerprint() || !o.Receipt.Equal(r) {
					t.Fatal("legacy Controller changed local migration evidence", o)
				}
			}
			local(command("release", "release", 1))
			cycle()
			outbox(0)
			conn, err := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
			if err != nil {
				t.Fatal(err)
			}
			var saved protocol.Command
			var savedReceipt protocol.Receipt
			err = conn.QueryRow(ctx, "SELECT command,receipt FROM local_evidence WHERE node=$1 AND id=$2", n.id, offline.ID).Scan(&saved, &savedReceipt)
			conn.Close(ctx)
			if err != nil || saved.Fingerprint() != offline.Fingerprint() || !savedReceipt.Equal(r) {
				t.Fatal("local migration receipt did not converge exactly", saved, savedReceipt, err)
			}

			// The preview must preserve the explicitly selected fence,
			// just as enqueue and the Agent already do. It cannot quietly
			// rebind a migration to a different authority incarnation.
			verifyMigrationSelection(t, n.j, v, next)
			stale := migration("stale-preview", 1, false)
			if _, err := s.PreviewOperation(ctx, stale, stale.Actor); !errors.Is(err, controller.ErrConflict) {
				t.Fatal("migration preview silently rebound stale fence", err)
			}
			selected := migration("prepared-reverse", 2, false)
			prepared, err := s.PreviewOperation(ctx, selected, selected.Actor)
			if err != nil || prepared.Fence != selected.Fence || *prepared.EngineMigration != *selected.EngineMigration {
				t.Fatal("preview changed exact native migration selection", prepared, err)
			}
			if err = s.SubmitPrepared(ctx, prepared, prepared.Actor); err != nil {
				t.Fatal(err)
			}
			cycle()
			job(prepared, "verified")
			verifyMigrationSelection(t, n.j, v, old)
			if err = s.SubmitPrepared(ctx, prepared, prepared.Actor); err != nil {
				t.Fatal("exact submission replay", err)
			}
			changed := prepared
			m := *prepared.EngineMigration
			m.Revision = protocol.Digest([]byte("changed revision"))
			changed.EngineMigration = &m
			if err = s.SubmitPrepared(ctx, changed, changed.Actor); !errors.Is(err, controller.ErrConflict) {
				t.Fatal("changed migration fingerprint admitted", err)
			}
			cycle()
			if a.control.applied != 4 {
				t.Fatal("duplicate or missing migration effect", a.control)
			}
			retire := enqueue(command("retire", "remove", 2))
			cycle()
			job(retire, "verified")
			var count int
			if err = n.j.db.QueryRowContext(ctx, "SELECT count(*) FROM native_engine_selections WHERE resource=?", v.Key()).Scan(&count); err != nil || count != 0 {
				t.Fatal("retired migration selection retained", count, err)
			}
			n.reopen(t, ctx)
			outbox(0)
			t.Log("MIGRATION_MTLS_AUTHORITY_REPLAY_RECONCILE_RETIRE_PASS", v.Engine)
		})
	}
}
