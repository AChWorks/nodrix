package controller

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func TestPathFilterQueryAndCursor(t *testing.T) {
	values := url.Values{"source": {"a"}, "destination": {"b"}, "direction": {"b_to_a"}, "workload": {"udp"}, "since": {"2026-01-01T00:00:00Z"}, "until": {"2026-02-01T00:00:00Z"}, "limit": {"1"}}
	q, err := ParseBrowseQuery("path_runs", values.Encode())
	if err != nil || q.Values().Encode() != values.Encode() {
		t.Fatal(q, err)
	}
	s := &Store{epoch: "epoch", writerGeneration: "writer"}
	position, _, err := s.browsePosition("path_runs", q)
	if err != nil {
		t.Fatal(err)
	}
	position.LastSequence = 42
	q.Cursor, err = cursorEncode(position)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.browsePosition("path_runs", q); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*BrowseQuery){
		func(q *BrowseQuery) { q.Source = "other" },
		func(q *BrowseQuery) { q.Destination = "other" },
		func(q *BrowseQuery) { q.Direction = "a_to_b" },
		func(q *BrowseQuery) { q.Workload = "tcp" },
		func(q *BrowseQuery) { q.Since = "" },
		func(q *BrowseQuery) { q.Until = "" },
	} {
		changed := q
		change(&changed)
		if _, _, err := s.browsePosition("path_runs", changed); !errors.Is(err, ErrBrowseQuery) {
			t.Fatal("cursor reused with different filter", changed, err)
		}
	}
	for _, raw := range []string{"source=bad%20id", "direction=both", "workload=icmp", "since=2026-01-01", "until=bad", "since=2026-02-01T00%3A00%3A00Z&until=2026-01-01T00%3A00%3A00Z", "source=a&source=b"} {
		if _, err := ParseBrowseQuery("path_runs", raw); !errors.Is(err, ErrBrowseQuery) {
			t.Fatal("invalid filter accepted", raw, err)
		}
	}
	if _, err := ParseBrowseQuery("nodes", "source=a"); !errors.Is(err, ErrBrowseQuery) {
		t.Fatal("path filter accepted for nodes", err)
	}
}

func TestPathFiltersBeforePaginationPostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_PATH_FILTER_DSN")
	if dsn == "" {
		t.Skip("requires dedicated private PostgreSQL path filter fixture")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_path_filter" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select empty private socket database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var tables int
	err = c.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&tables)
	c.Close(ctx)
	if err != nil || tables != 0 {
		t.Fatal("fixture not empty", err)
	}
	// A contended handover must not inherit snapshot isolation.
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		q.Set("default_transaction_isolation", "repeatable read")
		u.RawQuery = q.Encode()
		dsn = u.String()
	} else {
		dsn += " default_transaction_isolation='repeatable read'"
	}
	s, err := Open(ctx, dsn, "path-filter-epoch")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"a", "b"} {
		cert, secret := protocol.Digest([]byte(id)), id+"-fixture-only-enrollment-secret"
		must(s.Register(ctx, protocol.NodeRegistration{Node: id, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
		_, err = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: id, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Secret: secret})
		must(err)
	}
	runFor := func(id string) protocol.PathRun {
		return protocol.PathRun{ID: id, PlanID: "plan", Revision: 1, WindowSeconds: 10, Directions: []protocol.PathDirection{
			{Direction: "a_to_b", Sender: protocol.PathEndpoint{Node: "a", Address: "192.0.2.1"}, Receiver: protocol.PathEndpoint{Node: "b", Address: "192.0.2.2"}, Port: 5201, Protocol: "tcp", DurationSeconds: 1, Streams: 1},
			{Direction: "b_to_a", Sender: protocol.PathEndpoint{Node: "b", Address: "192.0.2.2"}, Receiver: protocol.PathEndpoint{Node: "a", Address: "192.0.2.1"}, Port: 5201, Protocol: "udp", DurationSeconds: 1, Streams: 1},
		}}
	}

	for _, id := range []string{"one", "two", "three"} {
		must(s.EnqueuePathRun(ctx, runFor(id), "fixture-owner"))
	}
	_, err = s.db.Exec(ctx, `UPDATE jobs SET created_at=CASE command->'path_workload'->>'run_id' WHEN 'one' THEN '2026-01-01T00:00:00Z'::timestamptz WHEN 'two' THEN '2026-01-02T00:00:00Z'::timestamptz ELSE '2026-01-03T00:00:00Z'::timestamptz END WHERE command->'path_workload' IS NOT NULL`)
	must(err)
	q := BrowseQuery{Source: "b", Destination: "a", Direction: "b_to_a", Workload: "udp", Since: "2026-01-01T00:00:00Z", Until: "2026-01-03T00:00:00Z", Limit: 1}
	// PostgreSQL stores microseconds. Both half-open comparisons must
	// preserve the caller's intent even one nanosecond after a stored key.
	const boundary = "2026-01-02T00:00:00.000000001Z"
	for _, tc := range []struct {
		q          BrowseQuery
		runs, jobs int
	}{
		{BrowseQuery{Since: "2026-01-02T00:00:00Z"}, 2, 8},
		{BrowseQuery{Until: "2026-01-02T00:00:00Z"}, 1, 4},
		{BrowseQuery{Since: boundary}, 1, 4},
		{BrowseQuery{Until: boundary}, 2, 8},
	} {
		runs, e := s.ListPathRuns(ctx, tc.q)
		must(e)
		jobs, e := s.ListJobs(ctx, tc.q)
		must(e)
		if len(runs.Items) != tc.runs || len(jobs.Items) != tc.jobs {
			t.Errorf("bounds %+v: runs=%d jobs=%d, want %d and %d", tc.q, len(runs.Items), len(jobs.Items), tc.runs, tc.jobs)
		}
	}
	batch, results, err := s.PathRunResults(ctx, BrowseQuery{Limit: 2})
	must(err)
	if len(batch.Items) != 2 || len(results) != 2 {
		t.Fatal("unexpected result page", batch, results)
	}
	for _, row := range batch.Items {
		if len(results[row.ID]) != 2 {
			t.Fatal("missing direction", row.ID)
		}
		for _, d := range results[row.ID] {
			if d.State != "pending" || d.Receiver != nil {
				t.Fatal("pending job shown as measurement", d)
			}
		}
	}
	page, err := s.ListPathRuns(ctx, q)
	must(err)
	wantMatch := PathRunDirectionSummary{Direction: "b_to_a", Sender: "b", Receiver: "a", Workload: "udp"}
	if len(page.Items) != 1 || page.Items[0].ID != "two" || page.Items[0].Sender != "a" || len(page.Items[0].Matches) != 1 || page.Items[0].Matches[0] != wantMatch || page.NextCursor == "" {
		t.Fatal("reverse match not paginated before anchor projection", page)
	}
	q.Cursor = page.NextCursor
	page, err = s.ListPathRuns(ctx, q)
	must(err)
	if len(page.Items) != 1 || page.Items[0].ID != "one" || page.Items[0].Sender != "a" || len(page.Items[0].Matches) != 1 || page.Items[0].Matches[0] != wantMatch || page.NextCursor != "" {
		t.Fatal("second filtered page", page)
	}
	q.Cursor, q.Workload = "", "tcp"
	page, err = s.ListPathRuns(ctx, q)
	must(err)
	if len(page.Items) != 0 {
		t.Fatal("mixed direction fields matched separate directions", page)
	}
	page, err = s.ListPathRuns(ctx, BrowseQuery{Limit: 1})
	must(err)
	if len(page.Items) != 1 || len(page.Items[0].Matches) != 2 ||
		page.Items[0].Matches[0] != (PathRunDirectionSummary{Direction: "a_to_b", Sender: "a", Receiver: "b", Workload: "tcp"}) ||
		page.Items[0].Matches[1] != wantMatch {
		t.Fatal("unfiltered run must show both actual directions", page)
	}
	t.Run("opposite single-direction runs dispatch in slot order", func(t *testing.T) {
		if _, err := s.db.Exec(ctx, "UPDATE jobs SET created_at=now()-interval '1 hour'"); err != nil {
			t.Fatal(err)
		}
		first, second := runFor("first"), runFor("second")
		first.Directions = first.Directions[:1]
		second.Directions = second.Directions[1:]
		if err := s.EnqueuePathRun(ctx, first, "fixture-owner"); err != nil {
			t.Fatal(err)
		}
		if err := s.EnqueuePathRun(ctx, second, "fixture-owner"); err != nil {
			t.Fatal(err)
		}
		poll := func(node string, ready ...protocol.PathReady) []protocol.Command {
			p, err := s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{}, PathWorkload: true, PathReady: ready})
			if err != nil {
				t.Fatal(err)
			}
			var active []protocol.Command
			for _, cmd := range p.Commands {
				if p.PathDispatch[cmd.ID].StartAllowed && (cmd.Path.RunID == "first" || cmd.Path.RunID == "second") {
					active = append(active, cmd)
				}
			}
			return active
		}
		if got := poll("a"); len(got) != 0 {
			t.Fatal("later listener bypassed connector", len(got))
		}
		got := poll("b")
		if len(got) != 1 || got[0].Path.RunID != "first" || got[0].Path.IsConnector() {
			t.Fatal("expected earlier listener", len(got))
		}
		ready := protocol.PathReady{OperationID: got[0].ID, Fingerprint: got[0].Fingerprint(), Process: protocol.Digest([]byte("ready")), RemainingMS: 8000}
		poll("b", ready)
		got = poll("a")
		if len(got) != 2 || got[0].Path.RunID != "first" || !got[0].Path.IsConnector() || got[1].Path.RunID != "second" || got[1].Path.IsConnector() {
			t.Fatal("expected connector then later listener", len(got))
		}
	})
	testRecoveredPathHistory(t, ctx, s, runFor)
	testRecoveryNodeSnapshot(t, ctx, s)
}

func testRecoveredPathHistory(t *testing.T, ctx context.Context, s *Store, runFor func(string) protocol.PathRun) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// Each scheduled direction reserves its budget once even if the
	// only imported member is the listener and the sender never ran.
	rate, total := uint64(8000), uint64(1000)
	scheduled := runFor("")
	scheduled.Directions = scheduled.Directions[:1]
	scheduled.Directions[0].Bitrate = &rate
	policy := PathSchedule{ID: "restored", Interval: time.Second, Run: scheduled, TotalOfferedBytes: &total}
	status, err := s.TickPathSchedule(ctx, policy)
	must(err)
	if status.State != "admitted" {
		t.Fatal(status)
	}
	// Seed terminal reports from the same typed commands as admission.
	finish := func(run protocol.PathRun) {
		for _, c := range s.pathCommands(run, policy.actor()) {
			r := protocol.NewReceipt(c, "rejected", "fixture")
			must(r.ValidateFor(c, "remote"))
			_, err := s.db.Exec(ctx, `UPDATE jobs SET state='rejected',receipt=$2,finished_at=now()-interval '1 hour',created_at=now()-interval '1 hour' WHERE id=$1`, c.ID, r)
			must(err)
		}
	}
	scheduled.ID = status.AdmittedRunID
	finish(scheduled)
	for _, partial := range []bool{false, true} {
		if partial {
			_, err = s.db.Exec(ctx, `DELETE FROM jobs WHERE command->>'actor'=$1 AND command->'path_workload'->>'role'='sender'`, policy.actor())
			must(err)
		}
		for _, admit := range []bool{false, true} {
			status, err = s.pathScheduleStatus(ctx, policy, admit)
			must(err)
			if status.State != "total_budget_exhausted" || status.ReservedOfferedBytes != "1000" || status.AdmittedRunID != "" {
				t.Fatal("lost schedule reservation", partial, status)
			}
		}
	}
	unmetered := runFor("unmetered")
	must(s.EnqueuePathRun(ctx, unmetered, policy.actor()))
	finish(unmetered)
	status, err = s.TickPathSchedule(ctx, policy)
	must(err)
	if status.ReservedOfferedBytes != "" || status.State != "historical_budget_unknown" || status.AdmittedRunID != "" {
		t.Fatal("assumed known historical budget", status)
	}
	testContendedPathAdmission(t, ctx, s, runFor("queued"))
	// The first recovered Agent can be the sender, including the
	// listener of a one-way service. A receiver may arrive much later.
	single := runFor("sender-only")
	single.Directions = single.Directions[:1]
	single.Directions[0].Service = &protocol.PathService{Entry: "192.0.2.3:8100", ConnectorRole: "receiver"}
	must(s.EnqueuePathRun(ctx, single, "fixture-owner"))
	_, err = s.db.Exec(ctx, `DELETE FROM jobs WHERE command->'path_workload'->>'run_id' IN ('sender-only','three') AND command->'path_workload'->>'role'='receiver'`)
	must(err)
	// Only a listener for one direction survived. The saved hash still
	// commits the exact two-direction reservation from before the loss.
	both := runFor("both-old")
	// Empty optional lists normalize to absent on the wire.
	both.Directions[0].Sender.Dependencies = []protocol.ProbeDependency{}
	for i := range both.Directions {
		both.Directions[i].Bitrate = &rate
	}
	limit := uint64(3000)
	recurring := PathSchedule{ID: "split", Interval: time.Second, Run: both, TotalOfferedBytes: &limit}
	recurring.Run.ID = ""
	must(s.EnqueuePathRun(ctx, both, recurring.actor()))
	_, err = s.db.Exec(ctx, `UPDATE jobs SET created_at=now()-interval '1 hour' WHERE command->>'actor'=$1`, recurring.actor())
	must(err)
	_, err = s.db.Exec(ctx, `DELETE FROM jobs WHERE command->>'actor'=$1 AND (command->'path_workload'->>'role'='sender' OR command->'path_workload'->'direction'->>'direction'='b_to_a')`, recurring.actor())
	must(err)
	peer := s.pathCommands(both, recurring.actor())[2]
	s.writerGeneration = protocol.Digest([]byte("new writer"))
	_, err = s.db.Exec(ctx, "UPDATE controller_identity SET writer_generation=$1", s.writerGeneration)
	must(err)
	_, err = s.db.Exec(ctx, "UPDATE nodes SET writer_generation=$1", s.writerGeneration)
	must(err)
	check := func(want, used string) {
		t.Helper()
		v, e := s.TickPathSchedule(ctx, recurring)
		must(e)
		if v.State != want || v.ReservedOfferedBytes != used || v.AdmittedRunID != "" || v.awaitingPeer != (want == "historical_budget_unknown") {
			t.Fatal("split run budget", v)
		}
		if want == "total_budget_exhausted" {
			limit = 5000
			view, err := s.ReadPathScheduleStatus(ctx, recurring)
			must(err)
			if view.State != "due" || view.ReservedOfferedBytes != used {
				t.Fatal("sufficient budget suppressed", view)
			}
			limit = 3000
		}
	}
	check("total_budget_exhausted", "2000")
	recurring.Run.Revision++
	check("historical_budget_unknown", "")
	_, err = s.db.Exec(ctx, `INSERT INTO jobs(id,node,resource,command,fingerprint,state,created_at) VALUES ($1,$2,$3,$4,$5,'dispatched',now()-interval '1 hour')`, peer.ID, peer.Node, peer.Scope(), peer, peer.Fingerprint())
	must(err)
	check("total_budget_exhausted", "2000")
	q := BrowseQuery{Source: "a", Direction: "a_to_b", Limit: 1}
	first, err := s.ListPathRuns(ctx, q)
	must(err)
	if len(first.Items) != 1 || first.Items[0].ID != both.ID || first.NextCursor == "" {
		t.Fatal("lost recovered run anchor", first)
	}
	q.Cursor = first.NextCursor
	partial, dirs, err := s.PathRunResults(ctx, q)
	must(err)
	if len(partial.Items) != 1 || partial.Items[0].ID != single.ID || len(partial.Items[0].Matches) != 1 || len(dirs[single.ID]) != 1 || dirs[single.ID][0].State != "partial" {
		t.Fatal("missing sender-only history", partial)
	}
	page, err := s.ListPathRuns(ctx, BrowseQuery{Search: "three", Direction: "b_to_a"})
	wantMatch := PathRunDirectionSummary{Direction: "b_to_a", Sender: "b", Receiver: "a", Workload: "udp"}
	must(err)
	if len(page.Items) != 1 || len(page.Items[0].Matches) != 1 || page.Items[0].Matches[0] != wantMatch {
		t.Fatal("missing sender-only reverse direction", page)
	}
	limit = 5000
	result, err := s.TickPathSchedule(ctx, recurring)
	must(err)
	if result.State != "admitted" || result.ReservedOfferedBytes != "4000" || result.AdmittedRunID == "" {
		t.Fatal("valid repeat blocked", result)
	}
}

func testContendedPathAdmission(t *testing.T, ctx context.Context, s *Store, pair protocol.PathRun) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// An existing queued pair has no readiness token in this snapshot.
	// Exercise the handover lock and membership check independently of
	// the native decoder (the writer fixture exercises actual imports).
	pair.Directions = pair.Directions[:1]
	must(s.EnqueuePathRun(ctx, pair, "fixture-owner"))
	cmd := s.pathCommands(pair, "fixture-owner")
	record := func(tx pgx.Tx, c protocol.Command, peer string) error {
		at := time.Now().UTC()
		raw := []byte("membership-only")
		r := protocol.NewReceipt(c, "verified", "fixture")
		r.PathResult = &protocol.PathAttempt{Outcome: "completed", Reason: "fixture", StartedAt: at, ObservedAt: at, Cleanup: "reaped", Report: raw, ReportSHA256: protocol.Digest(raw), Process: protocol.Digest([]byte(c.ID)), ReceiverProcess: peer}
		must(r.ValidateFor(c, "remote"))
		_, err := tx.Exec(ctx, "UPDATE jobs SET state='verified',receipt=$2,finished_at=now() WHERE id=$1", c.ID, r)
		must(err)
		rows, err := tx.Query(ctx, pathRunSQL, pair.ID)
		must(err)
		_, _, err = s.scanPathMembers(rows, pair.ID)
		return err
	}
	first, err := s.beginPathWrite(ctx, true)
	must(err)
	defer first.Rollback(ctx)
	must(record(first, cmd[0], ""))
	type acquired struct {
		tx  pgx.Tx
		err error
	}
	waiter := make(chan acquired, 1)
	go func() {
		tx, e := s.beginPathWrite(ctx, true)
		waiter <- acquired{tx, e}
	}()
	// Continue the same waiting transaction after the peer commits.
	for {
		var blocked bool
		must(first.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_locks WHERE locktype='advisory' AND NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))`).Scan(&blocked))
		if blocked {
			break
		}
		select {
		case early := <-waiter:
			if early.tx != nil {
				early.tx.Rollback(ctx)
			}
			t.Fatal("peer did not wait", early.err)
		case <-time.After(time.Millisecond):
		}
	}
	must(first.Commit(ctx))
	next := <-waiter
	must(next.err)
	defer next.tx.Rollback(ctx)
	err = record(next.tx, cmd[1], protocol.Digest([]byte("different")))
	if err == nil || !strings.Contains(err.Error(), "inconsistent retained path process") {
		t.Fatal("missed contradictory peer", err)
	}
	must(next.tx.Rollback(ctx))
	retry, err := s.beginPathWrite(ctx, true)
	must(err)
	defer retry.Rollback(ctx)
	must(record(retry, cmd[1], protocol.Digest([]byte(cmd[0].ID))))
	must(retry.Commit(ctx))
}

func TestSenderMeanRTTRequiresSingleDirectTCPSender(t *testing.T) {
	d := protocol.PathDirection{Protocol: "tcp", Streams: 1, Port: 5201}
	raw := []byte(`{"start":{"version":"iperf 3.18","tcp_mss_default":1448,"sock_bufsize":0,"test_start":{"protocol":"TCP","num_streams":1,"blksize":131072,"omit":0,"duration":2,"bytes":0,"blocks":0,"reverse":0,"bidir":0,"tos":0,"target_bitrate":1000000,"fqrate":0}},"end":{"streams":[{"sender":{"sender":true,"mean_rtt":1234}}]}}`)
	us, key := pathSenderRTT(d, "epoch", raw)
	if us != 1234 || key == "" {
		t.Fatal(us, key)
	}
	for _, change := range []string{"", "\"tcp_mss_default\":0,", "\"tcp_mss_default\":false,"} {
		incomplete := strings.Replace(string(raw), "\"tcp_mss_default\":1448,", change, 1)
		if n, k := pathSenderRTT(d, "epoch", []byte(incomplete)); n != 1234 || k != "" {
			t.Fatal("incomplete sender comparison must keep only the standalone RTT", n, k)
		}
	}
	d.Port++
	if _, changed := pathSenderRTT(d, "epoch", raw); changed == key {
		t.Fatal("merged distinct listeners")
	}
	for _, b := range []string{"{}", `{"end":{"streams":[{"sender":{"sender":false,"mean_rtt":3}}]}}`, `{"end":{"streams":[{"sender":{"sender":true,"mean_rtt":-1}}]}}`} {
		if n, _ := pathSenderRTT(d, "epoch", []byte(b)); n != 0 {
			t.Fatal("invalid RTT", n)
		}
	}
	for _, other := range []protocol.PathDirection{{Protocol: "udp", Streams: 1}, {Protocol: "tcp", Streams: 2}, {Protocol: "tcp", Streams: 1, Service: &protocol.PathService{}}} {
		if n, _ := pathSenderRTT(other, "epoch", raw); n != 0 {
			t.Fatal("not a single direct stream")
		}
	}
}
