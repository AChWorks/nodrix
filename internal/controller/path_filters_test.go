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
