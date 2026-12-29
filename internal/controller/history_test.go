package controller

import (
	"net/url"
	"testing"
	"time"
)

func TestHistoryQueryScopeAndCursor(t *testing.T) {
	raw := "resource=stl%3Alnk_11111111111111111111111111111111&stream=stream-a&basis=observed&from=2026-11-01T00%3A00%3A00Z&until=2026-12-01T00%3A00%3A00Z&limit=7"
	scope, after, limit, err := parseHistory("node-a", "epoch-a", raw)
	if err != nil || limit != 7 || after.Sequence != 0 || scope.Basis != "observed" {
		t.Fatal(scope, after, limit, err)
	}
	key := historyCursor{Scope: scope, ReceivedAt: time.Now().UTC().Truncate(time.Microsecond), Stream: "stream-a", Sequence: 4}
	token, err := cursorEncode(key)
	if err != nil {
		t.Fatal(err)
	}
	q, _ := url.ParseQuery(raw)
	q.Set("cursor", token)
	q.Set("limit", "9")
	got, after, limit, err := parseHistory("node-a", "epoch-a", q.Encode())
	if err != nil || got != scope || after != key || limit != 9 {
		t.Fatal(got, after, limit, err)
	}
	for _, tc := range []struct{ node, epoch, raw string }{
		{"node-a", "epoch-a", q.Encode() + "&order=desc"},
		{"node-a", "epoch-a", "order=bad"},
		{"node-b", "epoch-a", q.Encode()},
		{"node-a", "epoch-b", q.Encode()},
		{"node-a", "epoch-a", q.Encode() + "&from=2026-11-01T00%3A00%3A00Z"},
		{"node-a", "epoch-a", "cursor=" + token},
		{"node-a", "epoch-a", "cursor=invalid"},
		{"node-a", "epoch-a", "basis=publication"},
		{"node-a", "epoch-a", "limit=0"},
		{"node-a", "epoch-a", "limit=9223372036854775807"},
		{"node-a", "epoch-a", "limit=-1"},
		{"node-a", "epoch-a", "resource=invalid"},
		{"node-a", "epoch-a", "stream=bad%2Fid"},
		{"node-a", "epoch-a", "from=bad"},
		{"node-a", "epoch-a", "from=2026-12-01T00:00:00Z&until=2026-11-01T00:00:00Z"},
		{"node-a", "epoch-a", "unknown=value"},
		{"node-a", "epoch-a", "stream="},
	} {
		if _, _, _, err := parseHistory(tc.node, tc.epoch, tc.raw); err == nil {
			t.Fatal("invalid scope accepted", tc)
		}
	}
	scope, _, limit, err = parseHistory("node-a", "epoch-a", "")
	if err != nil || scope.Basis != "received" || limit != 100 {
		t.Fatal("default query", scope, limit, err)
	}
}
func TestHistorySQLTimestampBoundary(t *testing.T) {
	base := time.Unix(100, 123000).UTC()
	for _, d := range []time.Duration{0, 1, 999, 1000, 1001, -1, -1001} {
		input := base.Add(d)
		got := historySQLTime(input)
		if got.Before(input) || got.Sub(input) >= time.Microsecond || got.Nanosecond()%1000 != 0 {
			t.Fatal(input, got)
		}
	}
}
func TestRetentionPolicyValidation(t *testing.T) {
	p := RetentionPolicy{MaxAge: time.Hour, SweepInterval: time.Minute, BatchRows: 12, BatchTimeout: time.Second}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []RetentionPolicy{
		{}, {MaxAge: 0, SweepInterval: p.SweepInterval, BatchRows: p.BatchRows, BatchTimeout: p.BatchTimeout},
		{MaxAge: p.MaxAge, SweepInterval: -1, BatchRows: p.BatchRows, BatchTimeout: p.BatchTimeout},
		{MaxAge: p.MaxAge, SweepInterval: p.SweepInterval, BatchRows: 0, BatchTimeout: p.BatchTimeout},
		{MaxAge: p.MaxAge, SweepInterval: p.SweepInterval, BatchRows: p.BatchRows, BatchTimeout: 0},
	} {
		if bad.Validate() == nil {
			t.Fatal("invalid policy", bad)
		}
	}
}
