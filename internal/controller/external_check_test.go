package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type syntheticObserver struct {
	calls   atomic.Int32
	entered chan struct{}
	release chan struct{}
}

func (a *syntheticObserver) Measure(ctx context.Context, method string, address netip.Addr, port uint16) evidence.ExternalMeasurement {
	a.calls.Add(1)
	if port == 8443 {
		close(a.entered)
		select {
		case <-a.release:
		case <-ctx.Done():
			return evidence.ExternalMeasurement{State: "timeout"}
		}
	}
	if method == "ping" {
		return evidence.ExternalMeasurement{State: "rate_limited"}
	}
	return evidence.ExternalMeasurement{State: "partial", Observations: []evidence.ExternalObservation{
		{ID: "ir1", Location: evidence.ProbeLocation{Country: "ir", ASN: 64512}, Outcome: "unconfirmed", Reason: "tcp_timeout"},
		{ID: "ir2", Location: evidence.ProbeLocation{Country: "ir", ASN: 64513}, Outcome: "observed", Reason: "tcp_connected"},
		{ID: "eu1", Location: evidence.ProbeLocation{Country: "at", ASN: 64514}, Outcome: "observed", Reason: "tcp_connected"},
	}}
}

func publicFixture() ExternalCheck {
	return ExternalCheck{Kind: "group", ID: "health-group", Revision: 1, RequestID: diagnostic.NewRequestID(), Provider: "check_host", Method: "tcp", Address: "1.1.1.1", Port: 443, ConfirmPublic: true}
}

func TestExternalValidation(t *testing.T) {
	for _, mutate := range []func(*ExternalCheck){
		func(v *ExternalCheck) { v.ConfirmPublic = false }, func(v *ExternalCheck) { v.Address = "127.0.0.1" },
		func(v *ExternalCheck) { v.Address = "https://example.com/" }, func(v *ExternalCheck) { v.Method = "ping" },
		func(v *ExternalCheck) { v.Port = 0 }, func(v *ExternalCheck) { v.Revision = 0 }, func(v *ExternalCheck) { v.Provider = "custom" },
		func(v *ExternalCheck) { v.RequestID = "" }, func(v *ExternalCheck) { v.Method = "http" },
	} {
		v := publicFixture()
		mutate(&v)
		if v.Validate() == nil {
			t.Fatal(v)
		}
	}
}

func TestExternalFreshness(t *testing.T) {
	now := time.Now()
	r := ExternalReport{StartedAt: now.Add(-time.Second), CompletedAt: now, ExternalMeasurement: evidence.ExternalMeasurement{State: "partial", Observations: []evidence.ExternalObservation{{ID: "x", Location: evidence.ProbeLocation{Country: "at"}, Outcome: "observed"}}}}
	r.assess(now, time.Minute)
	if r.Signal != "observed" || r.Iran != "unmeasured" || r.Other != "observed" {
		t.Fatal(r)
	}
	r.assess(now.Add(time.Minute), time.Minute)
	if r.Signal != "stale" || r.Other != "stale" {
		t.Fatal(r)
	}
	r.assess(now.Add(-time.Minute), time.Minute)
	if r.Signal != "unknown" || r.Other != "unknown" {
		t.Fatal(r)
	}
	r = ExternalReport{StartedAt: now}
	r.assess(now.Add(time.Minute), time.Minute)
	if r.State != "interrupted" || r.Signal != "unknown" {
		t.Fatal(r)
	}
}

// Called by the isolated authenticated PostgreSQL/HTTPS/MCP fixture.
// The provider here never performs network IO.
func checkExternalAccess(t *testing.T, ctx context.Context, s *Store, endpoint string, client *http.Client, call func(string, string, any, int) json.RawMessage, newChange func(string, []AccessGrant) (AccessChange, string), owner string) {
	t.Helper()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	observer := &syntheticObserver{entered: make(chan struct{}), release: make(chan struct{})}
	s.publicObserver = observer
	defer func() { s.publicObserver = nil }()
	makeClient := func(id string, ops ...AccessGrant) string {
		grants := []AccessGrant{{"connections", "*", "*", ""}, {"connection_detail", "*", "*", ""}}
		change, tok := newChange(id, append(grants, ops...))
		_, e := s.SaveAccessClient(ctx, change, "fixture-owner")
		must(e)
		return tok
	}
	partial := makeClient("public-partial", AccessGrant{"external_check", "node-a", "*", ""}, AccessGrant{"external_health", "node-a", "*", ""})
	reader := makeClient("public-reader", AccessGrant{"external_health", "*", "*", ""})
	submit := makeClient("public-submit", AccessGrant{"external_check", "*", "*", ""})
	v := publicFixture()
	v.WriterGeneration = s.writerGeneration
	sel := ConnectionSelection{Kind: v.Kind, ID: v.ID}
	q := externalSelection{Kind: v.Kind, ID: v.ID, Revision: 1}
	call(partial, "external_check", v, 403)
	call(reader, "external_check", v, 403)
	bad := v
	bad.Address = "192.168.1.1"
	call(owner, "external_check", bad, 400)
	bad = v
	bad.Revision++
	call(owner, "external_check", bad, 409)
	if observer.calls.Load() != 0 {
		t.Fatal("unapproved outbound request")
	}
	var ack ExternalReport
	must(json.Unmarshal(call(submit, "external_check", v, 200), &ack))
	if ack.RequestID != v.RequestID || ack.Address != "" || len(ack.Observations) != 0 {
		t.Fatal("unexpected read grant", ack)
	}
	call(submit, "external_check", v, 200)
	bad = v
	bad.Port++
	call(submit, "external_check", bad, 409)
	if observer.calls.Load() != 1 {
		t.Fatal("replay sent again")
	}
	var report ExternalReport
	must(json.Unmarshal(call(reader, "external_health", q, 200), &report))
	if report.Signal != "mixed" || report.Iran != "mixed" || report.Other != "observed" || report.RequestID != v.RequestID || report.Freshness != "recent" {
		t.Fatal(report)
	}
	call(partial, "external_health", q, 403)
	for _, tok := range []string{reader, partial, submit, owner} {
		var d ConnectionDetail
		must(json.Unmarshal(call(tok, "connection_detail", sel, 200), &d))
		var page BrowsePage[ConnectionSummary]
		must(json.Unmarshal(call(tok, "connections", accessBrowse{Search: sel.ID}, 200), &page))
		if len(page.Items) != 1 || d.CanExternalCheck != (tok == owner || tok == submit) {
			t.Fatal("wrong permissions")
		}
		for _, row := range []ConnectionSummary{page.Items[0], d.ConnectionSummary} {
			if tok == owner || tok == reader {
				if row.External == nil || row.Health == nil || row.Health.Public != "mixed" {
					t.Fatal("missing evidence")
				}
				if tok == owner && row.Health.Application != "paused" {
					t.Fatal("private state overwritten")
				}
			} else if row.External != nil || row.Health != nil {
				t.Fatal("partial grant disclosed report")
			}
		}
	}
	mc := &http.Client{Transport: accessTestTransport{client.Transport, reader}}
	session, e := mcp.NewClient(&mcp.Implementation{Name: "public-fixture", Version: "1"}, nil).Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint + "/mcp", HTTPClient: mc, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
	must(e)
	defer session.Close()
	res, e := session.CallTool(ctx, &mcp.CallToolParams{Name: "external_health", Arguments: q})
	must(e)
	raw, e := json.Marshal(res.StructuredContent)
	must(e)
	var envelope struct{ Result ExternalReport }
	must(json.Unmarshal(raw, &envelope))
	if res.IsError || envelope.Result.Iran != report.Iran || envelope.Result.RequestID != report.RequestID {
		t.Fatal("MCP discrepancy")
	}
	// An older in-flight response cannot replace a later failed request.
	slow := v
	slow.RequestID = diagnostic.NewRequestID()
	slow.Port = 8443
	done := make(chan error, 1)
	go func() { _, err := s.RunExternalCheck(ctx, slow, "fixture-owner"); done <- err }()
	select {
	case <-observer.entered:
	case e := <-done:
		t.Fatalf("missing admission %v", e)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	inFlight, e := s.RunExternalCheck(ctx, slow, "fixture-owner")
	must(e)
	if inFlight.State != "running" {
		t.Fatal(inFlight)
	}
	ping := v
	ping.Method = "ping"
	ping.Port = 0
	ping.RequestID = diagnostic.NewRequestID()
	call(owner, "external_check", ping, 200)
	close(observer.release)
	must(<-done)
	var latest ExternalReport
	must(json.Unmarshal(call(reader, "external_health", q, 200), &latest))
	if latest.State != "rate_limited" || latest.Signal != "unknown" || latest.RequestID != ping.RequestID || observer.calls.Load() != 3 {
		t.Fatal(latest)
	}
	q.RequestID = v.RequestID
	var old ExternalReport
	must(json.Unmarshal(call(reader, "external_health", q, 200), &old))
	if old.Iran != "mixed" || old.RequestID != v.RequestID {
		t.Fatal(old)
	}
}
