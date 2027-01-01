package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/AChWorks/nodrix/internal/protocol"
	"net/http"
	"net/http/httptest"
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
	if port == 9443 {
		<-ctx.Done()
		return evidence.ExternalMeasurement{State: "timeout", Observations: []evidence.ExternalObservation{
			{ID: "ir1", Location: evidence.ProbeLocation{Country: "ir", ASN: 64512}, Outcome: "observed", Reason: "tcp_connected"},
			{ID: "at1", Location: evidence.ProbeLocation{Country: "at", ASN: 64513}, Outcome: "unknown", Reason: "no_result"},
		}}
	}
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
	prior := s.publicSource
	s.publicSource.observer = observer
	defer func() { s.publicSource = prior }()
	makeClient := func(id string, ops ...AccessGrant) string {
		grants := []AccessGrant{{"connections", "*", "*", ""}, {"connection_detail", "*", "*", ""}}
		change, tok := newChange(id, append(grants, ops...))
		_, e := s.SaveAccessClient(ctx, change, "fixture-owner")
		must(e)
		return tok
	}
	limited := makeClient("auto-limited", AccessGrant{"automatic_checks", "node-a", "*", ""}, AccessGrant{"automatic_checks_save", "node-a", "*", ""})
	autoReader := makeClient("auto-reader", AccessGrant{"automatic_checks", "*", "*", ""})
	call(limited, "automatic_checks", accessEmpty{}, 403)
	var auto AutomaticOverview
	must(json.Unmarshal(call(autoReader, "automatic_checks", accessEmpty{}, 200), &auto))
	if !auto.Policy.Enabled || auto.Policy.IntervalSeconds != 300 {
		t.Fatal("fresh automatic policy")
	}
	change := AutomaticChange{WriterGeneration: auto.Policy.WriterGeneration, ExpectedRevision: auto.Policy.Revision, IntervalSeconds: 123}
	rotating := makeClient("auto-revoked", AccessGrant{"automatic_checks_save", "*", "*", ""})
	principal, err := s.authenticateAccess(ctx, protocol.Digest([]byte(rotating)))
	must(err)
	_, err = s.RevokeAccessClient(ctx, AccessRevocation{ID: principal.ID, ExpectedRevision: principal.Revision, Revision: diagnostic.NewRequestID()}, "fixture-owner")
	must(err)
	if _, err = s.setAutomaticChecks(ctx, change, principal.actor(), &principal); !errors.Is(err, ErrDenied) {
		t.Fatal("admitted stale access client", err)
	}
	call(limited, "automatic_checks_save", change, 403)
	call(autoReader, "automatic_checks_save", change, 403)
	call(owner, "automatic_checks_save", change, 200)
	call(owner, "automatic_checks_save", change, 200)
	change.Enabled = true
	call(owner, "automatic_checks_save", change, 400)
	change.ConfirmPublic = true
	call(owner, "automatic_checks_save", change, 409)
	change.ExpectedRevision++
	call(owner, "automatic_checks_save", change, 200)
	must(json.Unmarshal(call(autoReader, "automatic_checks", accessEmpty{}, 200), &auto))
	if !auto.Policy.Enabled || auto.Policy.IntervalSeconds != 123 || observer.calls.Load() != 0 {
		t.Fatal("policy save or read emitted public traffic")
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
		must(json.Unmarshal(call(tok, "connections", BrowseQuery{Search: sel.ID}, 200), &page))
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

	// Mirror the deployed HTTPS request and write deadlines. A waiting
	// observer must leave time to save and deliver partial observations.
	h, e := s.AccessHTTP(time.Second, 65536, nil)
	must(e)
	server := httptest.NewUnstartedServer(h)
	server.Config.WriteTimeout = time.Second
	server.StartTLS()
	defer server.Close()
	httpClient := &http.Client{Transport: accessTestTransport{server.Client().Transport, owner}}
	remote, e := mcp.NewClient(&mcp.Implementation{Name: "short-budget", Version: "1"}, nil).Connect(ctx, &mcp.StreamableClientTransport{Endpoint: server.URL + "/mcp", HTTPClient: httpClient, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
	must(e)
	defer remote.Close()
	short := v
	short.Port = 9443
	for _, viaMCP := range []bool{true, false} {
		short.RequestID = diagnostic.NewRequestID()
		prior := observer.calls.Load()
		for _, tool := range []bool{viaMCP, !viaMCP} {
			var env struct{ Result ExternalReport }
			if tool {
				value, e := remote.CallTool(ctx, &mcp.CallToolParams{Name: "external_check", Arguments: short})
				must(e)
				payload, e := json.Marshal(value.StructuredContent)
				must(e)
				must(json.Unmarshal(payload, &env))
			} else {
				body, e := json.Marshal(short)
				must(e)
				response, e := httpClient.Post(server.URL+"/v1/api/external_check", "application/json", bytes.NewReader(body))
				must(e)
				e = json.NewDecoder(response.Body).Decode(&env)
				response.Body.Close()
				must(e)
			}
			report := env.Result
			if report.State != "timeout" || report.RequestID != short.RequestID || report.Iran != "observed" || report.Other != "unknown" || len(report.Observations) != 2 || observer.calls.Load() != prior+1 {
				t.Fatal("partial receipt or duplicate", report)
			}
		}
	}
}
