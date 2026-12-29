package controller

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func batchFixture() CreationBatchDraft {
	path := func(id, source, control string) PairCreationDraft {
		return PairCreationDraft{WorkflowID: id, Pair: CreationPair{source, "node-c"}, Transfer: []PairEndpoint{{Node: "node-c", Resource: protocol.Resource{
			Engine: "frp", Instance: id, FRP: &protocol.FRP{Credential: "fixture", Server: &protocol.FRPServer{Control: control}},
		}}}}
	}
	a := path("parallel-a", "node-a", "0.0.0.0:22101")
	b := path("parallel-b", "node-a", "0.0.0.0:22102")
	b.Transfer[0].Resource = protocol.Resource{Engine: "backhaul", Instance: "parallel-b", Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: "127.0.0.1:22102", Credential: "fixture", Native: &protocol.BackhaulNativeConfig{}}}
	return CreationBatchDraft{Paths: []PairCreationDraft{a, b, path("parallel-c", "node-b", "0.0.0.0:22103")}}
}

const batchLink = "lnk_11111111111111111111111111111111"

func batchRoute(node, id, link string, metric uint32) PairEndpoint {
	return PairEndpoint{Node: node, Resource: protocol.Resource{Engine: "route", Instance: id, Route: &protocol.RouteBinding{LinkID: link, Source: "192.0.2.10", Destination: "192.0.2.20", Metric: &metric}}}
}

func batchSTL(id string) PairEndpoint {
	return PairEndpoint{Node: "node-c", Resource: protocol.Resource{Engine: "stl", Instance: id, Link: &protocol.Link{Backend: "gre", UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "10.0.0.1/30", Peer: "10.0.0.2/30"}}}
}

func TestCreationBatchSelections(t *testing.T) {
	for _, tc := range []struct {
		name, stage string
		change      func([]PairCreationDraft)
	}{
		{"shared-destination", "", nil},
		{"duplicate-id", "creation.batch.identity", func(p []PairCreationDraft) { p[2].WorkflowID = p[0].WorkflowID }},
		{"other-destination", "creation.batch.identity", func(p []PairCreationDraft) { p[2].Pair.NodeB = "node-d"; p[2].Transfer[0].Node = "node-d" }},
		{"same-resource", "creation.batch.resource", func(p []PairCreationDraft) { p[2].Transfer[0].Resource.Instance = p[0].Transfer[0].Resource.Instance }},
		{"cross-engine-bind", "creation.preview.bind_conflict", func(p []PairCreationDraft) { p[1].Transfer[0].Resource.Backhaul.Tunnel = "127.0.0.1:22101" }},
		{"same-bind-other-node", "", func(p []PairCreationDraft) {
			p[2].Transfer[0].Node = "node-b"
			p[2].Transfer[0].Resource.FRP.Server.Control = "0.0.0.0:22101"
		}},
		{"shared-dependency", "", func(p []PairCreationDraft) {
			for i := range p {
				p[i].Reuse = []InspectSelection{{Node: "node-c", Resource: "address:private"}}
			}
		}},
		{"owned-dependency", "creation.batch.resource", func(p []PairCreationDraft) {
			p[0].Reuse = []InspectSelection{{Node: "node-c", Resource: "frp:parallel-c"}}
		}},
		{"same-route", "creation.batch.resource", func(p []PairCreationDraft) {
			p[0].Connectivity = []PairEndpoint{batchRoute("node-c", "r1", batchLink, 100)}
			p[1].Connectivity = []PairEndpoint{batchRoute("node-c", "r2", "lnk_22222222222222222222222222222222", 100)}
		}},
		{"shared-attachment-distinct-metrics", "", func(p []PairCreationDraft) {
			p[0].Connectivity = []PairEndpoint{batchRoute("node-c", "r1", batchLink, 100)}
			p[1].Connectivity = []PairEndpoint{batchRoute("node-c", "r2", batchLink, 101)}
		}},
		{"same-route-other-node", "", func(p []PairCreationDraft) {
			p[0].Connectivity = []PairEndpoint{batchRoute("node-c", "r1", batchLink, 100)}
			p[1].Connectivity = []PairEndpoint{batchRoute("node-a", "r2", batchLink, 100)}
		}},
		{"implicit-dependency", "creation.batch.resource", func(p []PairCreationDraft) {
			p[0].Connectivity = []PairEndpoint{batchRoute("node-c", "r1", batchLink, 100)}
			p[1].Connectivity = []PairEndpoint{batchSTL(batchLink)}
		}},
		{"duplicate-address", "", func(p []PairCreationDraft) {
			p[0].Connectivity = []PairEndpoint{batchSTL(batchLink)}
			p[1].Connectivity = []PairEndpoint{batchSTL("lnk_22222222222222222222222222222222")}
		}},
		{"same-local-allocation", "creation.batch.resource", func(p []PairCreationDraft) {
			for i := range p {
				p[i].Connectivity = []PairEndpoint{pairFixtureAddress("node-c", p[i].WorkflowID, "192.0.2.3")}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := batchFixture()
			if tc.change != nil {
				tc.change(d.Paths)
			}
			v, err := previewCreationBatch(t.Context(), d, func(p PairCreationDraft) (CreationOwnerReview, error) {
				s, e := p.submission()
				return CreationOwnerReview{Plan: CreationPlanRecord{WorkflowID: s.WorkflowID, Revision: 1, Pair: s.Pair, Stages: s.Stages}}, e
			})
			if tc.stage == "" && err != nil || tc.stage != "" && (err == nil || diagnostic.Describe(err).Stage != tc.stage) {
				t.Fatalf("expected %q, got %v", tc.stage, err)
			}
			for _, path := range v.Paths {
				if path.AddressOverlap != (tc.name == "duplicate-address" && path.Plan.WorkflowID != "parallel-c") {
					t.Fatal("incorrect address warning")
				}
			}
		})
	}
}

func TestCreationBatchCancelAndUncertain(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var review CreationBatchReview
	for _, p := range batchFixture().Paths {
		s, err := p.submission()
		if err != nil {
			t.Fatal(err)
		}
		review.Paths = append(review.Paths, CreationOwnerReview{Plan: CreationPlanRecord{WorkflowID: s.WorkflowID, Revision: 1, Pair: s.Pair, Stages: s.Stages}})
	}
	calls := 0
	result, err := confirmCreationBatch(ctx, review, func(r CreationOwnerReview) (CreationPlanRecord, error) { return r.Plan, nil }, func(p CreationPlanRecord) (CreationPlanRecord, error) {
		calls++
		if calls == 2 {
			cancel()
			return CreationPlanRecord{}, errors.New("private transport detail")
		}
		return p, nil
	})
	if err != nil || calls != 2 || result.Paths[0].State != "confirmed" || result.Paths[1].State != "unknown" || result.Paths[2].State != "skipped" {
		t.Fatal(result, err)
	}
}

// Run inside the private PostgreSQL + HTTPS access fixture with real
// MCP transport and limited grants, before its synthetic writer change.
func checkCreationBatchAccess(t *testing.T, ctx context.Context, s *Store, url string, client *http.Client, call func(string, string, any, int) json.RawMessage, newChange func(string, []AccessGrant) (AccessChange, string)) {
	t.Helper()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	d := batchFixture()
	var grants []AccessGrant
	for _, path := range d.Paths {
		for _, node := range []string{path.Pair.NodeA, path.Pair.NodeB} {
			for _, op := range []string{"creation_pair_preview", "creation_confirm"} {
				grants = append(grants, AccessGrant{op, node, path.Transfer[0].Resource.Key(), "ensure"})
			}
		}
	}
	change, token := newChange("batch-client", grants)
	_, err := s.SaveAccessClient(ctx, change, "fixture-owner")
	must(err)
	mc := mcp.NewClient(&mcp.Implementation{Name: "batch-fixture", Version: "1"}, nil)
	session, err := mc.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: url + "/mcp", HTTPClient: &http.Client{Transport: accessTestTransport{client.Transport, token}}, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
	must(err)
	defer session.Close()
	tool := func(name string, args, dst any) {
		t.Helper()
		res, e := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		must(e)
		if res.IsError {
			t.Fatal(name, res.Content)
		}
		raw, e := json.Marshal(res.StructuredContent)
		must(e)
		var envelope struct{ Result json.RawMessage }
		must(json.Unmarshal(raw, &envelope))
		must(json.Unmarshal(envelope.Result, dst))
	}
	deny := batchFixture()
	deny.Paths[2].Pair.NodeA = "node-d"
	call(token, "creation_batch_preview", deny, 403)
	var review CreationBatchReview
	tool("creation_batch_preview", d, &review)
	if len(review.Paths) != 3 {
		t.Fatal("missing paths")
	}
	// A tampered final review must not produce a successful first write.
	old := review.Paths[2].Digest
	review.Paths[2].Digest = "wrong"
	call(token, "creation_batch_confirm", review, 409)
	if _, e := s.Job(ctx, review.Paths[0].Plan.Stages[0].Commands[0].ID); !errors.Is(e, pgx.ErrNoRows) {
		t.Fatal("early effect", e)
	}
	review.Paths[2].Digest = old
	// A competing confirmation after preview invalidates only its row.
	alt := batchFixture().Paths[1]
	alt.Name = "Other review"
	var competing CreationOwnerReview
	must(json.Unmarshal(call(token, "creation_pair_preview", alt, 200), &competing))
	call(token, "creation_confirm", competing, 200)
	var first, retry CreationBatchResult
	must(json.Unmarshal(call(token, "creation_batch_confirm", review, 200), &first))
	tool("creation_batch_confirm", review, &retry)
	for _, result := range []CreationBatchResult{first, retry} {
		if len(result.Paths) != 3 || result.Paths[0].State != "confirmed" || result.Paths[1].State != "failed" || result.Paths[2].State != "confirmed" {
			t.Fatal("unexpected per-path disposition", result)
		}
	}
	for i, path := range review.Paths {
		job, e := s.Job(ctx, path.Plan.Stages[0].Commands[0].ID)
		must(e)
		if job.Command.Actor != "api-client:batch-client" || first.Paths[i].WorkflowID != path.Plan.WorkflowID {
			t.Fatal("lost identity")
		}
	}
	// A separate draft can observe installed or pending selections without
	// disclosing another resource to a caller lacking inventory permission.
	overlap := batchFixture()
	for i := range overlap.Paths {
		overlap.Paths[i].WorkflowID += "-new"
	}
	observed, e := s.PreviewPanelCreationBatch(ctx, overlap, "fixture-owner")
	must(e)
	for _, r := range observed.Paths {
		if !r.ExistingResource {
			t.Fatal("pending resource missed")
		}
	}
	ports := batchFixture()
	ports.Paths = ports.Paths[:2]
	for i := range ports.Paths {
		ports.Paths[i].WorkflowID += "-ports"
		ports.Paths[i].Transfer[0].Resource.Instance += "-ports"
	}
	ports.Paths[1].Transfer[0].Node = "node-a"
	observed, e = s.PreviewPanelCreationBatch(ctx, ports, "fixture-owner")
	must(e)
	if len(observed.Paths[0].BindFindings) != 1 || len(observed.Paths[1].BindFindings) != 0 {
		t.Fatal("pending bind attribution failed")
	}
	pending := batchRoute("node-c", "queued-route", batchLink, 100)
	must(s.Enqueue(ctx, protocol.Command{ID: "batch-route-job", Node: pending.Node, Resource: pending.Resource, Action: "ensure"}, "fixture-owner"))
	routes := CreationBatchDraft{}
	for i, metric := range []uint32{100, 101} {
		id := []string{"same-metric", "other-metric"}[i]
		routes.Paths = append(routes.Paths, PairCreationDraft{WorkflowID: id, Pair: CreationPair{"node-a", "node-c"}, Connectivity: []PairEndpoint{batchRoute("node-c", id, batchLink, metric)}})
	}
	observed, e = s.PreviewPanelCreationBatch(ctx, routes, "fixture-owner")
	must(e)
	if !observed.Paths[0].ExistingResource || observed.Paths[1].ExistingResource {
		t.Fatal("pending route metric comparison")
	}
	var scoped CreationBatchReview
	must(json.Unmarshal(call(token, "creation_batch_preview", overlap, 200), &scoped))
	for _, r := range scoped.Paths {
		if r.ExistingResource || !r.InventoryIncomplete {
			t.Fatal("unexpected inventory disclosure")
		}
	}
	t.Log("BATCH_ACCESS_PASS: shared destination, scoped MCP review, HTTPS partial admission and MCP replay")
}
