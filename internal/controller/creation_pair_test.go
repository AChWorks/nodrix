package controller

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func pairFixtureAddress(node, instance, ip string) PairEndpoint {
	return PairEndpoint{Node: node, Resource: protocol.Resource{Engine: "address", Instance: instance, Address: &protocol.LogicalAddress{IP: ip}}}
}

func TestPairDraftUsesTypedNativeIntent(t *testing.T) {
	pair := CreationPair{NodeA: "a", NodeB: "b"}
	flag := false
	zero := 0
	// The operator may choose reversed roles, native advanced settings,
	// different local credential references and dynamic remote ports.
	backhaul := PairEndpoint{Node: "b", Resource: protocol.Resource{Engine: "backhaul", Instance: "native", Backhaul: &protocol.Backhaul{
		Role: protocol.BackhaulClient, Transport: protocol.BackhaulTCP, Tunnel: "example.test:9000", Credential: "client-ref",
		Native: &protocol.BackhaulNativeConfig{Options: protocol.BackhaulOptions{Nodelay: &flag, MSS: &zero}},
	}}}
	frp := PairEndpoint{Node: "a", Resource: protocol.Resource{Engine: "frp", Instance: "native", FRP: &protocol.FRP{Credential: "local-ref",
		Client: &protocol.FRPClient{Server: "frp.example.test:7000", EnableTLS: true, UseSystemCA: true, Proxies: []protocol.FRPProxy{
			{Name: "dynamic", Protocol: "tcp", Backend: "[2001:db8::1]:80", RemotePort: 0},
			{Name: "udp", Protocol: "udp", Backend: "backend.test:53", RemotePort: 65535},
		}},
	}}}
	// No built-in list of connectivity engines. Both sides are explicit,
	// including a one-sided native resource and more than one per server.
	connectivity := []PairEndpoint{pairFixtureAddress("a", "logical-one", "192.0.2.10"), pairFixtureAddress("a", "logical-two", "192.0.2.11"), pairFixtureAddress("b", "logical", "192.0.2.12")}
	reuse := InspectSelection{Node: "b", Resource: "address:existing", Source: "returned", OperationID: "returned-op", Fence: 7, Epoch: "epoch"}
	for _, tc := range []struct {
		name                 string
		draft                PairCreationDraft
		wantStages, wantDeps int
	}{
		{"direct", PairCreationDraft{WorkflowID: "direct", Pair: pair, Transfer: []PairEndpoint{backhaul}}, 1, 0},
		{"native-only", PairCreationDraft{WorkflowID: "native-only", Pair: pair, Connectivity: connectivity}, 1, 0},
		{"reused", PairCreationDraft{WorkflowID: "reused", Pair: pair, Reuse: []InspectSelection{reuse}, Transfer: []PairEndpoint{frp}}, 1, 1},
		{"composed", PairCreationDraft{WorkflowID: "composed", Pair: pair, Connectivity: connectivity, Transfer: []PairEndpoint{backhaul, frp}}, 2, 3},
		{"mixed", PairCreationDraft{WorkflowID: "mixed", Pair: pair, Connectivity: connectivity, Reuse: []InspectSelection{reuse}, Transfer: []PairEndpoint{backhaul, frp}}, 2, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := tc.draft.submission()
			if err != nil {
				t.Fatal(err)
			}
			if p.Pair == nil || *p.Pair != pair || len(p.Stages) != tc.wantStages || len(p.Stages[len(p.Stages)-1].Dependencies) != tc.wantDeps {
				t.Fatal("incorrect pair phase/dependency selection")
			}
			again, err := tc.draft.submission()
			if err != nil || !reflect.DeepEqual(again, p) {
				t.Fatal("unstable generated operation identity", err)
			}
			selected := append(append([]PairEndpoint{}, tc.draft.Connectivity...), tc.draft.Transfer...)
			i := 0
			for _, stage := range p.Stages {
				for _, c := range stage.Commands {
					if c.Action != "ensure" || c.Node != selected[i].Node || !protocol.ValidID(c.ID) || !reflect.DeepEqual(c.Resource, selected[i].Resource) {
						t.Fatal("native setting or selected role rewritten")
					}
					i++
				}
			}
			if i != len(selected) {
				t.Fatal("selected endpoint was omitted")
			}
			// Reverse input order; operation identity belongs to the
			// selected endpoint, not a transient form-row ordinal.
			if len(tc.draft.Connectivity) > 1 {
				reversed := tc.draft
				reversed.Connectivity = append([]PairEndpoint{}, tc.draft.Connectivity...)
				reversed.Connectivity[0], reversed.Connectivity[1] = reversed.Connectivity[1], reversed.Connectivity[0]
				got, err := reversed.submission()
				if err != nil || got.Stages[0].Commands[1].ID != p.Stages[0].Commands[0].ID {
					t.Fatal("row order changed immutable operation ID", err)
				}
			}
		})
	}
}

func TestPairDraftSelectionAndLegacyPlan(t *testing.T) {
	pair := CreationPair{"a", "b"}
	a := pairFixtureAddress("a", "local", "192.0.2.10")
	for _, draft := range []PairCreationDraft{
		{WorkflowID: "bad", Pair: CreationPair{"a", "a"}, Transfer: []PairEndpoint{a}},
		{WorkflowID: "bad", Pair: pair, Connectivity: []PairEndpoint{pairFixtureAddress("c", "local", "192.0.2.10")}},
		{WorkflowID: "bad", Pair: pair, Transfer: []PairEndpoint{pairFixtureAddress("a", "local", "invalid")}},
		{WorkflowID: "bad", Pair: pair, Reuse: []InspectSelection{{Node: "c", Resource: "address:foreign"}}, Transfer: []PairEndpoint{a}},
		{WorkflowID: "bad", Pair: pair},
	} {
		if _, err := draft.submission(); err == nil {
			t.Fatal("invalid draft accepted")
		}
	}
	s := &Store{epoch: "epoch"}
	draft := PairCreationDraft{WorkflowID: "pair", Pair: pair, Connectivity: []PairEndpoint{a}}
	p, err := draft.submission()
	if err != nil {
		t.Fatal(err)
	}
	for i := range p.Stages[0].Commands {
		p.Stages[0].Commands[i], err = s.normalizeOperationPreview(p.Stages[0].Commands[i], "owner")
		if err != nil {
			t.Fatal(err)
		}
	}
	plan, err := s.prepareCreationPlan(p, "owner")
	if err != nil {
		t.Fatal(err)
	}
	raw, fp, err := plan.encoded()
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeCreationPlan(raw, fp, plan.WorkflowID, plan.Revision)
	if err != nil || !reflect.DeepEqual(plan, got) {
		t.Fatal("pair review roundtrip", err)
	}
	legacy := p
	legacy.Pair = nil
	old, err := s.prepareCreationPlan(legacy, "owner")
	if err != nil {
		t.Fatal(err)
	}
	raw, fp, err = old.encoded()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil || doc["pair"] != nil {
		t.Fatal("legacy plan encoding changed")
	}
	if _, err = decodeCreationPlan(raw, fp, old.WorkflowID, old.Revision); err != nil {
		t.Fatal("legacy review unreadable", err)
	}
	history := CreationWorkflowView{Revision: 1}
	previous := []retainedCreationPlan{{CreationPlanRecord: plan, AdmittedThrough: 1}}
	if err = validateCreationPairContinuation(old, previous, history); !errors.Is(err, ErrConflict) {
		t.Fatal("existing pair silently removed")
	}
	if err = validateCreationPairContinuation(plan, nil, history); !errors.Is(err, ErrConflict) {
		t.Fatal("generic old stage silently adopted into a pair")
	}
}

func TestPairMembersSupersededStagesAndCorrection(t *testing.T) {
	pair := &CreationPair{"a", "b"}
	makeCommand := func(id, node, instance, ip string) protocol.Command {
		return protocol.Command{ID: id, Node: node, Resource: pairFixtureAddress(node, instance, ip).Resource, Epoch: "epoch", Action: "ensure"}
	}
	a := makeCommand("a-ok", "a", "first", "192.0.2.1")
	b := makeCommand("b-failed", "b", "old", "192.0.2.2")
	b2 := makeCommand("b-fixed", "b", "new", "192.0.2.3")
	old := makeCommand("not-admitted-old", "a", "old-transfer", "192.0.2.4")
	newTransfer := makeCommand("new-transfer", "a", "new-transfer", "192.0.2.5")
	stage1 := CreationPlannedStage{ID: "connectivity", Commands: []protocol.Command{a, b}}
	stage2 := CreationPlannedStage{ID: "connectivity", Commands: []protocol.Command{a, b2}}
	plans := []retainedCreationPlan{
		{CreationPlanRecord: CreationPlanRecord{WorkflowID: "pair", Pair: pair, Revision: 1, Stages: []CreationPlannedStage{stage1, {ID: "transfer", Commands: []protocol.Command{old}}}}, AdmittedThrough: 1},
		{CreationPlanRecord: CreationPlanRecord{WorkflowID: "pair", Pair: pair, Revision: 2, BaseStageRevision: 1, Stages: []CreationPlannedStage{stage2, {ID: "transfer", Commands: []protocol.Command{newTransfer}}}}, AdmittedThrough: 2},
	}
	child := func(c protocol.Command, state string) CreationStageChild {
		return CreationStageChild{Reference: CreationOperationRef{ID: c.ID}, Job: &Job{Command: c, State: state}}
	}
	history := CreationWorkflowView{Revision: 2, Stages: []CreationStageView{
		{EffectState: "partial", Children: []CreationStageChild{child(a, "verified"), child(b, "rejected")}},
		{EffectState: "verified", Children: []CreationStageChild{child(a, "verified"), child(b2, "verified")}},
	}}
	got := creationPairMembers(plans, history)
	if len(got) != 3 || got[0].Selection.OperationID != a.ID || got[1].Selection.OperationID != b2.ID || got[2].Selection.OperationID != newTransfer.ID || got[2].Admission != "not_admitted" {
		t.Fatal("projection retained a rejected or superseded attempt or lost a selected sibling", got)
	}
	// A corrected historical stage cannot carry the successful old Job.
	// Keep it as a member, without losing the newly verified sibling.
	nextWriter := protocol.Digest([]byte("next"))
	plans[1].WriterGeneration = nextWriter
	b2.WriterGeneration = nextWriter
	plans[1].Stages[0].Commands = []protocol.Command{b2}
	history.Stages[1].Children = []CreationStageChild{child(b2, "verified")}
	got = creationPairMembers(plans, history)
	if len(got) != 3 || got[0].Selection.OperationID != a.ID || got[0].Admission != "verified" ||
		got[1].Selection.OperationID != b2.ID || got[2].Selection.OperationID != newTransfer.ID {
		t.Fatal("historical correction lost a verified sibling", got)
	}
	// Restore the ordinary correction case for missing-history checks.
	plans[1].WriterGeneration, b2.WriterGeneration = "", ""
	plans[1].Stages[0].Commands = []protocol.Command{a, b2}
	history.Stages[1].Children = []CreationStageChild{child(a, "verified"), child(b2, "verified")}
	// If the earlier history is lost, preserve its identity as unknown.
	history.Stages[0].EffectState = "history_missing"
	history.Stages[0].Children[1].Job = nil
	got = creationPairMembers(plans, history)
	if len(got) != 4 || got[1].Selection.OperationID != b.ID || got[1].Admission != "history_missing" {
		t.Fatal("missing historical effect silently discarded", got)
	}
}

// Native omission and explicit exit must not race their selected server.
// The exact same IDs and native settings are retained; an independent
// external client or an explicit retry does not acquire this dependency.
func TestPairDraftFRPLoginFailureOrdering(t *testing.T) {
	retry, exit := false, true
	for _, tc := range []struct {
		name, transport string
		option          *bool
		paired, ordered bool
	}{
		{"omitted", "", nil, true, true},
		{"explicit-exit", "tcp", &exit, true, true},
		{"explicit-retry", "tcp", &retry, true, false},
		{"independent-client", "", nil, false, false},
		{"wss-frontend", "wss", nil, true, true},
		{"translated-kcp", "kcp", &exit, true, true},
		{"translated-quic", "quic", nil, true, true},
		{"retry-quic", "quic", &retry, true, false},
		{"external-wss", "wss", nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := PairEndpoint{Node: "b", Resource: protocol.Resource{Engine: "frp", Instance: "transfer", FRP: &protocol.FRP{Credential: "srv-token", Server: &protocol.FRPServer{Control: "0.0.0.0:7000"}}}}
			client := PairEndpoint{Node: "a", Resource: protocol.Resource{Engine: "frp", Instance: "transfer", FRP: &protocol.FRP{Credential: "cli-token", Client: &protocol.FRPClient{Server: "server.example:7000", LoginFailExit: tc.option}}}}
			if tc.transport != "" {
				server.Resource.FRP.Server.Options = protocol.FRPServerOptions{KCPBindPort: 7001, QUICBindPort: 7002}
				client.Resource.FRP.Client.Options.Protocol = tc.transport
				client.Resource.FRP.Client.Server = "edge.example:443"
			}
			if !tc.paired {
				client.Resource.Instance = "external"
			}
			draft := PairCreationDraft{WorkflowID: "pair", Pair: CreationPair{"a", "b"}, Transfer: []PairEndpoint{client, server}}
			plan, err := draft.submission()
			if err != nil {
				t.Fatal(err)
			}
			if !tc.ordered {
				if len(plan.Stages) != 1 || len(plan.Stages[0].Commands) != 2 || len(plan.Stages[0].Dependencies) != 0 {
					t.Fatal("unneeded dependency", plan.Stages)
				}
				return
			}
			if len(plan.Stages) != 2 || len(plan.Stages[0].Commands) != 1 || len(plan.Stages[1].Commands) != 1 {
				t.Fatal("paired native server not ordered", plan.Stages)
			}
			s, c := plan.Stages[0].Commands[0], plan.Stages[1].Commands[0]
			if !reflect.DeepEqual(s.Resource, server.Resource) || !reflect.DeepEqual(c.Resource, client.Resource) || s.Node != server.Node || c.Node != client.Node ||
				s.ID != creationPairOperationID(draft.WorkflowID, "transfer", server.Node, server.Resource.Key()) ||
				c.ID != creationPairOperationID(draft.WorkflowID, "transfer", client.Node, client.Resource.Key()) {
				t.Fatal("native intent or stable operation identity changed")
			}
			if got := plan.Stages[1].Dependencies; !reflect.DeepEqual(got, []InspectSelection{{Node: s.Node, Resource: s.Resource.Key(), Source: "central", OperationID: s.ID}}) {
				t.Fatal("incorrect selected server dependency", got)
			}
			// The existing durable plan codec and stage dependency validation
			// must retain this exact sequence, including replay.
			store := Store{epoch: "epoch"}
			for i := range plan.Stages {
				for j := range plan.Stages[i].Commands {
					plan.Stages[i].Commands[j], err = store.normalizeOperationPreview(plan.Stages[i].Commands[j], "owner")
					if err != nil {
						t.Fatal(err)
					}
				}
				for j := range plan.Stages[i].Dependencies {
					plan.Stages[i].Dependencies[j].Epoch = store.epoch
				}
			}
			record, err := store.prepareCreationPlan(plan, "owner")
			if err != nil {
				t.Fatal(err)
			}
			raw, fp, err := record.encoded()
			if err != nil {
				t.Fatal(err)
			}
			again, err := decodeCreationPlan(raw, fp, record.WorkflowID, record.Revision)
			if err != nil || !reflect.DeepEqual(record, again) {
				t.Fatal("review did not round-trip", err)
			}
		})
	}
}
