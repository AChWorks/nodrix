package controller

import (
	"reflect"
	"testing"
)

func TestConnectionDetailGrantMatrix(t *testing.T) {
	pair := &CreationPair{NodeA: "alpha", NodeB: "beta"}
	members := []CreationPairMember{
		{Selection: InspectSelection{Node: "alpha", Resource: "frp:current"}},
		{Selection: InspectSelection{Node: "alpha", Resource: "frp:historical"}},
	}
	detail := ConnectionDetail{ConnectionSummary: ConnectionSummary{ID: "fixture"}, Evidence: CreationEvidenceReport{Pair: pair}}
	scope := connectionReadScope(detail, members)
	for _, tc := range []struct {
		name   string
		grants []AccessGrant
		want   bool
	}{
		{"list-only", []AccessGrant{{Operation: "connections", Node: "*", Resource: "*"}}, false},
		{"current-only", []AccessGrant{{Operation: "connection_detail", Node: "alpha", Resource: "frp:current"}}, false},
		{"missing-historical", []AccessGrant{{Operation: "connection_detail", Node: "alpha", Resource: "frp:current"}, {Operation: "connection_detail", Node: "beta", Resource: "connection:fixture"}}, false},
		{"missing-pair-only", []AccessGrant{{Operation: "connection_detail", Node: "alpha", Resource: "frp:current"}, {Operation: "connection_detail", Node: "alpha", Resource: "frp:historical"}}, false},
		{"all", []AccessGrant{{Operation: "connection_detail", Node: "alpha", Resource: "frp:current"}, {Operation: "connection_detail", Node: "alpha", Resource: "frp:historical"}, {Operation: "connection_detail", Node: "beta", Resource: "connection:fixture"}}, true},
		{"wildcard", []AccessGrant{{Operation: "connection_detail", Node: "*", Resource: "*"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := accessPrincipal{ID: "fixture", Revision: "revision", Grants: tc.grants}
			if got := p.connectionAuthorizer("connection_detail")(scope) == nil; got != tc.want {
				t.Fatalf("allowed = %v, scope = %+v", got, scope)
			}
		})
	}
}

func TestConnectionDetailPairAndEmptyScopes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pair    *CreationPair
		members []InspectSelection
		want    []accessPair
	}{
		{"pair-only", &CreationPair{NodeA: "alpha", NodeB: "beta"}, nil, []accessPair{{"alpha", "connection:fixture"}, {"beta", "connection:fixture"}}},
		{"member-and-pair", &CreationPair{NodeA: "alpha", NodeB: "beta"}, []InspectSelection{{Node: "alpha", Resource: "frp:one"}}, []accessPair{{"alpha", "frp:one"}, {"beta", "connection:fixture"}}},
		{"empty-group", nil, nil, []accessPair{{"*", "connection:fixture"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := connectionScope("fixture", tc.pair, tc.members); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("scope = %+v, want %+v", got, tc.want)
			}
		})
	}
}
