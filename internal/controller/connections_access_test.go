package controller

import (
	"errors"
	"testing"
)

func TestConnectionReuseGrantProjection(t *testing.T) {
	p := accessPrincipal{ID: "fixture", Revision: "fixture-revision", Grants: []AccessGrant{
		{Operation: "creation_pair_preview", Node: "a", Resource: "stl:allowed", Action: "ensure"},
		{Operation: "creation_pair_preview", Node: "a", Resource: "stl:actionless"},
		{Operation: "creation_pair_preview", Node: "a", Resource: "stl:wrong-action", Action: "inspect"},
		{Operation: "creation_pair_preview", Node: "b", Resource: "stl:foreign"},
		{Operation: "connection_save", Node: "a", Resource: "stl:save"},
		{Operation: "resources", Node: "a", Resource: "stl:read-only"},
	}}
	q := BrowseQuery{Node: "a", Limit: 1}
	transfer, err := p.browseActions("creation_pair_preview", q, false, "connection-reuse:creation_pair_preview", "", "ensure")
	if err != nil || len(transfer.accessScope) != 2 || transfer.accessScope[0] != (accessPair{"a", "stl:allowed"}) || transfer.accessScope[1] != (accessPair{"a", "stl:actionless"}) {
		t.Fatal("wrong transfer selection scope", transfer.accessScope, err)
	}
	save, err := p.browseActions("connection_save", q, false, "connection-reuse:connection_save", "")
	if err != nil || len(save.accessScope) != 1 || save.accessScope[0] != (accessPair{"a", "stl:save"}) {
		t.Fatal("wrong save selection scope", save.accessScope, err)
	}
	read, err := p.browse("resources", q, false)
	if err != nil || len(read.accessScope) != 1 || read.accessScope[0] != (accessPair{"a", "stl:read-only"}) {
		t.Fatal("ordinary inventory changed", read.accessScope, err)
	}
	// Identical allowed rows must still not let a selection cursor
	// become an independent inventory cursor or another task cursor.
	p.Grants = []AccessGrant{{Operation: "*", Node: "a", Resource: "*", Action: "*"}}
	transfer, err = p.browseActions("creation_pair_preview", q, false, "connection-reuse:creation_pair_preview", "", "ensure")
	if err != nil {
		t.Fatal(err)
	}
	save, err = p.browseActions("connection_save", q, false, "connection-reuse:connection_save", "")
	if err != nil {
		t.Fatal(err)
	}
	read, err = p.browse("resources", q, false)
	if err != nil {
		t.Fatal(err)
	}
	if transfer.accessBinding == save.accessBinding || transfer.accessBinding == read.accessBinding || save.accessBinding == read.accessBinding {
		t.Fatal("selection cursor scope collision")
	}
	p.Revision = "new-revision"
	fresh, err := p.browseActions("creation_pair_preview", q, false, "connection-reuse:creation_pair_preview", "", "ensure")
	if err != nil || fresh.accessBinding == transfer.accessBinding {
		t.Fatal("cursor not bound to current grants", err)
	}
	q.Node = "b"
	if _, err = p.browseActions("creation_pair_preview", q, false, "connection-reuse:creation_pair_preview", "", "ensure"); !errors.Is(err, ErrDenied) {
		t.Fatal("foreign node projected", err)
	}
}
