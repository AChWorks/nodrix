package controller

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestPathDependencyBrowseQuery(t *testing.T) {
	d := protocol.ProbeDependency{Node: "node-a", Epoch: "epoch", Resource: "stl:lnk_11111111111111111111111111111111", Fence: 0, SpecSHA256: protocol.Digest([]byte("exact revision"))}
	b, _ := json.Marshal(d)
	raw := string(b)
	q, err := ParseBrowseQuery("path_runs", url.Values{"dependency": {raw}, "limit": {"1"}}.Encode())
	if err != nil || q.Dependency != raw || q.Limit != 1 {
		t.Fatal(q, err)
	}
	for _, bad := range []string{"{}", "null", raw + " {}", strings.Replace(raw, `"fence":0,`, "", 1), strings.Replace(raw, `"fence":0`, `"fence":null`, 1), strings.Replace(raw, `"fence":0`, `"fence":-1`, 1), strings.TrimSuffix(raw, "}") + `,"extra":1}`} {
		if _, err := ParsePathDependency(bad); !errors.Is(err, ErrBrowseQuery) {
			t.Fatal("accepted inexact dependency", bad, err)
		}
	}
	for _, kind := range []string{"connections", "services", "nodes", "jobs"} {
		if _, err := ParseBrowseQuery(kind, q.Values().Encode()); !errors.Is(err, ErrBrowseQuery) {
			t.Fatal("dependency escaped path catalog", kind)
		}
	}
	stale := d
	stale.Fence++
	run := protocol.PathRun{Directions: []protocol.PathDirection{{Direction: "a_to_b", Sender: protocol.PathEndpoint{Dependencies: []protocol.ProbeDependency{stale}}}, {Direction: "b_to_a", Receiver: protocol.PathEndpoint{Dependencies: []protocol.ProbeDependency{d}}}}}
	if got := PathRunDependencyDirections(run, d); len(got) != 1 || got[0] != "b_to_a" {
		t.Fatal(got)
	}
}
