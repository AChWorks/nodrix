package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestOperatorConnectionGroupUsesSelectedNodeGeneration(t *testing.T) {
	for _, tc := range []struct {
		name, method, writer, confirm string
		stale                         bool
	}{
		{"direct", "direct", "writer-b", "yes", false},
		{"existing", "existing", "writer-b", "yes", false},
		{"empty-initial-writer", "direct", "", "yes", false},
		{"cancel", "direct", "writer-b", "no", false},
		{"stale", "existing", "writer-b", "yes", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var nodeReads, resourceReads, saves atomic.Int32
			sock := operatorTestSocket(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes":
					n := nodeReads.Add(1)
					writer := "writer-a"
					if n > 1 {
						writer = tc.writer
					}
					json.NewEncoder(w).Encode(controller.BrowsePage[protocol.NodeInventory]{Epoch: "epoch", WriterGeneration: writer, Items: []protocol.NodeInventory{}})
				case "/v1/resources":
					resourceReads.Add(1)
					items := []controller.ResourceInventory{}
					if r.URL.Query().Get("node") == "node-a" {
						items = append(items, controller.ResourceInventory{Node: "node-a", Resource: "stl:link", Fence: 1, CentralDesired: &controller.ResourceSnapshot{Present: true, Fence: 1, OperationID: "operation-a"}})
					}
					json.NewEncoder(w).Encode(controller.BrowsePage[controller.ResourceInventory]{Epoch: "epoch", WriterGeneration: tc.writer, Items: items})
				case "/v1/connections/save":
					saves.Add(1)
					var group controller.ConnectionChange
					if err := json.NewDecoder(r.Body).Decode(&group); err != nil {
						t.Error(err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					if group.WriterGeneration != tc.writer || group.ExpectedRevision != 0 || group.Pair == nil || group.Pair.NodeA != "node-a" || group.Pair.NodeB != "node-b" || group.Name != "fixture" {
						t.Errorf("wrong association: %+v", group)
					}
					if tc.method == "existing" {
						if len(group.Members) != 1 || group.Members[0].Node != "node-a" || group.Members[0].Resource != "stl:link" || group.Members[0].WriterGeneration != tc.writer {
							t.Errorf("wrong retained member: %+v", group.Members)
						}
					} else if len(group.Members) != 0 {
						t.Errorf("unexpected members: %+v", group.Members)
					}
					if tc.stale {
						http.Error(w, "writer changed", http.StatusConflict)
						return
					}
					w.Write([]byte(`{}`))
				default:
					t.Errorf("unexpected request: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			})
			input := "node-a\nnode-b\n" + tc.method + "\n"
			if tc.method == "existing" {
				input += "1\n\n\n"
			}
			input += "none\nfixture\n" + tc.confirm + "\n"
			var out bytes.Buffer
			c := operatorConsole{ctx: context.Background(), in: bufio.NewReader(strings.NewReader(input)), out: &out, lang: "en", role: "controller", socket: sock}
			err := c.guidedConnection()
			switch {
			case tc.confirm == "no":
				if !errors.Is(err, errConsoleBack) {
					t.Fatalf("cancel: %v; output: %s", err, &out)
				}
			case tc.stale:
				if err == nil {
					t.Fatal("stale writer rejection was ignored")
				}
			case err != nil:
				t.Fatalf("guided connection: %v; output: %s", err, &out)
			}
			wantSaves := int32(1)
			if tc.confirm == "no" {
				wantSaves = 0
			}
			wantResources := int32(0)
			if tc.method == "existing" {
				wantResources = 2
			}
			if nodeReads.Load() != 2 || resourceReads.Load() != wantResources || saves.Load() != wantSaves {
				t.Fatalf("unexpected request counts: nodes=%d resources=%d saves=%d", nodeReads.Load(), resourceReads.Load(), saves.Load())
			}
		})
	}
}
