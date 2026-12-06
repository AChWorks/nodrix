package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestOperatorGuidedPathExactPreparation(t *testing.T) {
	for _, mode := range []string{"cancel", "submit", "wrong-actor", "changed-intent"} {
		t.Run(mode, func(t *testing.T) {
			var previews, submits, reads atomic.Int64
			var prepared []byte
			sock := operatorTestSocket(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/path-dependency":
					reads.Add(1)
					if r.Method != "GET" || r.URL.Query().Get("node") != "node-a" || r.URL.Query().Get("resource") != "route:fixture-route" {
						t.Error("wrong dependency selection")
						w.WriteHeader(400)
						return
					}
					json.NewEncoder(w).Encode(protocol.ProbeDependency{Node: "node-a", Epoch: "epoch", Resource: "route:fixture-route", Fence: 2, SpecSHA256: strings.Repeat("a", 64)})
				case "/v1/path-runs/preview":
					previews.Add(1)
					var run protocol.PathRun
					if err := json.NewDecoder(r.Body).Decode(&run); err != nil || run.Validate() != nil || len(run.Directions) != 1 || len(run.Directions[0].Sender.Dependencies) != 1 || run.Directions[0].Sender.Dependencies[0].Fence != 2 || run.Directions[0].Bitrate == nil || *run.Directions[0].Bitrate != 2000000 {
						t.Errorf("invalid draft %+v %v", run, err)
						w.WriteHeader(400)
						return
					}
					p := controller.PreparedPathRun{Intent: run, Epoch: "epoch", Actor: "local-uid:" + strconv.Itoa(os.Geteuid())}
					if mode == "wrong-actor" {
						p.Actor = "different-actor"
					}
					if mode == "changed-intent" {
						p.Intent.Directions[0].Port++
					}
					prepared, _ = json.Marshal(p)
					w.Write(prepared)
				case "/v1/path-runs/submit":
					submits.Add(1)
					raw, _ := io.ReadAll(r.Body)
					if !bytes.Equal(raw, prepared) {
						t.Error("not exact prepared bytes")
					}
					w.WriteHeader(202)
					w.Write([]byte(`{"id":"run-fixture"}`))
				default:
					t.Error("unexpected route", r.URL.Path)
					w.WriteHeader(404)
				}
			})
			dir := filepath.Join(t.TempDir(), "review")
			confirm := "yes"
			if mode == "cancel" {
				confirm = "no"
			}
			lines := []string{"run-fixture", "plan-fixture", "1", "30", "node-a", "node-b", "forward", "192.0.2.1", "", "route:fixture-route", "192.0.2.2", "", "", "5201", "udp", "3", "1", "2000000", "1000", "", dir, confirm}
			var out bytes.Buffer
			c := operatorConsole{ctx: context.Background(), in: bufio.NewReader(strings.NewReader(strings.Join(lines, "\n") + "\n")), out: &out, lang: "fa", role: "controller", socket: sock}
			err := c.guidedPath()
			if reads.Load() != 1 || previews.Load() != 1 {
				t.Fatal("missing dependency or preview", reads.Load(), previews.Load(), err, out.String())
			}
			if mode == "wrong-actor" || mode == "changed-intent" {
				if err == nil || submits.Load() != 0 {
					t.Fatal("changed selection accepted", err)
				}
				if _, e := os.Stat(dir); !os.IsNotExist(e) {
					t.Fatal("changed preview retained", e)
				}
				return
			}
			if mode == "cancel" && !errors.Is(err, errConsoleBack) || mode == "submit" && err != nil {
				t.Fatal(err, out.String())
			}
			saved, e := os.ReadFile(filepath.Join(dir, "path.json"))
			if e != nil || !bytes.Equal(saved, prepared) {
				t.Fatal("exact retained path missing", e)
			}
			want := int64(0)
			if mode == "submit" {
				want = 1
			}
			if submits.Load() != want {
				t.Fatal("incorrect submission count", submits.Load())
			}
		})
	}
}

func TestOperatorGuidedProbeExactPreparation(t *testing.T) {
	var previews, submits atomic.Int64
	var prepared []byte
	sock := operatorTestSocket(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/v1/operations/preview":
			previews.Add(1)
			var command protocol.Command
			if e := json.Unmarshal(raw, &command); e != nil || command.Node != "node-a" || command.Resource.Probe == nil || command.Resource.Probe.Spec.Kind != "tcp" || command.Resource.Probe.Spec.Port != 443 || command.Resource.Probe.Interval != "30s" {
				t.Errorf("invalid probe selection %+v %v", command, e)
				w.WriteHeader(400)
				return
			}
			command.Actor = "local-uid:" + strconv.Itoa(os.Geteuid())
			command.Epoch = "epoch"
			command.Version = command.WireVersion()
			prepared, _ = json.Marshal(command)
			w.Write(prepared)
		case "/v1/operations/submit":
			submits.Add(1)
			if !bytes.Equal(raw, prepared) {
				t.Error("not exact prepared probe")
			}
			w.WriteHeader(202)
			w.Write([]byte(`{"id":"probe-admitted"}`))
		default:
			t.Error("unexpected route", r.URL.Path)
			w.WriteHeader(404)
		}
	})
	for _, confirm := range []string{"no", "yes"} {
		dir := filepath.Join(t.TempDir(), "review")
		lines := []string{"node-a", "probe-id", "tcp", "endpoint", "192.0.2.2", "443", "30s", "", "", "", "no", "no", "", dir, confirm}
		var out bytes.Buffer
		c := operatorConsole{ctx: context.Background(), in: bufio.NewReader(strings.NewReader(strings.Join(lines, "\n") + "\n")), out: &out, lang: "en", role: "controller", socket: sock}
		err := c.guidedProbe()
		if confirm == "no" && !errors.Is(err, errConsoleBack) || confirm == "yes" && err != nil {
			t.Fatal(confirm, err, out.String())
		}
		saved, e := os.ReadFile(filepath.Join(dir, "command.json"))
		if e != nil || !bytes.Equal(saved, prepared) {
			t.Fatal("exact probe lost", e)
		}
	}
	if previews.Load() != 2 || submits.Load() != 1 {
		t.Fatal("incorrect probe counts", previews.Load(), submits.Load())
	}
}

func TestOperatorProtectedWireGuardCancel(t *testing.T) {
	var out bytes.Buffer
	c := operatorConsole{ctx: context.Background(), in: bufio.NewReader(strings.NewReader("/private/agent.json\nimport\n/private/handoff.json\n/private/review.json\nno\n")), out: &out, lang: "fa", role: "agent"}
	if err := c.guidedWireGuard(); !errors.Is(err, errConsoleBack) {
		t.Fatal("canceled local action continued", err)
	}
}
