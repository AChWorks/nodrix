package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestMonitoringOperationsRequests(t *testing.T) {
	for _, tc := range []struct {
		action       string
		options      opsOptions
		method, path string
	}{
		{"jobs", opsOptions{filters: url.Values{"state": {"attention"}, "since": {"2026-12-30T01:00:00Z"}, "until": {"2026-12-30T02:00:00Z"}}}, http.MethodGet, "/v1/jobs?since=2026-12-30T01%3A00%3A00Z&state=attention&until=2026-12-30T02%3A00%3A00Z"},
		{"tunnel-quality", opsOptions{}, http.MethodPost, "/v1/tunnel-quality"},
		{"probe-health", opsOptions{node: "node-a", id: "probe-a", sourceAge: "30s"}, http.MethodGet, "/v1/nodes/node-a/probes/probe-a/health?source_age=30s"},
		{"incidents", opsOptions{node: "node-a", policyID: "policy-a", limit: 2, cursor: "next"}, http.MethodGet, "/v1/monitoring/incidents?cursor=next&limit=2&node=node-a&policy=policy-a"},
		{"incident-transitions", opsOptions{policyID: "policy-a", policyRevision: "r1", incidentDomain: "digest", afterSequence: "2"}, http.MethodGet, "/v1/monitoring/incident-transitions?after_sequence=2&domain=digest&policy=policy-a&revision=r1"},
		{"alert-configuration", opsOptions{}, http.MethodGet, "/v1/monitoring/alert-configuration"},
		{"alert-deliveries", opsOptions{channel: "telegram", policyID: "p", state: "retry_wait", limit: 3}, http.MethodGet, "/v1/monitoring/alert-deliveries?channel=telegram&limit=3&policy=p&state=retry_wait"},
		{"alert-delivery", opsOptions{id: "delivery", afterAttempt: "2"}, http.MethodGet, "/v1/monitoring/alert-deliveries/delivery?after_attempt=2"},
		{"alert-resolve", opsOptions{id: "delivery"}, http.MethodPost, "/v1/monitoring/alert-deliveries/delivery/resolve"},
		{"alert-test", opsOptions{}, http.MethodPost, "/v1/monitoring/alert-test"},
		{"probe-health-evaluate", opsOptions{}, http.MethodPost, "/v1/monitoring/probe-health/evaluate"},
		{"probe-health-set", opsOptions{}, http.MethodPost, "/v1/monitoring/probe-health-set"},
		{"frp-registration", opsOptions{}, http.MethodPost, "/v1/monitoring/frp-registration"},
		{"incident-reconcile", opsOptions{}, http.MethodPost, "/v1/monitoring/incidents/reconcile"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			method, path, err := tc.options.request(tc.action)
			if err != nil || method != tc.method || path != tc.path {
				t.Fatalf("request = %q %q %v; want %q %q", method, path, err, tc.method, tc.path)
			}
		})
	}
	for _, action := range []string{"probe-health", "incident-transitions", "alert-delivery", "alert-resolve"} {
		if _, _, err := (opsOptions{}).request(action); err == nil {
			t.Errorf("%s accepted missing scope", action)
		}
	}
}

func TestOpsListFilterForwarding(t *testing.T) {
	sock := operatorTestSocket(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(r.URL.Query())
	})
	samples := map[string]string{
		"cursor": "cursor", "limit": "1", "q": "two words & more", "group": "g", "role": "agent", "contact": "recent", "node": "node-a", "engine": "frp",
		"since": "2026-01-01T00:00:00Z", "until": "2026-01-02T00:00:00Z", "source": "east", "destination": "west", "direction": "b_to_a", "workload": "udp",
		"dependency": `{"node":"east","epoch":"e","fence":0,"resource":"frp:instance","spec_sha256":"` + protocol.Digest([]byte("spec")) + `"}`,
	}
	for _, action := range []string{"nodes", "jobs", "services", "connections", "resources", "connection-credential-references", "probe-definitions", "path-runs", "creation-pairs"} {
		t.Run(action, func(t *testing.T) {
			args := []string{"-socket", sock}
			want := url.Values{}
			for _, key := range controller.BrowseFields(opsListKind(action)) {
				val := samples[key]
				if key == "state" {
					val = "active"
					if action == "jobs" {
						val = "attention"
					}
				}
				if val == "" {
					t.Fatalf("missing %s sample", key)
				}
				want.Set(key, val)
				if key == "since" {
					key = "from"
				}
				args = append(args, "-"+key, val)
			}
			var out bytes.Buffer
			var got url.Values
			if err := runOpsCommand(context.Background(), append(args, action), nil, &out, io.Discard); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(out.Bytes(), &got); err != nil || len(want) == 0 || !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v, want %v (%v)", got, want, err)
			}
		})
	}
	for _, bad := range [][]string{{"-engine", "frp", "nodes"}, {"-role", "agent", "jobs"}, {"-node", "", "services"}, {"-from", "bad", "path-runs"}} {
		if runOpsCommand(context.Background(), append([]string{"-socket", sock}, bad...), nil, io.Discard, io.Discard) == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}

func TestOperatorJobScope(t *testing.T) {
	for _, lang := range []string{"en", "fa"} {
		for _, scope := range []string{"frp:one", "path-run:check:b_to_a:sender", "path-run:check:a_to_b:receiver"} {
			cmd := protocol.Command{ID: "job-12", Node: "east", Action: "ensure", Resource: protocol.Resource{Engine: "frp", Instance: "one"}}
			if parts := strings.Split(scope, ":"); len(parts) == 4 {
				cmd.Resource = protocol.Resource{}
				cmd.Path = &protocol.PathTask{RunID: parts[1], Direction: protocol.PathDirection{Direction: parts[2]}, Role: parts[3]}
				cmd.Action = cmd.Path.Action()
			}
			for action, v := range map[string]any{
				"job":  controller.Job{Command: cmd, State: "queued"},
				"jobs": controller.BrowsePage[controller.OperationSummary]{Items: []controller.OperationSummary{{ID: cmd.ID, Node: cmd.Node, Action: cmd.Action, Resource: scope, State: "queued"}}},
			} {
				var out bytes.Buffer
				c := operatorConsole{lang: lang, out: &out}
				raw, err := json.Marshal(v)
				if err != nil || !c.operationSummary(action, raw) || !strings.Contains(out.String(), scope) || !strings.Contains(out.String(), cmd.ID) {
					t.Fatalf("%s %s %s: %v %s", lang, action, scope, err, out.String())
				}
			}
		}
	}
}
