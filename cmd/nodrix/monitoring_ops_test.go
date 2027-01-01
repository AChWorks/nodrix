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
	"sync/atomic"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestMonitoringOperationsRequests(t *testing.T) {
	sock := operatorTestSocket(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(r.Method + " " + r.URL.RequestURI())
	})
	for _, tc := range []struct{ args, want string }{
		{"-state attention -from 2026-12-30T01:00:00Z -until 2026-12-30T02:00:00Z jobs", "GET /v1/jobs?since=2026-12-30T01%3A00%3A00Z&state=attention&until=2026-12-30T02%3A00%3A00Z"},
		{"tunnel-quality", "POST /v1/tunnel-quality"},
		{"-node node-a -id probe-a -source-age 30s probe-health", "GET /v1/nodes/node-a/probes/probe-a/health?source_age=30s"},
		{"-probe-kind tcp -source-network wan probes", "GET /v1/monitoring/probes?kind=tcp&source_network=wan"},
		{"-node node-a -policy policy-a -limit 2 -cursor next -state active incidents", "GET /v1/monitoring/incidents?cursor=next&limit=2&node=node-a&policy=policy-a&state=active"},
		{"-policy policy-a -revision r1 -domain digest -after-sequence 2 incident-transitions", "GET /v1/monitoring/incident-transitions?after_sequence=2&domain=digest&policy=policy-a&revision=r1"},
		{"alert-configuration", "GET /v1/monitoring/alert-configuration"},
		{"-channel telegram -policy p -state retry_wait -limit 3 alert-deliveries", "GET /v1/monitoring/alert-deliveries?channel=telegram&limit=3&policy=p&state=retry_wait"},
		{"-id delivery -after-attempt 2 alert-delivery", "GET /v1/monitoring/alert-deliveries/delivery?after_attempt=2"},
		{"-id delivery alert-resolve", "POST /v1/monitoring/alert-deliveries/delivery/resolve"},
		{"alert-test", "POST /v1/monitoring/alert-test"},
		{"probe-health-evaluate", "POST /v1/monitoring/probe-health/evaluate"},
		{"probe-health-set", "POST /v1/monitoring/probe-health-set"},
		{"frp-registration", "POST /v1/monitoring/frp-registration"},
		{"incident-reconcile", "POST /v1/monitoring/incidents/reconcile"},
		{"-node n1 -resource probe:web -from 2026-12-01T00:00:00Z -until 2026-12-01T01:00:00Z -rollup hour -max-gap 90s history", "GET /v1/nodes/n1/telemetry/history?from=2026-12-01T00%3A00%3A00Z&max_gap=90s&resource=probe%3Aweb&rollup=hour&until=2026-12-01T01%3A00%3A00Z"},
		{"-node n1 -order desc capacity", "GET /v1/nodes/n1/telemetry/capacity?order=desc"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			var out bytes.Buffer
			var got string
			err := runOpsCommand(context.Background(), append([]string{"-socket", sock}, strings.Fields(tc.args)...), strings.NewReader("{}"), &out, io.Discard)
			if err != nil || json.Unmarshal(out.Bytes(), &got) != nil || got != tc.want {
				t.Fatalf("request = %q %v; want %q", got, err, tc.want)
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
	var calls atomic.Int32
	sock := operatorTestSocket(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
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
	before := calls.Load()
	for _, bad := range [][]string{{"-engine", "frp", "probes"}, {"-node", "west", "alert-deliveries"}, {"-engine", "frp", "nodes"}, {"-role", "agent", "jobs"}, {"-node", "", "services"}, {"-from", "bad", "path-runs"}} {
		if runOpsCommand(context.Background(), append([]string{"-socket", sock}, bad...), nil, io.Discard, io.Discard) == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	if calls.Load() != before {
		t.Fatal("invalid filters reached the server")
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
				if err != nil || !c.operationSummary(action, raw) || !strings.Contains(out.String(), scope) || !strings.Contains(out.String(), cmd.ID) || !strings.Contains(out.String(), panelText(lang, "queued")) || (cmd.Path != nil && (!strings.Contains(out.String(), panelText(lang, cmd.Path.Role)) || !strings.Contains(out.String(), panelText(lang, cmd.Path.Direction.Direction)))) {
					t.Fatalf("%s %s %s: %v %s", lang, action, scope, err, out.String())
				}
			}
		}
	}
}
