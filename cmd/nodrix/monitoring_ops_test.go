package main

import (
	"net/http"
	"testing"
)

func TestMonitoringOperationsRequests(t *testing.T) {
	for _, tc := range []struct {
		action       string
		options      opsOptions
		method, path string
	}{
		{"jobs", opsOptions{state: "attention", from: "2026-12-30T01:00:00Z", until: "2026-12-30T02:00:00Z"}, http.MethodGet, "/v1/jobs?since=2026-12-30T01%3A00%3A00Z&state=attention&until=2026-12-30T02%3A00%3A00Z"},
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
