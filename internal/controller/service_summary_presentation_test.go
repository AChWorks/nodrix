package controller

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestServiceSummaryDetailRequiresDetailGrant(t *testing.T) {
	raw := []byte(`{"name":"Fixture","endpoints":[{"id":"entry","address":"example.invalid","protocol":"tcp","port":443}],"bindings":[{"selection":{"node":"node-a","resource":"frp:one"},"endpoints":["entry"],"dependencies":[{"node":"node-a","resource":"frp:one"}]}],"paths":[{"run_id":"run-a","dependencies":[{"node":"node-b","resource":"frp:two"}]}]}`)
	scope := []byte(`[{"node":"*","resource":"service:test"},{"node":"node-a","resource":"frp:one"},{"node":"node-b","resource":"frp:two"}]`)
	hidden, err := serviceSummaryDetail("test", raw, scope, false)
	if err != nil || hidden != nil {
		t.Fatalf("detail without grant: %#v, %v", hidden, err)
	}
	detail, err := serviceSummaryDetail("test", raw, scope, true)
	if err != nil || detail == nil || len(detail.Endpoints) != 1 || detail.Endpoints[0].Port != 443 || len(detail.Bindings) != 1 || detail.Bindings[0].Selection.Resource != "frp:one" || len(detail.Paths) != 1 || detail.Paths[0].RunID != "run-a" {
		t.Fatalf("detail projection: %#v, %v", detail, err)
	}
	if _, err = serviceSummaryDetail("test", []byte(`{`), scope, true); err == nil {
		t.Fatal("invalid retained document accepted")
	}
	incomplete := []byte(`[{"node":"*","resource":"service:test"},{"node":"node-a","resource":"frp:one"}]`)
	if inconsistent, err := serviceSummaryDetail("test", raw, incomplete, true); err == nil || inconsistent != nil {
		t.Fatalf("inconsistent scope exposed detail: %#v, %v", inconsistent, err)
	}
	if hidden, err := serviceSummaryDetail("test", raw, incomplete, false); err != nil || hidden != nil {
		t.Fatalf("list-only projection lost: %#v, %v", hidden, err)
	}
	encoded, err := json.Marshal(ServiceSummary{ID: "test", CanDetail: true, Detail: detail})
	if err != nil || strings.Contains(string(encoded), "example.invalid") || strings.Contains(string(encoded), "Detail") {
		t.Fatalf("presentation detail changed structured output: %s, %v", encoded, err)
	}
}
