package main

import (
	"net/url"
	"testing"
	"time"
)

func TestIndependentCollectionIntervals(t *testing.T) {
	tc, err := parseTelemetry([]byte(`{"sample_delay":"2s","sample_timeout":"5s","buffer_bytes":1048576,"node_resources":{},"source_intervals":{"node_resources":"1m","backhaul":"invalid","unknown":"1h","stl":"0s","frp":"15s"}}`))
	if err != nil || tc == nil || tc.Intervals["node_resources"] != time.Minute || tc.Intervals["frp"] != 15*time.Second || len(tc.Intervals) != 2 || len(tc.SourceIssues) != 3 || tc.FRPRuntime {
		t.Fatal(tc, err)
	}
}
func TestOpsHourlyHistory(t *testing.T) {
	o := opsOptions{node: "n1", resource: "probe:web", from: "2026-12-01T00:00:00Z", until: "2026-12-01T01:00:00Z", rollup: "hour", maxGap: "90s"}
	method, path, err := o.request("history")
	u, e := url.Parse(path)
	if err != nil || e != nil || method != "GET" || u.Path != "/v1/nodes/n1/telemetry/history" || u.Query().Get("rollup") != "hour" || u.Query().Get("max_gap") != "90s" || u.Query().Get("resource") != o.resource || len(u.Query()) != 5 {
		t.Fatal(path, err, e)
	}
}
