package main

import (
	"testing"
	"time"
)

func TestIndependentCollectionIntervals(t *testing.T) {
	tc, err := parseTelemetry([]byte(`{"sample_delay":"2s","sample_timeout":"5s","buffer_bytes":1048576,"node_resources":{},"source_intervals":{"node_resources":"1m","backhaul":"invalid","unknown":"1h","stl":"0s","frp":"15s"}}`))
	if err != nil || tc == nil || tc.Intervals["node_resources"] != time.Minute || tc.Intervals["frp"] != 15*time.Second || len(tc.Intervals) != 2 || len(tc.SourceIssues) != 3 || tc.FRPRuntime {
		t.Fatal(tc, err)
	}
}
