package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestOptionalPathSchedulesConfig(t *testing.T) {
	const run = `{"plan_id":"test-plan","revision":1,"window_seconds":30,"directions":[{"direction":"a_to_b","sender":{"node":"node-a","address":"127.0.0.1"},"receiver":{"node":"node-b","address":"127.0.0.2"},"port":5201,"protocol":"tcp","duration_seconds":1,"streams":1,"bitrate":8000}]}`
	const schedule = `{"id":"weekly","interval":"1h","run":` + run + `,"max_offered_bytes_per_run":1000,"total_offered_bytes":2000}`
	for _, tc := range []struct {
		raw   string
		count int
		bad   bool
	}{
		{"", 0, false}, {"[]", 0, false}, {"[" + schedule + "]", 1, false}, {"[" + schedule + "," + schedule + "]", 0, true},
		{strings.ReplaceAll("["+schedule+"]", `"interval":"1h"`, `"interval":"0s"`), 0, true},
		{strings.ReplaceAll("["+schedule+"]", `"bitrate":8000`, `"bitrate":0`), 0, true},
		{strings.ReplaceAll("["+schedule+"]", `"plan_id":"test-plan"`, `"id":"old-attempt","plan_id":"test-plan"`), 0, true},
		{strings.ReplaceAll("["+schedule+"]", `"id":"weekly"`, `"id":"weekly","unknown":true`), 0, true},
	} {
		out, e := parsePathSchedules(json.RawMessage(tc.raw))
		if (e != nil) != tc.bad || len(out) != tc.count {
			t.Fatal(tc.raw, len(out), e)
		}
		if tc.count == 1 && (out[0].Interval != time.Hour || out[0].Run.OfferedBytes().String() != "1000") {
			t.Fatal(out)
		}
	}
	raw := []byte(`{"epoch":"fixture","request_bytes":4096,"request_timeout":"5s","path_schedules":[` + schedule + `]}`)
	c, e := decodeControllerRuntimeConfig(raw)
	if e != nil || len(c.PathSchedules) == 0 {
		t.Fatal("runtime config", e)
	}
	staged, e := prepareControllerRestoreConfig(raw, "/tmp/staged", controllerRestoreBinding{})
	if e != nil {
		t.Fatal(e)
	}
	restored, e := decodeControllerRuntimeConfig(staged)
	if e != nil || len(restored.PathSchedules) != 0 {
		t.Fatal("archived heavy schedule activated", e)
	}
}
