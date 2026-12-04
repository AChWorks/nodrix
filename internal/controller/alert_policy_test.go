package controller

import (
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestAlertRoutingMaintenanceAndBackoff(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	d := AlertDestination{ID: "telegram", Kind: "telegram", Key: protocol.Digest([]byte("recipient"))}
	match := AlertMatch{Policy: "p", Revision: "r1", Node: "node-a", Resource: "probe:probe-a", Severity: "warning", Events: []string{"open", "resolved"}}
	r := AlertRouting{Activation: "a", Destinations: []AlertDestination{d}, Routes: []AlertRoute{{Channel: d.ID, Match: match}, {Channel: d.ID, Match: match}}}
	if r.Validate() != nil {
		t.Fatal("valid routing rejected")
	}
	m := AlertMessage{Policy: "p", Revision: "r1", Node: "node-a", Resource: "probe:probe-a", Severity: "warning", Event: "open"}
	if !r.matches(d.ID, m) {
		t.Fatal("exact route missing")
	}
	m.Revision = "r2"
	if r.matches(d.ID, m) {
		t.Fatal("wrong revision matched")
	}
	m.Revision = "r1"
	r.Silences = []AlertSilence{{Channel: d.ID, From: now.Add(-time.Second), Until: now.Add(time.Minute), Mode: "defer"}, {From: now, Until: now.Add(time.Hour), Mode: "defer"}}
	if state, next := r.window(d.ID, m, now); state != AlertRetryWait || !next.Equal(now.Add(time.Hour)) {
		t.Fatal(state, next)
	}
	r.Silences = append(r.Silences, AlertSilence{From: now, Until: now.Add(time.Minute), Mode: "suppress"})
	if state, _ := r.window(d.ID, m, now); state != AlertSuppressed {
		t.Fatal(state)
	}
	if state, _ := r.window(d.ID, m, now.Add(time.Hour)); state != AlertQueued {
		t.Fatal(state)
	}
	m.Event = "test"
	if state, _ := r.window(d.ID, m, now); state != AlertQueued {
		t.Fatal("operator test incorrectly suppressed", state)
	}
	p := AlertBackoff{Initial: time.Second, Maximum: 8 * time.Second}
	for i, want := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 8 * time.Second} {
		if got := p.delay(int64(i+1), nil); got != want {
			t.Fatal(got, want)
		}
	}
	provider := int64(30)
	if p.delay(100, &provider) != 30*time.Second {
		t.Fatal("provider delay capped")
	}
	if (AlertBackoff{Initial: time.Second, Maximum: time.Millisecond}).Validate() == nil {
		t.Fatal("invalid backoff")
	}
}
