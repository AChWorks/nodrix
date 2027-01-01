package controller

import "testing"

func TestOverviewRecordedFinding(t *testing.T) {
	for _, tc := range []struct {
		checkpoint IncidentCheckpoint
		want       bool
	}{
		{IncidentCheckpoint{}, false},
		{IncidentCheckpoint{ActiveState: "unresolved"}, false},
		{IncidentCheckpoint{ActiveID: "incident", ActiveState: "open"}, true},
		{IncidentCheckpoint{ActiveID: "incident", ActiveState: "unresolved"}, true},
		{IncidentCheckpoint{ActiveID: "incident", ActiveState: "unconfirmed"}, true},
	} {
		if got := overviewRecordedFinding(tc.checkpoint); got != tc.want {
			t.Fatalf("%+v: got %v, want %v", tc.checkpoint, got, tc.want)
		}
	}
}

// An active ID is the checkpoint's retained unresolved incident. Its
// state may be unconfirmed or unresolved; neither establishes a live outage.
func overviewRecordedFinding(checkpoint IncidentCheckpoint) bool {
	return checkpoint.ActiveID != ""
}
