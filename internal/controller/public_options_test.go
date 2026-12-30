package controller

import (
	"math"
	"testing"
	"time"
)

func TestPublicCheckOptions(t *testing.T) {
	s := new(Store)
	if (PublicCheckOptions{}).Validate() != nil || s.automaticConcurrency() != 2 || s.automaticMaxBackoff() != time.Hour || s.externalTimeout() != externalBudget {
		t.Fatal("defaults")
	}
	o := PublicCheckOptions{ObserversPerRegion: 3, NodeReceiptAgeSeconds: 5400, NodeSourceAgeSeconds: 1800, TimeoutMS: 60000, PollIntervalMS: 125, Concurrency: 7, ResponseBytes: 1 << 23, MaxBackoffSeconds: 7200}
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	s.ConfigurePublicChecks(o)
	if s.automaticConcurrency() != 7 || s.automaticMaxBackoff() != 2*time.Hour || s.externalTimeout() != time.Minute {
		t.Fatal("options ignored")
	}
	for _, bad := range []PublicCheckOptions{{TimeoutMS: math.MaxInt64}, {Concurrency: -1}, {ResponseBytes: math.MaxInt64}, {ObserversPerRegion: -1}, {PollIntervalMS: -1}, {NodeSourceAgeSeconds: -1}, {NodeReceiptAgeSeconds: math.MaxInt64}, {MaxBackoffSeconds: -1}} {
		if bad.Validate() == nil {
			t.Fatalf("invalid options accepted: %+v", bad)
		}
	}
}
