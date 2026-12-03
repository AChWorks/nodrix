package controller

import (
	"testing"
	"time"
)

func TestDiscoveryPolicy(t *testing.T) {
	p, err := ParseDiscoveryPolicy("")
	if err != nil || p != DefaultDiscoveryPolicy() {
		t.Fatal(p, err)
	}
	p, err = ParseDiscoveryPolicy("source_age=1ns&receipt_age=48h&contact_age=3m")
	if err != nil || p.SourceMaxAge != time.Nanosecond || p.ReceiptMaxAge != 48*time.Hour || p.ContactMaxAge != 3*time.Minute {
		t.Fatal(p, err)
	}
	for _, raw := range []string{"source_age=0", "source_age=-1s", "source_age=", "source_age=1m&source_age=2m", "contact_age=%zz", "unknown=1m"} {
		if _, err = ParseDiscoveryPolicy(raw); err == nil {
			t.Fatal("invalid query admitted", raw)
		}
	}
}
