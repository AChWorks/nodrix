package controller

import (
	"testing"
	"time"
)

func TestDiscoveryPolicy(t *testing.T) {
	var s Store
	p, err := s.ParseDiscoveryPolicy("")
	if err != nil || p != DefaultDiscoveryPolicy() {
		t.Fatal(p, err)
	}
	p, err = s.ParseDiscoveryPolicy("source_age=1ns&receipt_age=48h&contact_age=3m")
	if err != nil || p.SourceMaxAge != time.Nanosecond || p.ReceiptMaxAge != 48*time.Hour || p.ContactMaxAge != 3*time.Minute {
		t.Fatal(p, err)
	}
	for _, raw := range []string{"source_age=0", "source_age=-1s", "source_age=", "source_age=1m&source_age=2m", "contact_age=%zz", "unknown=1m"} {
		if _, err = s.ParseDiscoveryPolicy(raw); err == nil {
			t.Fatal("invalid query admitted", raw)
		}
	}
}

func TestDiscoveryPolicyContactAge(t *testing.T) {
	var s Store
	s.ConfigureOperatingOptions(OperatingOptions{ContactAgeSeconds: 180})
	for _, tc := range []struct {
		query string
		want  time.Duration
	}{
		{"", 180 * time.Second},
		{"source_age=3h", 180 * time.Second},
		{"contact_age=120s", 120 * time.Second},
		{"contact_age=1ns", time.Nanosecond},
		{"contact_age=24h", 24 * time.Hour},
	} {
		p, err := s.ParseDiscoveryPolicy(tc.query)
		if err != nil || p.ContactMaxAge != tc.want {
			t.Fatal(tc, p, err)
		}
		q, err := s.ParseProbeQuery(tc.query)
		if err != nil || q.Policy != p {
			t.Fatal(tc, q, err)
		}
	}
	if s.DiscoveryPolicy().ContactMaxAge != 180*time.Second || new(Store).DiscoveryPolicy() != DefaultDiscoveryPolicy() {
		t.Fatal("read override or another Controller changed the default")
	}
}
