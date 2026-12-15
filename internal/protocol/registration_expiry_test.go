package protocol

import (
	"testing"
	"time"
)

func TestRegistrationExpirySelection(t *testing.T) {
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		value           string
		finite, expired bool
	}{
		{"", false, false},
		{"2026-12-14T01:00:00Z", true, false},
		{"2026-12-14T00:00:00Z", true, true},
		{"2026-12-14T02:00:00+03:00", true, true},
		{"0001-01-01T00:00:00Z", true, true},
	} {
		expiry, err := ParseRegistrationExpiry(tt.value)
		finite := expiry.Deadline() != nil
		if err != nil || finite != tt.finite || expiry.ExpiredAt(now) != tt.expired {
			t.Fatal("wrong expiry interpretation", tt, err)
		}
	}
	for _, value := range []string{"never", "infinity", "Never", "garbage", " "} {
		if _, err := ParseRegistrationExpiry(value); err == nil {
			t.Fatal("malformed retained expiry accepted", value)
		}
	}
}
