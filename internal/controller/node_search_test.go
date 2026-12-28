package controller

import (
	"errors"
	"testing"
)

func TestNodeSearchQueryAndRole(t *testing.T) {
	q, err := ParseBrowseQuery("nodes", "q=2001%3Adb8&role=agent&limit=1")
	if err != nil || q.Search != "2001:db8" || q.Role != "agent" {
		t.Fatalf("node filters: %+v %v", q, err)
	}
	again, err := ParseBrowseQuery("nodes", q.Values().Encode())
	if err != nil || again.Search != q.Search || again.Role != q.Role {
		t.Fatalf("node filters round trip: %+v %v", again, err)
	}
	for _, raw := range []string{"role=relay", "role=agent&role=agent"} {
		if _, err := ParseBrowseQuery("nodes", raw); !errors.Is(err, ErrBrowseQuery) {
			t.Fatalf("invalid role %q: %v", raw, err)
		}
	}
	if _, err := ParseBrowseQuery("resources", "role=agent"); !errors.Is(err, ErrBrowseQuery) {
		t.Fatalf("role accepted outside nodes: %v", err)
	}
}
