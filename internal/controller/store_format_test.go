package controller

import (
	"fmt"
	"testing"
)

func TestStoreDisplayIdentity(t *testing.T) {
	s := &Store{epoch: "fixture-epoch"}
	if s.String() != "controller fixture-epoch" || fmt.Sprint(s) != "controller fixture-epoch" {
		t.Fatal("controller display identity changed")
	}
}
