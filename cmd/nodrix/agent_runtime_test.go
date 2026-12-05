package main

import (
	"context"
	"os"
	"testing"

	"github.com/AChWorks/nodrix/internal/artifact"
)

func TestObserveAgentRuntimeMatchesActualExecutable(t *testing.T) {
	ctx := context.Background()
	v, err := observeAgentRuntime(ctx)
	if err != nil || v.Validate() != nil || v.PID != os.Getpid() {
		t.Fatal(v, err)
	}
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	actual, err := artifact.Hash(ctx, f)
	if err != nil || v.Artifact != actual {
		t.Fatal("runtime evidence differs from kernel executable", v, actual, err)
	}
}
