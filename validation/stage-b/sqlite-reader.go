//go:build ignore

// Compile this fixture inside a selected actual pre-feature NODRIX source
// tree. It uses that tree's unchanged native readers, not a simulated old
// decoder. Only disposable, test-owned state may be passed to it.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/AChWorks/nodrix/internal/agent"
)

func main() {
	if len(os.Args) != 3 {
		os.Exit(2)
	}
	ctx := context.Background()
	var err error
	switch os.Args[1] {
	case "journal":
		var j *agent.Journal
		j, err = agent.Open(ctx, os.Args[2], "node-a", "epoch-a", nil)
		if err == nil {
			j.Close()
		}
	case "telemetry":
		var s *agent.TelemetrySpool
		s, err = agent.OpenTelemetrySpool(ctx, os.Args[2], "node-a", "epoch-a", 1<<20)
		if err == nil {
			s.Close()
		}
	default:
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(42)
	}
}
