package main

import (
	"context"
	"errors"
	"os"
	"runtime"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func observeAgentRuntime(ctx context.Context) (protocol.AgentRuntimeIdentity, error) {
	p := deployment.ObserveRunningProcess(ctx, os.Getpid())
	if p.State != "observed" || p.File == nil {
		if err := ctx.Err(); err != nil {
			return protocol.AgentRuntimeIdentity{}, err
		}
		return protocol.AgentRuntimeIdentity{}, diagnostic.Known("agent.runtime.observe", "unavailable", errors.New("running executable identity unavailable"))
	}
	v := protocol.AgentRuntimeIdentity{Artifact: p.File.Identity, OS: runtime.GOOS, Arch: runtime.GOARCH, PID: p.PID, BootID: p.BootID, StartTicks: p.StartTicks}
	return v, v.Validate()
}
