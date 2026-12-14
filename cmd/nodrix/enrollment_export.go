package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"

	"github.com/AChWorks/nodrix/internal/deployment"
	native "github.com/AChWorks/nodrix/packaging/systemd"
)

// The ordinary existing-Agent export uses the same protected local
// preparation as SSH and offline installation. It does not need a plan,
// release artifact, running daemon, Controller connection or new identity.
func runEnrollmentCommand(ctx context.Context, args []string, out, help io.Writer) error {
	if len(args) == 0 || args[0] != "export" {
		return lifecycleArgument("use nodrix enrollment export -help")
	}
	f := flag.NewFlagSet("enrollment export", flag.ContinueOnError)
	f.SetOutput(help)
	config := f.String("config", filepath.Join(native.DefaultAgentIdentityDirectory, nodeIdentityConfig), "existing protected Agent configuration")
	uid := f.Uint64("uid", uint64(os.Geteuid()), "selected Agent execution account UID")
	gid := f.Uint64("gid", uint64(os.Getegid()), "selected Agent execution group GID")
	expiry := f.String("expires-at", "", "optional RFC3339 enrollment expiry (default: no deadline)")
	epoch := f.String("epoch", "", "optional expected Controller epoch")
	if err := f.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if f.NArg() != 0 || !filepath.IsAbs(*config) || *uid > uint64(^uint32(0)) || *gid > uint64(^uint32(0)) {
		return lifecycleArgument("select an absolute Agent configuration and valid OS account")
	}
	p := localLifecyclePlan{Binding: &deployment.SystemdBinding{
		Role: deployment.AgentRole, Config: filepath.Clean(*config), UID: uint32(*uid), GID: uint32(*gid),
	}, RegistrationExpiresAt: *expiry, RegistrationEpoch: *epoch}
	result, err := prepareLocalEnrollment(ctx, p)
	if err != nil {
		return err
	}
	return emitRecovery(out, result)
}
