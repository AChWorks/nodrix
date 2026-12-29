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
	if len(args) == 0 || args[0] == "-help" || args[0] == "--help" || args[0] == "help" {
		_, err := io.WriteString(help, "nodrix enrollment export -help | enrollment request -help | enrollment finish -help | enrollment manage-prepare -help | enrollment manage-apply -help | enrollment credential -help\n")
		return err
	}
	if args[0] == "credential" {
		return enrollmentCredential(ctx, args[1:], out, help)
	}
	if args[0] == "manage-prepare" || args[0] == "manage-apply" {
		return runLocalAgentManagement(ctx, args[0], args[1:], out, help)
	}
	if args[0] == "request" || args[0] == "finish" {
		return recoverPreparedEnrollment(ctx, args[0], args[1:], out, help)
	}
	if args[0] != "export" {
		return lifecycleArgument("use nodrix enrollment -help")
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

// Recover only the already prepared local identity. The public request is
// reconstructed from verified retained bytes; no invitation, issuer key,
// installation artifact, journal or running service is needed. Finalizing
// a response reuses the existing exact identity/certificate checks and
// cannot replace an already finalized certificate.
func recoverPreparedEnrollment(ctx context.Context, action string, args []string, out, help io.Writer) error {
	f := flag.NewFlagSet("enrollment "+action, flag.ContinueOnError)
	f.SetOutput(help)
	directory := f.String("directory", native.DefaultAgentIdentityDirectory, "existing protected Node identity directory")
	response := f.String("response", "", "selected public response JSON (finish only)")
	certificate := f.String("certificate", "", "selected external issued public certificate PEM (finish only)")
	expiry := f.String("expires-at", "", "optional RFC3339 registration deadline for external certificate")
	pem := f.Bool("pem", false, "emit the public CSR PEM instead of JSON (request only)")
	if err := f.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if f.NArg() != 0 || !identityDirectory(*directory) {
		return lifecycleArgument("select the existing absolute Node identity directory")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if action == "request" {
		if *response != "" || *certificate != "" || *expiry != "" {
			return lifecycleArgument("response is for enrollment finish")
		}
		node, err := readLocalNodeIdentity(*directory)
		if err != nil {
			return err
		}
		if *pem {
			_, err = io.WriteString(out, node.result.Request.CSR)
			return err
		}
		return emitRecovery(out, node.result)
	}
	if action == "finish" && !*pem && *response == "" && filepath.IsAbs(*certificate) {
		node, err := readLocalNodeIdentity(*directory)
		if err != nil {
			return err
		}
		raw, err := readConfigBytes(*certificate)
		if err != nil {
			return err
		}
		result, err := finalizeSelectedNodeIdentity(ctx, *directory, *expiry, node, raw)
		if err != nil {
			return err
		}
		return emitRecovery(out, result.Registration)
	}
	if action != "finish" || *pem || *certificate != "" || *expiry != "" || !filepath.IsAbs(*response) {
		return lifecycleArgument("select the exact public response with -response or issued certificate with -certificate")
	}
	var selected independentNodeResponse
	if err := readIndependentDocument(*response, &selected); err != nil {
		return err
	}
	result, err := selected.finish(ctx, *directory)
	if err != nil {
		return err
	}
	return emitRecovery(out, result)
}
