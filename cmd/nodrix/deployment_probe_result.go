package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// Private same-executable child observation. The diagnostics are authored
// by the existing diagnostic boundary, never copied from native stderr.
// A failed observation cannot establish service readiness or package absence.
type installationProbeFailure struct {
	Stage string `json:"stage,omitempty"`
	Class string `json:"class"`
	Cause string `json:"cause"`
	Kind  string `json:"kind,omitempty"`
}

func describeInstallationProbeFailure(err error) installationProbeFailure {
	d := diagnostic.Describe(err)
	f := installationProbeFailure{Stage: d.Stage, Class: d.Class, Cause: d.Cause}
	switch {
	case errors.Is(err, context.Canceled):
		f.Kind = "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		f.Kind = "timeout"
	case errors.Is(err, os.ErrPermission):
		f.Kind = "permission_denied"
	case errors.Is(err, os.ErrNotExist):
		f.Kind = "not_found_at_selected_location"
	}
	return f
}

func decodeInstallationProbeResult(ctx context.Context, req installationProbeRequest, raw []byte, processErr error) (out installationApplicationPrerequisites, err error) {
	const stage = "deployment.install_account_observation"
	if err = ctx.Err(); err != nil {
		return out, diagnostic.Wrap(stage, err)
	}
	if processErr != nil {
		// Only the normal error exit of the selected same executable can
		// supply a structured failure. A failed exec, signal, malformed
		// reply, or wrong account never becomes a qualified observation.
		var exit *exec.ExitError
		var child installationApplicationPrerequisites
		if !errors.As(processErr, &exit) || exit.ExitCode() != 1 ||
			decodeConfig(bytes.NewReader(raw), &child) != nil ||
			child.UID != req.UID || child.GID != req.GID ||
			child.Failure == nil || child.Failure.Class == "" || child.Failure.Cause == "" ||
			child.Registration != nil {
			return out, diagnostic.Wrap(stage, processErr)
		}
		f := child.Failure
		cause := processErr
		switch f.Kind {
		case "canceled":
			cause = errors.Join(cause, context.Canceled)
		case "timeout":
			cause = errors.Join(cause, context.DeadlineExceeded)
		case "permission_denied":
			cause = errors.Join(cause, os.ErrPermission)
		case "not_found_at_selected_location":
			cause = errors.Join(cause, os.ErrNotExist)
		case "":
		default:
			return out, diagnostic.Wrap(stage, processErr)
		}
		path := stage
		if f.Stage != "" {
			path += "/" + f.Stage
		}
		return out, diagnostic.WithDetail(path, f.Class, f.Cause, cause)
	}
	if err = decodeConfig(bytes.NewReader(raw), &out); err != nil {
		return installationApplicationPrerequisites{}, diagnostic.Wrap(stage, err)
	}
	if out.Failure != nil || out.Configuration != req.Configuration || out.UID != req.UID || out.GID != req.GID {
		return installationApplicationPrerequisites{}, lifecycleArgument("prerequisite probe did not observe the selected account and configuration")
	}
	return out, nil
}
