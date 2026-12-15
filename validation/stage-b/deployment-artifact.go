//go:build ignore

// Opt-in private process fixture helper. Not a public deployment command
// or an authorization/trust implementation. Use the production preparation
// and observation code on explicitly selected fixture paths and PIDs.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("select artifact preparation, observation or version-store operation")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	path := flags.String("path", "", "selected source or installed executable path")
	stage := flags.String("stage", "", "explicit stage directory")
	digest := flags.String("sha256", "", "independently selected expected digest")
	size := flags.Int64("bytes", -1, "selected expected byte length")
	version := flags.String("version", "", "selected fixture build identity")
	pid := flags.Int("pid", 0, "selected fixture main PID")
	storePath := flags.String("store", "", "explicit fixture version store")
	role := flags.String("role", "", "selected application role")
	official := flags.String("official", "", "selected fixture official origin")
	mirror := flags.String("mirror", "", "selected fixture mirror origin")
	metadata := flags.String("metadata", "", "accepted local release metadata fixture")
	assetName := flags.String("asset", "", "selected release asset name")
	expected := flags.String("expected", "", "exact previous selector digest (empty for absent)")
	expectedBytes := flags.Int64("expected-bytes", 0, "exact previous executable bytes")
	configuration := flags.String("config", "", "selected fixture application configuration")
	backupDirectory := flags.String("backup-directory", "", "selected private fixture recovery directory")
	operation := flags.String("operation", "", "selected fixture activation identity")
	localDenial := flags.Bool("expect-local-denial", false, "unprivileged Agent fixture has no local inspect grant")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return errors.New("invalid fixture arguments")
	}
	enc := json.NewEncoder(os.Stdout)
	s := deployment.Selection{Component: "nodrix", Version: *version, Members: []deployment.Member{{Name: "nodrix", Identity: artifact.Identity{Bytes: *size, SHA256: *digest}, Executable: true}}}
	switch args[0] {
	case "stage":
		out, err := deployment.Stage(ctx, *stage, s, map[string]string{"nodrix": *path})
		if err != nil {
			return err
		}
		return enc.Encode(out)
	case "inspect":
		return deployment.InspectStage(ctx, *stage, s)
	case "store-create":
		_, err := deployment.CreateVersionStore(ctx, *storePath)
		return err
	case "store-install", "store-acquire", "store-select", "store-selected", "store-application-cycle":
		store, err := deployment.OpenVersionStore(ctx, *storePath)
		if err != nil {
			return err
		}
		v := artifact.Identity{Bytes: *size, SHA256: *digest}
		r := deployment.Role(*role)
		switch args[0] {
		case "store-application-cycle":
			out, err := ownedApplicationCycle(ctx, store, r, *configuration, *backupDirectory, *operation,
				artifact.Identity{SHA256: *expected, Bytes: *expectedBytes}, v, *localDenial)
			if err != nil {
				return err
			}
			return enc.Encode(out)
		case "store-install":
			out, err := store.Install(ctx, v, *path)
			if err != nil {
				return err
			}
			return enc.Encode(out)
		case "store-acquire":
			var sources []deployment.ArtifactSource
			if *official != "" {
				sources = append(sources, deployment.ArtifactSource{Kind: deployment.OfficialSource, Locator: *official})
			}
			if *mirror != "" {
				sources = append(sources, deployment.ArtifactSource{Kind: deployment.MirrorSource, Locator: *mirror})
			}
			if *path != "" {
				sources = append(sources, deployment.ArtifactSource{Kind: deployment.LocalSource, Locator: *path})
			}
			client := &http.Client{Timeout: 20 * time.Second}
			release := deployment.ReleaseExecutable{Component: "nodrix", Version: *version, OS: runtime.GOOS, Arch: runtime.GOARCH, Identity: v}
			if *metadata != "" {
				resolved, err := deployment.ResolveGitHubRelease(ctx, deployment.ReleaseRequest{Component: release.Component, Version: release.Version, OS: release.OS, Arch: release.Arch, Asset: *assetName}, deployment.ArtifactSource{Kind: deployment.LocalSource, Locator: *metadata}, client)
				if err != nil {
					return err
				}
				release = resolved.Release
			}
			out, err := store.InstallRelease(ctx, release, sources, client)
			if err != nil {
				return err
			}
			return enc.Encode(out)
		case "store-select":
			out, err := store.Select(ctx, r, *expected, v)
			if err != nil {
				return err
			}
			return enc.Encode(out)
		default:
			out, err := store.Selected(ctx, r)
			if err != nil {
				return err
			}
			return enc.Encode(out)
		}
	case "observe":
		var p *int
		if *pid != 0 {
			p = pid
		}
		out, err := deployment.Observe(ctx, *path, p)
		if err != nil {
			return err
		}
		return enc.Encode(out)
	default:
		return errors.New("unknown fixture operation")
	}
}

// Only the fixture-owned foreground process is ever stopped. The real
// application preparation, local readiness, durable activation and replay
// paths are production code; this supervisor is not a systemd substitute
// or installed-service acceptance.
type ownedApplication struct {
	cmd  *exec.Cmd
	done chan error
}

func (a *ownedApplication) pid(context.Context) (int, error) {
	if a.cmd == nil {
		return 0, nil
	}
	select {
	case err := <-a.done:
		a.cmd = nil
		return 0, errors.Join(errors.New("fixture application exited unexpectedly"), err)
	default:
		return a.cmd.Process.Pid, nil
	}
}

func (a *ownedApplication) stop(ctx context.Context, expected *deployment.ProcessEvidence) error {
	if a.cmd == nil {
		return errors.New("fixture application absent")
	}
	if expected != nil && expected.PID != a.cmd.Process.Pid {
		return errors.New("fixture predecessor changed")
	}
	if err := a.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	select {
	case err := <-a.done:
		a.cmd = nil
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *ownedApplication) close() error {
	if a.cmd == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := a.stop(ctx, nil); err != nil {
		if a.cmd != nil {
			_ = a.cmd.Process.Kill()
			<-a.done
			a.cmd = nil
		}
		return err
	}
	return nil
}

type applicationCycleResult struct {
	Record         deployment.ActivationRecord `json:"record"`
	LocalReadiness string                      `json:"local_readiness"`
	Actual         deployment.Observation      `json:"actual"`
	Stops          int                         `json:"stops"`
	Restarts       int                         `json:"restarts"`
}

func ownedApplicationCycle(ctx context.Context, store deployment.VersionStore, role deployment.Role, config, backupDirectory, operation string, previous, target artifact.Identity, expectDenial bool) (result applicationCycleResult, err error) {
	if (role != deployment.ControllerRole && role != deployment.AgentRole) || !filepath.IsAbs(config) ||
		!filepath.IsAbs(backupDirectory) || (expectDenial && role != deployment.AgentRole) {
		return result, errors.New("select exact private fixture role and configuration")
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	selected, err := store.Selected(ctx, role)
	if err != nil || selected != previous.SHA256 {
		return result, errors.Join(err, errors.New("fixture predecessor selector differs"))
	}
	if _, err = store.VerifiedExecutable(ctx, previous); err != nil {
		return result, err
	}
	executable, err := store.Executable(role)
	if err != nil {
		return result, err
	}
	log, err := os.OpenFile(filepath.Join(backupDirectory, "cycle-"+operation+".log"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return result, err
	}
	defer log.Close()
	a := &ownedApplication{}
	defer func() { err = errors.Join(err, a.close()) }()
	var bound deployment.ActivationRuntime
	start := func(ctx context.Context) error {
		if a.cmd != nil {
			return errors.New("fixture already owns application")
		}
		cmd := exec.CommandContext(ctx, executable, string(role), "-config", config)
		cmd.Stdout, cmd.Stderr = log, log
		if err := cmd.Start(); err != nil {
			return err
		}
		a.cmd, a.done = cmd, make(chan error, 1)
		done := a.done
		go func() { done <- cmd.Wait() }()
		// Wait for the actual peer and executable, not a fixed start delay.
		// The fixture's unprivileged Agent intentionally lacks local grants.
		err := bound.Ready(ctx, cmd.Process.Pid)
		if expectDenial && errors.Is(err, deployment.ErrLocalReadinessDenied) {
			return nil
		}
		return err
	}
	runtime := deployment.ActivationRuntime{Service: "private-process-" + string(role), Role: role, Executable: executable, Config: config,
		UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), MainPID: a.pid}
	runtime.Stop = func(ctx context.Context, p *deployment.ProcessEvidence) error {
		result.Stops++
		return a.stop(ctx, p)
	}
	runtime.Restart = func(ctx context.Context, p *deployment.ProcessEvidence) error {
		result.Restarts++
		if p != nil {
			if err := a.stop(ctx, p); err != nil {
				return err
			}
		} else if a.cmd != nil {
			return errors.New("fixture service not stopped")
		}
		return start(ctx)
	}
	bound, err = store.BindApplicationPreparation(ctx, runtime, deployment.ApplicationPreparation{BackupDirectory: backupDirectory, ReadinessTimeout: 10 * time.Second})
	if err != nil {
		return result, err
	}
	if err = start(ctx); err != nil {
		return result, err
	}
	p := deployment.ActivationRequest{ID: operation, Role: role, Service: bound.Service, Previous: previous, Target: target,
		Preparation: bound.Preparation, Quiesce: role == deployment.AgentRole}
	record, activateErr := store.Activate(ctx, p, bound)
	result.Record = record
	if expectDenial {
		if !errors.Is(activateErr, deployment.ErrLocalReadinessDenied) || record.Phase != "restart_requested" {
			return result, errors.Join(activateErr, errors.New("fixture must retain denied local readiness, not claim verified"))
		}
		result.LocalReadiness = "denied"
	} else {
		if activateErr != nil || record.Phase != "verified" {
			return result, errors.Join(activateErr, errors.New("fixture activation not verified"))
		}
		result.LocalReadiness = "verified"
	}
	if record.Backup == nil || result.Restarts != 1 || (role == deployment.AgentRole && result.Stops != 1) ||
		(role == deployment.ControllerRole && result.Stops != 0) {
		return result, errors.New("unexpected native preparation or activation count")
	}
	pid, err := a.pid(ctx)
	if err != nil || pid <= 0 {
		return result, errors.Join(err, errors.New("selected application missing"))
	}
	result.Actual, err = deployment.Observe(ctx, executable, &pid)
	if err != nil || result.Actual.Relation != "same_file" || result.Actual.Running == nil ||
		result.Actual.Running.File == nil || result.Actual.Running.File.Identity != target {
		return result, errors.Join(err, errors.New("actual selected executable not established"))
	}
	// Independent worker status/replay must not invoke another effect.
	replayed, err := store.ActivationStatus(ctx, p.ID)
	if err != nil || !reflect.DeepEqual(replayed, record) {
		return result, errors.Join(err, errors.New("durable activation record differs"))
	}
	replayed, err = store.Activate(ctx, p, bound)
	if (!expectDenial && err != nil) || (expectDenial && !errors.Is(err, deployment.ErrLocalReadinessDenied)) ||
		!reflect.DeepEqual(replayed, record) || result.Restarts != 1 || (role == deployment.AgentRole && result.Stops != 1) {
		return result, errors.Join(err, errors.New("replayed operation repeated effect or changed receipt"))
	}
	if current, err := a.pid(ctx); err != nil || current != pid {
		return result, errors.Join(err, errors.New("replay changed service PID"))
	}
	return result, nil
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, diagnostic.Describe(err).String())
		os.Exit(1)
	}
}
