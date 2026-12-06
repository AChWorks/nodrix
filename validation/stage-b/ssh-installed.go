//go:build ignore

// Explicitly selected installed-lab SSH qualification helper. It composes
// production staging, lifecycle and worker APIs; it is not a product CLI,
// general remote command facility, enrollment authority or access provisioner.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
)

type fixture struct {
	Peer       deployment.SSHPeer
	Key        string
	Local      string
	Stage      deployment.SSHStageSelection
	Sources    map[string]string
	Store      string
	Executable string
}

func readFixture(file string, out *fixture) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return errors.New("select a private fixture manifest")
	}
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("expected one fixture manifest")
	}
	return nil
}

func selectedExecutable(f fixture) (artifact.Identity, error) {
	for _, m := range f.Stage.Selection.Members {
		if m.Name == f.Executable && m.Executable {
			return m.Identity, nil
		}
	}
	return artifact.Identity{}, errors.New("select an exact executable stage member")
}

func run() error {
	file := flag.String("fixture", "", "explicit private installed-lab fixture manifest")
	action := flag.String("action", "", "verify, stage, preview, prepare, enrollment, retained, schedule, status")
	plan := flag.String("plan", "", "exact staged plan member")
	operation := flag.String("operation", "", "selected native worker operation")
	timeout := flag.Duration("timeout", 2*time.Minute, "selected operation deadline")
	flag.Parse()
	if flag.NArg() != 0 || !filepath.IsAbs(*file) || *timeout <= 0 {
		return errors.New("select one explicit installed-lab action")
	}
	var f fixture
	if err := readFixture(*file, &f); err != nil {
		return err
	}
	if !filepath.IsAbs(f.Key) || !filepath.IsAbs(f.Local) || !path.IsAbs(f.Store) {
		return errors.New("explicit absolute fixture selections required")
	}
	worker, err := selectedExecutable(f)
	if err != nil {
		return err
	}
	st, err := os.Lstat(f.Key)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return errors.New("select a protected fixture-only SSH private key")
	}
	key, err := os.ReadFile(f.Key)
	if err != nil {
		return errors.New("cannot read selected fixture key")
	}
	defer clear(key)
	auth, err := deployment.SSHPrivateKey(key, nil)
	if err != nil {
		return err
	}
	login, err := deployment.NewSSHLogin(f.Peer, auth)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	access := deployment.SSHAccess{Target: login}
	emit := func(v any) error { return json.NewEncoder(os.Stdout).Encode(v) }
	switch *action {
	case "verify":
		if err := deployment.VerifySSHAccess(ctx, access); err != nil {
			return err
		}
		return emit(map[string]bool{"verified": true})
	case "stage":
		if _, err := os.Lstat(f.Local); errors.Is(err, os.ErrNotExist) {
			if _, err = deployment.Stage(ctx, f.Local, f.Stage.Selection, f.Sources); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		result, err := deployment.StageSSH(ctx, access, f.Local, f.Stage)
		if err != nil {
			return err
		}
		return emit(result)
	case "preview", "prepare", "enrollment":
		a := map[string]deployment.SSHLifecycleAction{"preview": deployment.SSHInstallPreview,
			"prepare": deployment.SSHInstallPrepare, "enrollment": deployment.SSHEnrollmentPrepare}[*action]
		return deployment.RunStagedSSHLifecycle(ctx, access, f.Stage, f.Executable, *plan, a, os.Stdout)
	case "retained", "schedule", "status":
		// The worker's exact artifact and store are independently selected.
		// No remote response supplies a different executable or store.
		if err := deployment.InspectSSHStage(ctx, access, f.Stage); err != nil {
			return err
		}
		exe := path.Join(f.Stage.Directory, f.Executable)
		if *action == "status" {
			return deployment.ObserveSSHWorker(ctx, access, exe, f.Store, *operation, false, os.Stdout)
		}
		var raw bytes.Buffer
		if err := deployment.ObserveSSHWorker(ctx, access, exe, f.Store, *operation, true, &raw); err != nil {
			return err
		}
		var retained deployment.WorkerSubmission
		if err := json.Unmarshal(raw.Bytes(), &retained); err != nil {
			return err
		}
		if retained.Operation != *operation || retained.Worker != worker || retained.State != "plan_retained" ||
			path.Dir(path.Dir(retained.Plan)) != f.Store || path.Base(retained.Plan) != "plan.json" {
			return errors.New("retained worker selection differs from independently selected fixture")
		}
		if *action == "retained" {
			return emit(retained)
		}
		return deployment.ScheduleSSHWorker(ctx, access, exe, retained.Plan, worker, os.Stdout)
	default:
		return errors.New("select a supported installed-lab action")
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
