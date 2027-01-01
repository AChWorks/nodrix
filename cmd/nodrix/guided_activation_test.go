package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/AChWorks/nodrix/internal/deployment"
)

func TestGuidedPanelBindsReadinessAndConfiguration(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "panel.json")
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("protected panel configuration")
	databaseErr, signInErr := errors.New("database offline"), errors.New("sign-in endpoint unavailable")
	probes := 0
	var failDatabase, failSignIn, changeDuringProbe bool
	bind := func() (deployment.ActivationRequest, deployment.ActivationRuntime) {
		t.Helper()
		req := deployment.ActivationRequest{Service: "owned"}
		rt := deployment.ActivationRuntime{
			Service: req.Service, UID: uint32(os.Getuid()),
			Preflight: func(context.Context, deployment.ActivationRequest, deployment.Observation) error { return nil },
			Ready: func(_ context.Context, pid int) error {
				if pid != os.Getpid() {
					t.Fatal("unexpected peer PID")
				}
				if failDatabase {
					return databaseErr
				}
				return nil
			},
		}
		if err := bindGuidedPanel(ctx, path, &req, &rt, func(context.Context) error {
			probes++
			if failSignIn {
				return signInErr
			}
			if changeDuringProbe {
				write("changed panel")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if req.Service == "owned" || req.Service != rt.Service {
			t.Fatal("panel identity not bound to operation")
		}
		return req, rt
	}
	req, rt := bind()
	if e := rt.Ready(ctx, os.Getpid()); e != nil || probes != 1 {
		t.Fatal(e, probes)
	}
	failDatabase = true
	if e := rt.Ready(ctx, os.Getpid()); !errors.Is(e, databaseErr) || probes != 1 {
		t.Fatal(e, probes)
	}
	failDatabase, failSignIn = false, true
	if e := rt.Ready(ctx, os.Getpid()); !errors.Is(e, signInErr) || probes != 2 {
		t.Fatal(e, probes)
	}
	failSignIn, changeDuringProbe = false, true
	if e := rt.Ready(ctx, os.Getpid()); e == nil || probes != 3 {
		t.Fatal("changed panel passed readiness", e, probes)
	}
	if e := rt.Preflight(ctx, req, deployment.Observation{}); e == nil {
		t.Fatal("changed panel passed preflight")
	}
	again, _ := bind()
	if again.Service == req.Service {
		t.Fatal("rebound different configuration under same request")
	}
}
