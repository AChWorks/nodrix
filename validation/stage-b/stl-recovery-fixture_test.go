//go:build ignore

// Copy into cmd/stl of a disposable archive of the exact selected upstream
// source, removing the build tag. Generates private synthetic pre-effect
// MASQUE journals using native Engine, material and State contracts.
// The injected host is fixture construction ONLY; recovery is later
// exercised against the released provider and real read-only host inventory.
package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/app"
	core "github.com/ach1992/simple-tun-link/internal/backend"
	masquebackend "github.com/ach1992/simple-tun-link/internal/backend/masque"
	"github.com/ach1992/simple-tun-link/internal/carrier/masque"
	"github.com/ach1992/simple-tun-link/internal/domain"
	"github.com/ach1992/simple-tun-link/internal/masquehost"
	"github.com/ach1992/simple-tun-link/internal/state"
)

type nodrixRecoveryFixtureHost struct {
	interruptedMenuMASQUEHost
	interruptStart bool
}

func (h *nodrixRecoveryFixtureHost) Start(ctx context.Context, link domain.Link, before masquebackend.HostObservation) (masquebackend.HostObservation, core.Rollback, error) {
	if h.interruptStart {
		// An indeterminate initial/repair effect must leave the original
		// native journal. No real host operation occurs in this generator.
		return masquebackend.HostObservation{}, nil, core.ErrIndeterminateHostEffect
	}
	return h.interruptedMenuMASQUEHost.Start(ctx, link, before)
}

func TestNODRIXMASQUERecoveryFixtures(t *testing.T) {
	base := os.Getenv("NODRIX_RECOVERY_FIXTURES")
	if !filepath.IsAbs(base) {
		t.Fatal("select absolute private fixture output")
	}
	ctx := context.Background()
	for _, phase := range []string{"initial", "repair", "pause", "remove", "retirement"} {
		t.Run(phase, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			id, err := domain.NewLinkID()
			must(err)
			req := masqueInputTestRequest()
			req.LinkID = id
			link, _, err := req.makePair(id)
			must(err)
			pair, err := masque.GeneratePair(id, link.MASQUE.TLSServerName, 30)
			must(err)
			defer pair.Clear()
			// Files are rendered with the canonical installed path, but
			// published only into the new private fixture tree. They are
			// never staged in the actual installed State root.
			link, files, err := masquehost.BuildMaterial(state.DefaultRoot, link, pair)
			must(err)
			defer masquehost.ClearFiles(files)
			must(masquehost.VerifyMaterialBundle(state.DefaultRoot, link, files))
			root := filepath.Join(base, phase)
			must(os.Mkdir(root, 0700))
			target := filepath.Join(root, "state")
			must(os.Mkdir(target, 0700))
			private := filepath.Join(target, "masque", string(id))
			must(os.MkdirAll(private, 0700))
			for name, raw := range files {
				must(os.WriteFile(filepath.Join(private, name), raw, 0600))
			}
			// Native Engine produces all claims, journal nonces and
			// committed record identities, not a reimplemented schema.
			host := &nodrixRecoveryFixtureHost{}
			backend, err := masquebackend.New(host)
			must(err)
			opts := runtimeOptions{stateRoot: target, backends: []core.Backend{backend}, masqueRetirementHost: &menuMASQUERetirement{}}
			engine, err := buildRuntimeEngine(opts)
			must(err)
			store := state.NewFileStore(target)
			provision := func() error { return nil }
			if phase != "initial" {
				_, err = engine.EnsureWithMASQUEProvision(ctx, link, provision, nil)
				must(err)
			}
			switch phase {
			case "initial", "repair":
				host.observed = masquebackend.HostObservation{}
				host.interruptStart = true
				_, err = engine.EnsureWithMASQUEProvision(ctx, link, provision, nil)
			case "pause":
				_, err = engine.ActivateSaved(ctx, id, app.ActivationRequest{Action: "pause"})
			case "remove", "retirement":
				_, err = engine.Remove(ctx, id)
			}
			if err == nil {
				t.Fatal("expected native indeterminate fixture transition")
			}
			snap, err := store.Load(ctx)
			must(err)
			pending, found := snap.FindMASQUEOperation(id)
			if !found || pending.HadCommittedLink != (phase != "initial") {
				t.Fatal("missing exact native recovery reservation")
			}
			// For the failure/continuation fixture only, damage the
			// generated material bytes after native journal creation.
			// Keep the exact original bytes privately for explicit recovery.
			if phase == "retirement" {
				path := filepath.Join(private, "agent.json")
				raw, e := os.ReadFile(path)
				must(e)
				must(os.WriteFile(filepath.Join(root, "original-agent.json"), raw, 0600))
				must(os.WriteFile(path, []byte("fixture-material-drift\n"), 0600))
			}
			must(os.WriteFile(filepath.Join(root, "id"), []byte(id), 0600))
		})
	}
}
