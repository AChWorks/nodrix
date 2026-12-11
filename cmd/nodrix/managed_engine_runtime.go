package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sync"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/privatefs"
)

// Keep the enrolled configuration, identity receipt and native activation
// record unchanged. Only successfully prepared local provider selections
// are retained here, and the ordinary configuration compiler builds adapters.
// The existing Journal lock serializes runtime effect ownership.
type managedEngineProfile struct {
	Node      string                `json:"node"`
	Epoch     string                `json:"epoch"`
	Component string                `json:"component"`
	Selection *localEngineSelection `json:"selection,omitempty"`
	IP        string                `json:"ip,omitempty"`
}

type managedEngineRuntime struct {
	configPath, dir string
	base            agentConfig
	raw             []byte
	prepare         func(context.Context, agent.EngineRequirement, agentConfig) (managedEngineProfile, error)
	prepareMode     func(context.Context, engine.STL, string) error
	stlMu           sync.Mutex
	stlInput        *managedSTLInput
}

func readOptionalManagedSources(path string, out any) error {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := deployment.TrustedInstallDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	return config(path, out)
}

func newManagedEngineRuntime(ctx context.Context, path string, c agentConfig) (*managedEngineRuntime, engine.Registry, error) {
	if !c.ManagedEngineProvisioning {
		r, err := agentRegistry(c)
		return nil, r, err
	}
	raw, _, err := deployment.ReadApplicationConfiguration(ctx, path, uint32(os.Geteuid()))
	if err != nil {
		return nil, nil, err
	}
	var readback agentConfig
	if err = decodeConfig(bytes.NewReader(raw), &readback); err != nil {
		return nil, nil, err
	}
	if !reflect.DeepEqual(readback, c) {
		return nil, nil, errors.New("Agent configuration changed during managed provider startup")
	}
	m := managedEngineFromVerifiedConfig(path, c, raw)
	_, r, err := m.registry()
	return m, r, err
}

// Compose retained profiles from the already observed local configuration.
// Installation observations and the Agent use exactly the same compiler.
func managedEngineFromVerifiedConfig(path string, c agentConfig, raw []byte) *managedEngineRuntime {
	m := &managedEngineRuntime{configPath: path, dir: c.Journal + ".engine-profiles", base: c, raw: raw}
	m.prepare = m.prepareNative
	m.prepareMode = m.prepareSTLMode
	return m
}

func (m *managedEngineRuntime) read(component string) (managedEngineProfile, bool, error) {
	var p managedEngineProfile
	path := filepath.Join(m.dir, component)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return p, false, nil
	} else if err != nil {
		return p, false, err
	}
	if err := deployment.TrustedInstallDirectory(path); err != nil {
		return p, false, err
	}
	if err := config(filepath.Join(path, "profile.json"), &p); err != nil {
		return p, false, err
	}
	if p.Node != m.base.Node || p.Epoch != m.base.Epoch || p.Component != component {
		return p, false, errors.New("retained managed engine profile belongs to a different local identity or role")
	}
	return p, true, nil
}

func (m *managedEngineRuntime) registry() (agentConfig, engine.Registry, error) {
	c := m.base
	var selections []localEngineSelection
	for _, component := range []string{"stl", "backhaul", "frps", "frpc"} {
		// Explicit local selections always retain authority, including
		// explicitly selected migration targets and instance bindings.
		if (component == "stl" && c.STL != nil) || nativeRoleProfile(c, component) != nil {
			continue
		}
		p, ok, err := m.read(component)
		if err != nil {
			return c, nil, err
		}
		if !ok {
			continue
		}
		if p.Selection == nil || p.Selection.Component != component || p.IP != "" {
			return c, nil, errors.New("invalid retained managed provider selection")
		}
		selections = append(selections, *p.Selection)
	}
	if len(selections) != 0 {
		raw, _, _, err := renderEngineConfiguration(m.raw, selections)
		if err != nil {
			return c, nil, err
		}
		c = agentConfig{}
		if err = decodeConfig(bytes.NewReader(raw), &c); err != nil {
			return c, nil, err
		}
	}
	if c.LogicalAddressIP == "" || !c.RouteBindings {
		p, ok, err := m.read("network")
		if err != nil {
			return c, nil, err
		}
		if ok {
			if !filepath.IsAbs(p.IP) || p.Selection != nil {
				return c, nil, errors.New("invalid retained native IP selection")
			}
			if c.LogicalAddressIP == "" {
				c.LogicalAddressIP = p.IP
			}
			c.RouteBindings = true
		}
	}
	r, err := agentRegistry(c)
	return c, r, err
}

func (m *managedEngineRuntime) retain(ctx context.Context, p managedEngineProfile) error {
	p.Node, p.Epoch = m.base.Node, m.base.Epoch
	if err := ensureManagedDirectory(m.dir, 0700); err != nil {
		return err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = privatefs.Publish(ctx, filepath.Join(m.dir, p.Component), "deployment.managed_engine_profile", ".profile-", func(root *os.Root, _ string) error {
		return privatefs.WriteFile(root, "profile.json", 0600, func(w io.Writer) error { _, e := w.Write(raw); return e })
	})
	return err
}

func (m *managedEngineRuntime) provision(ctx context.Context, req agent.EngineRequirement) (engine.Registry, error) {
	c, r, err := m.registry()
	if err != nil {
		return nil, err
	}
	component := req.Component
	missing := false
	switch component {
	case "stl":
		missing = c.STL == nil
	case "backhaul", "frps", "frpc":
		missing = nativeRoleProfile(c, component) == nil
	case "address", "route":
		missing = r[component] == nil
	default:
		return nil, errors.New("unknown managed provider requirement")
	}
	if missing {
		p, err := m.prepare(ctx, req, c)
		if err != nil {
			return nil, err
		}
		expected := component
		if component == "address" || component == "route" {
			expected = "network"
		}
		if p.Component != expected {
			return nil, errors.New("prepared provider role differs from admitted operation")
		}
		// Validate the same configuration compiler before publication.
		if (expected == "network" && (!filepath.IsAbs(p.IP) || p.Selection != nil)) || (expected != "network" && (p.Selection == nil || p.Selection.Component != component || p.IP != "")) {
			return nil, errors.New("invalid prepared provider profile")
		}
		if p.Selection != nil {
			_, _, _, err = renderEngineConfiguration(m.raw, []localEngineSelection{*p.Selection})
			if err != nil {
				return nil, err
			}
		}
		if err = m.retain(ctx, p); err != nil {
			return nil, fmt.Errorf("retain managed provider selection: %w", err)
		}
		c, r, err = m.registry()
		if err != nil {
			return nil, err
		}
	}
	if component == "stl" && req.Mode != "" && !req.ReuseOnly && m.base.STL == nil {
		s, ok := r["stl"].(engine.STL)
		if !ok {
			return nil, errors.New("selected STL provider not established")
		}
		if err = m.prepareMode(ctx, s, req.Mode); err != nil {
			// A retained verified configuration is independent of one
			// mode's readiness. Publish that capability without marking
			// the failed mode ready or admitting the resource effect.
			return r, err
		}
	}
	return r, nil
}
