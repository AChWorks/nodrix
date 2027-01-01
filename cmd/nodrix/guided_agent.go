package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// A protected companion replaces, never extends, the ordinary source list.
// An invalid companion must not silently grant the ordinary GitHub source.
type agentReleaseAuthority struct {
	local    remoteUpdateLocal
	digest   string
	profiles updateProfiles
}

func readAgentAuthority(configPath string, d updateDirectory, guided bool) (a agentReleaseAuthority, err error) {
	a.local, a.digest, err = readRemoteUpdateLocal(configPath)
	if !guided || !errors.Is(err, os.ErrNotExist) {
		return a, err
	}
	// Even a first idle poll is read-only. Only preparing an actual update
	// can create local backup storage.
	st, err := os.Lstat(string(d))
	if errors.Is(err, os.ErrNotExist) {
		a.profiles = updateProfiles{officialProfile: {Kind: deployment.OfficialSource}}
		return a, nil
	}
	if err != nil {
		return a, err
	}
	if err = privatefs.TrustedDirectory(string(d), uint32(os.Geteuid())); err != nil {
		return a, err
	}
	if st.Mode().Perm()&0077 != 0 {
		return a, remoteUpdateError("source", "private local update directory required")
	}
	a.profiles, err = d.profiles()
	return a, err
}

func (a agentReleaseAuthority) names() []string {
	var names []string
	for name := range a.local.Sources {
		if protocol.ValidID(name) {
			names = append(names, name)
		}
	}
	for name := range a.profiles {
		if protocol.ValidID(name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func observeAgentUpdates(configPath string) func() (string, string, []string) {
	version, generation := deployment.UpdateVersion(), deployment.UpdateGeneration()
	if version == "" {
		version = buildRevision()
	}
	return func() (string, string, []string) {
		a, err := readAgentAuthority(configPath, updateHome, true)
		if err != nil {
			return version, generation, nil
		}
		if a.profiles != nil {
			// Do not advertise an implicit source for a standalone binary.
			// Actual ownership, selection and MainPID are checked at admission.
			exe, e := os.Stat("/proc/self/exe")
			selected, s := os.Stat(filepath.Join(deployment.OrdinaryStore, string(deployment.AgentRole), "nodrix"))
			if e != nil || s != nil || !os.SameFile(exe, selected) {
				return version, generation, nil
			}
		}
		return version, generation, a.names()
	}
}

func checkGuidedAgent(configPath string, req protocol.AgentUpdateRequest, current protocol.AgentRuntimeIdentity) error {
	if req.Guided == nil || req.Validate() != nil || current.Validate() != nil ||
		current.Artifact != req.Guided.Previous || current.OS != req.OS || current.Arch != req.Arch ||
		req.OS != runtime.GOOS || req.Arch != runtime.GOARCH || req.Guided.Generation != deployment.UpdateGeneration() {
		return remoteUpdateError("predecessor", "Agent platform, generation or running executable differs from the reviewed update")
	}
	var cfg agentConfig
	if err := config(configPath, &cfg); err != nil {
		return err
	}
	if cfg.Node != req.Node || cfg.Epoch != req.Epoch {
		return remoteUpdateError("binding", "installed Agent identity differs from this journal")
	}
	return nil
}

func (a agentReleaseAuthority) recheck(configPath string, d updateDirectory, req protocol.AgentUpdateRequest, current protocol.AgentRuntimeIdentity) error {
	if req.Guided != nil {
		if err := checkGuidedAgent(configPath, req, current); err != nil {
			return err
		}
	}
	latest, err := readAgentAuthority(configPath, d, req.Guided != nil)
	if err != nil {
		return err
	}
	if latest.digest != a.digest || (a.profiles != nil && latest.profiles[req.Source] != a.profiles[req.Source]) {
		return remoteUpdateError("local_selection", "local update authority changed during preparation")
	}
	return nil
}

func guidedAgentSelection(ctx context.Context, source deployment.ArtifactSource, req protocol.AgentUpdateRequest, client *http.Client) (localLifecyclePlan, error) {
	var input localLifecyclePlan
	if req.Guided == nil || req.Validate() != nil || req.OS != runtime.GOOS || req.Arch != runtime.GOARCH {
		return input, remoteUpdateError("platform", "selected release does not match this Agent platform")
	}
	checked, err := deployment.CheckUpdate(ctx, source, req.Guided.Channel, req.OS, req.Arch, client)
	if err != nil {
		return input, err
	}
	expected := deployment.ReleaseExecutable{Component: "nodrix", Version: req.Release, OS: req.OS, Arch: req.Arch, Identity: req.Artifact}
	if checked.Release != expected || checked.Generation != req.Guided.Generation ||
		checked.State(deployment.UpdateVersion(), req.Guided.Previous) != "available" {
		return input, remoteUpdateError("release", "the locally trusted release differs from the reviewed compatible target")
	}
	routes, err := deployment.ResolveUpdate(ctx, source, checked, client)
	if err != nil {
		return input, err
	}
	return localLifecyclePlan{Release: &checked.Release, Sources: routes}, nil
}
