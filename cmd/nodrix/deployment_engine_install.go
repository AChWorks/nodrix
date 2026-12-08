package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
	units "github.com/AChWorks/nodrix/packaging/systemd"
)

// One selected acquisition may supply one executable or several members
// (e.g. frps and frpc) of the same verified release archive. No version
// catalog, native instance ownership or separate activation mechanism.
type localEngineInstallPlan struct {
	Store                 string                         `json:"store"`
	Source                string                         `json:"source"`
	ExpectedConfiguration artifact.Identity              `json:"expected_configuration"`
	Directory             string                         `json:"directory"`
	Artifact              artifact.Identity              `json:"artifact,omitzero"`
	ArtifactSource        string                         `json:"artifact_source,omitempty"`
	Release               *deployment.ReleaseExecutable  `json:"release,omitempty"`
	Sources               []deployment.ArtifactSource    `json:"sources,omitempty"`
	ReleaseInstall        *deployment.ReleaseInstallPlan `json:"release_install,omitempty"`
	SourceTimeout         duration                       `json:"source_timeout,omitempty"`
	Targets               []localEngineInstallTarget     `json:"targets"`
}

type localEngineInstallTarget struct {
	Component string `json:"component"`
	// Explicitly selected archive member; omitted for a raw executable.
	Member           string            `json:"member,omitempty"`
	ExpectedIdentity artifact.Identity `json:"expected_identity,omitzero"`
	Template         string            `json:"template"`
	InitialProfile   json.RawMessage   `json:"initial_profile,omitempty"`
}

type localEngineInstallResult struct {
	SourceIdentity artifact.Identity                `json:"source_identity"`
	Installed      *deployment.InstalledVersion     `json:"installed,omitempty"`
	Acquisition    *deployment.AcquisitionResult    `json:"acquisition,omitempty"`
	ReleaseInstall *deployment.ReleaseInstallResult `json:"release_install,omitempty"`
	Archive        *deployment.ReleaseArchiveResult `json:"archive,omitempty"`
	Targets        []localEngineInstallReceipt      `json:"targets,omitempty"`
	Configuration  *localEngineConfigurationResult  `json:"configuration,omitempty"`
}

type localEngineInstallReceipt struct {
	Component string                         `json:"component"`
	Selection engine.NativeArtifactSelection `json:"selection"`
	Unit      *deployment.NativeUnitStatus   `json:"unit,omitempty"`
}

func nativeEngineInstallError(class, detail string) error {
	return diagnostic.Known("deployment.native_engine_install", class, errors.New(detail))
}

func nativeRoleProfile(c agentConfig, component string) *nativeServiceConfig {
	switch component {
	case "backhaul":
		return c.Backhaul
	case "frps":
		if c.FRP != nil {
			return c.FRP.Server
		}
	case "frpc":
		if c.FRP != nil {
			return c.FRP.Client
		}
	}
	return nil
}

// Validate the entire local selection before downloading or publishing.
// Initial role settings are explicit; existing role settings are retained.
// The generated template uses the same native layout as the adapter.
func validateEngineInstall(p localEngineInstallPlan, raw []byte) ([]nativeServiceConfig, []deployment.ArchiveMemberSelection, error) {
	var c agentConfig
	if decodeConfig(bytes.NewReader(raw), &c) != nil {
		return nil, nil, nativeEngineInstallError("validation", "invalid selected Agent configuration")
	}
	mode := "local-only"
	if c.ControllerURL != "" {
		mode = "enrolled"
	}
	if _, err := validateConfigurationPreparation(deployment.AgentRole, mode, raw, p.Directory); err != nil {
		return nil, nil, err
	}
	if !filepath.IsAbs(p.Store) || filepath.Clean(p.Store) != p.Store || p.Store == "/" || p.SourceTimeout < 0 || len(p.Targets) == 0 {
		return nil, nil, nativeEngineInstallError("validation", "select an absolute version store, nonnegative source timeout and native roles")
	}
	count := 0
	if p.Artifact != (artifact.Identity{}) {
		count++
		if p.Artifact.Bytes <= 0 || !protocol.ValidDigest(p.Artifact.SHA256) || !filepath.IsAbs(p.ArtifactSource) {
			return nil, nil, nativeEngineInstallError("validation", "select exact local artifact bytes and path")
		}
	} else if p.ArtifactSource != "" {
		return nil, nil, nativeEngineInstallError("validation", "local artifact source requires its exact identity")
	}
	if p.Release != nil {
		count++
		r := p.Release
		if r.Component == "" || r.Version == "" || r.OS != runtime.GOOS || r.Arch != runtime.GOARCH || r.Identity.Bytes <= 0 || !protocol.ValidDigest(r.Identity.SHA256) {
			return nil, nil, nativeEngineInstallError("validation", "select exact release for this host platform")
		}
	}
	if p.ReleaseInstall != nil {
		count++
		r := p.ReleaseInstall.Request
		if r.Component == "" || r.Version == "" || r.Asset == "" || r.OS != runtime.GOOS || r.Arch != runtime.GOARCH {
			return nil, nil, nativeEngineInstallError("validation", "select exact release metadata for this host platform")
		}
	}
	if count != 1 || (p.Release == nil && len(p.Sources) != 0) {
		return nil, nil, nativeEngineInstallError("validation", "select one local artifact, retained release or metadata acquisition")
	}
	archive := p.Targets[0].Member != ""
	if archive && p.Artifact != (artifact.Identity{}) {
		return nil, nil, nativeEngineInstallError("validation", "archive members require an exact release archive selection")
	}
	profiles := make([]nativeServiceConfig, 0, len(p.Targets))
	members := make([]deployment.ArchiveMemberSelection, 0, len(p.Targets))
	seenRoles, seenUnits, seenMembers := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, t := range p.Targets {
		if t.Component != "backhaul" && t.Component != "frps" && t.Component != "frpc" {
			return nil, nil, nativeEngineInstallError("validation", "select Backhaul or FRP native role; shared STL installation belongs to its native installer")
		}
		if seenRoles[t.Component] || seenUnits[t.Template] || !filepath.IsAbs(t.Template) || filepath.Clean(t.Template) != t.Template ||
			!strings.HasSuffix(filepath.Base(t.Template), "@.service") || filepath.Base(t.Template) == "@.service" ||
			strings.ContainsAny(filepath.Base(t.Template), "*?[\x00\r\n\t ") {
			return nil, nil, nativeEngineInstallError("validation", "select distinct native roles and exact instance template paths")
		}
		seenRoles[t.Component], seenUnits[t.Template] = true, true
		if archive != (t.Member != "") || !archive && t.ExpectedIdentity != (artifact.Identity{}) {
			return nil, nil, nativeEngineInstallError("validation", "select exact members only for an archive acquisition")
		}
		if archive {
			if seenMembers[t.Member] {
				return nil, nil, nativeEngineInstallError("validation", "select each release member once")
			}
			seenMembers[t.Member] = true
			members = append(members, deployment.ArchiveMemberSelection{Name: t.Member, ExpectedIdentity: t.ExpectedIdentity})
		}
		existing := nativeRoleProfile(c, t.Component)
		var profile nativeServiceConfig
		if existing != nil {
			if !absentConfiguration(t.InitialProfile) {
				return nil, nil, nativeEngineInstallError("conflict", "initial profile cannot replace an existing role")
			}
			profile = *existing
		} else {
			if decodeConfig(bytes.NewReader(t.InitialProfile), &profile) != nil {
				return nil, nil, nativeEngineInstallError("validation", "select existing service settings or an initial native role profile")
			}
		}
		if !filepath.IsAbs(profile.Root) || !filepath.IsAbs(profile.Credentials) || profile.EngineUID <= 0 || profile.EngineGID <= 0 || profile.ObserveInterval <= 0 {
			return nil, nil, nativeEngineInstallError("validation", "select native instance and credential roots, existing unprivileged service identity and observation interval")
		}
		// Artifact/template paths are filled by the exact acquisition.
		// Explicit identity fields in an initial profile are still checked
		// by the ordinary configuration renderer before any unit install.
		profiles = append(profiles, profile)
	}
	return profiles, members, nil
}

func prepareLocalEngineInstall(ctx context.Context, p localEngineInstallPlan) (out localEngineInstallResult, err error) {
	readSource := func() ([]byte, error) {
		raw, observed, e := deployment.ReadApplicationConfiguration(ctx, p.Source, uint32(os.Geteuid()))
		out.SourceIdentity = observed
		if e != nil {
			return nil, e
		}
		if observed != p.ExpectedConfiguration {
			return nil, nativeEngineInstallError("conflict", "source configuration differs from selected exact identity")
		}
		return raw, nil
	}
	raw, err := readSource()
	if err != nil {
		return out, err
	}
	profiles, members, err := validateEngineInstall(p, raw)
	if err != nil {
		return out, err
	}
	// Do not repeat publication against an existing output. Acquisition
	// and unit admission can be resumed with the same plan after partial
	// failure; an already published configuration is inspected separately.
	if _, e := os.Lstat(p.Directory); !errors.Is(e, os.ErrNotExist) {
		if e != nil {
			return out, e
		}
		return out, nativeEngineInstallError("conflict", "configuration destination already exists; inspect its exact published identity")
	}
	store, _, err := openOrCreateLocalStore(ctx, p.Store)
	if err != nil {
		return out, err
	}
	var client *http.Client
	if p.SourceTimeout > 0 {
		client = &http.Client{Timeout: time.Duration(p.SourceTimeout)}
	}
	var installed []deployment.InstalledVersion
	switch {
	case len(members) != 0:
		r, e := store.AcquireReleaseArchive(ctx, deployment.ReleaseArchivePlan{Release: p.Release, Sources: p.Sources, ReleaseInstall: p.ReleaseInstall, Members: members}, client)
		out.Archive = &r
		if e != nil {
			return out, e
		}
		for _, m := range r.Members {
			if m.Installed == nil {
				return out, nativeEngineInstallError("observation", "archive member installation receipt missing")
			}
			installed = append(installed, *m.Installed)
		}
	case p.ReleaseInstall != nil:
		r, e := store.ResolveAndInstallRelease(ctx, *p.ReleaseInstall, client)
		out.ReleaseInstall = &r
		if e != nil {
			return out, e
		}
		if r.Acquisition == nil {
			return out, nativeEngineInstallError("observation", "release installation receipt missing")
		}
		installed = append(installed, r.Acquisition.Installed)
	case p.Release != nil:
		r, e := store.InstallRelease(ctx, *p.Release, p.Sources, client)
		out.Acquisition = &r
		if e != nil {
			return out, e
		}
		installed = append(installed, r.Installed)
	default:
		r, e := store.Install(ctx, p.Artifact, p.ArtifactSource)
		out.Installed = &r
		if e != nil {
			return out, e
		}
		installed = append(installed, r)
	}
	if len(members) == 0 {
		// One raw artifact may be selected by multiple distinct roles.
		one := installed[0]
		for len(installed) < len(p.Targets) {
			installed = append(installed, one)
		}
	}
	if len(installed) != len(p.Targets) {
		return out, nativeEngineInstallError("observation", "acquired member count differs from selected roles")
	}
	// Archive results follow the selected member order. Check the
	// original member name as well, never bind by a guessed basename.
	var selections []localEngineSelection
	var plans []deployment.NativeUnitPlan
	var templates [][]byte
	for i, t := range p.Targets {
		a := installed[i]
		if !a.Published || !a.Durable {
			return out, nativeEngineInstallError("observation", "selected executable publication is not durable")
		}
		if out.Archive != nil && out.Archive.Members[i].Name != t.Member {
			return out, nativeEngineInstallError("conflict", "archive member receipt differs from selected role")
		}
		if err = engine.VerifyExecutable(ctx, a.Path, a.Identity.SHA256); err != nil {
			return out, diagnostic.Wrap("deployment.engine_artifact", err)
		}
		profile := profiles[i]
		data, e := units.NativeEngineTemplate(t.Component, a.Path, profile.Root, profile.EngineUID, profile.EngineGID)
		if e != nil {
			return out, e
		}
		identity, e := artifact.Hash(ctx, bytes.NewReader(data))
		if e != nil {
			return out, e
		}
		s := engine.NativeArtifactSelection{Binary: a.Path, Digest: a.Identity.SHA256, Template: t.Template, TemplateDigest: identity.SHA256}
		selections = append(selections, localEngineSelection{Component: t.Component, Selection: s, InitialProfile: t.InitialProfile})
		plans = append(plans, deployment.NativeUnitPlan{Fragment: deployment.UnitFragment{Path: t.Template, Identity: identity}, Systemctl: profile.Systemctl})
		templates = append(templates, data)
		out.Targets = append(out.Targets, localEngineInstallReceipt{Component: t.Component, Selection: s})
	}
	raw, err = readSource()
	if err != nil {
		return out, err
	}
	next, mode, _, err := renderEngineConfiguration(raw, selections)
	if err != nil {
		return out, err
	}
	if _, err = validateConfigurationPreparation(deployment.AgentRole, mode, next, p.Directory); err != nil {
		return out, err
	}
	// Preflight all selected fragment admissions before publishing any
	// template. The ordinary installer rechecks each under its own lock.
	for i, u := range plans {
		status, _, e := store.InspectSystemdUnitInstallation(ctx, u, templates[i], false)
		out.Targets[i].Unit = &status
		if e != nil {
			return out, e
		}
	}
	for i, u := range plans {
		if _, err = readSource(); err != nil {
			return out, err
		}
		status, e := store.InstallSystemdUnit(ctx, u, templates[i], false)
		out.Targets[i].Unit = &status
		if e != nil {
			return out, e
		}
	}
	// Ordinary preparation rechecks source and all installed artifacts.
	r, e := prepareLocalEngineConfiguration(ctx, localEngineConfigurationPlan{Source: p.Source, ExpectedConfiguration: p.ExpectedConfiguration, Directory: p.Directory, Selections: selections})
	out.Configuration = &r
	return out, e
}
