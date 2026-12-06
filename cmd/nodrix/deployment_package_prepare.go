package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The local administrator explicitly selects the native packages or
// independently verified archives. No inferred package installation from
// a missing certificate, account, database or optional provider failure.
type localNativePackageArchive struct {
	Path     string            `json:"path"`
	Identity artifact.Identity `json:"identity"`
}
type localNativePackagePlan struct {
	Role            deployment.Role             `json:"role"`
	Config          string                      `json:"config"`
	Component       string                      `json:"component"`
	Packages        []string                    `json:"packages,omitempty"`
	Archives        []localNativePackageArchive `json:"archives,omitempty"`
	ExpectedPreview string                      `json:"expected_preview,omitempty"`
}
type nativePackageEffect struct {
	Action   string `json:"action"`
	Package  string `json:"package"`
	Previous string `json:"previous,omitempty"`
	Selected string `json:"selected,omitempty"`
}
type nativePackagePreview struct {
	Role             deployment.Role             `json:"role"`
	Config           string                      `json:"config"`
	ResolvedPackages []string                    `json:"resolved_packages,omitempty"`
	State            string                      `json:"state"`
	Configuration    artifact.Identity           `json:"configuration"`
	UID              uint32                      `json:"uid"`
	GID              uint32                      `json:"gid"`
	Component        installationComponent       `json:"component"`
	Alternative      *installationComponent      `json:"alternative,omitempty"`
	Manager          string                      `json:"manager,omitempty"`
	Packages         []string                    `json:"packages,omitempty"`
	Archives         []localNativePackageArchive `json:"archives,omitempty"`
	Effects          []nativePackageEffect       `json:"effects,omitempty"`
	SimulationSHA256 string                      `json:"simulation_sha256,omitempty"`
	PreviewSHA256    string                      `json:"preview_sha256,omitempty"`
}
type nativePackageApplyResult struct {
	State       string                    `json:"state"`
	Preview     nativePackagePreview      `json:"preview"`
	Observation *installationComponent    `json:"observation,omitempty"`
	Failure     *installationProbeFailure `json:"failure,omitempty"`
}

func packageSelectionError(class, detail string) error {
	return diagnostic.Known("deployment.native_package", class, errors.New(detail))
}

// These are native exact package identifiers, not apt pattern/regex,
// option, release-selector or arbitrary executable syntax.
func aptVersion(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(".+:~-", c))
	})
}
func aptExactName(s string) bool {
	name, arch, qualified := strings.Cut(s, ":")
	if name == "" || !(name[0] >= 'a' && name[0] <= 'z' || name[0] >= '0' && name[0] <= '9') || strings.ContainsFunc(name, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune(".+-", c))
	}) {
		return false
	}
	if !qualified {
		return true
	}
	return arch != "" && !strings.ContainsFunc(arch, func(c rune) bool { return !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') })
}
func aptExactSpec(s string) bool {
	name, version, hasVersion := strings.Cut(s, "=")
	return aptExactName(name) && (!hasVersion || aptVersion(version))
}
func nativeArchiveArgs(ctx context.Context, archives []localNativePackageArchive) ([]string, error) {
	args := []string{}
	for _, a := range archives {
		if !filepath.IsAbs(a.Path) || filepath.Clean(a.Path) != a.Path || filepath.Ext(a.Path) != ".deb" || a.Identity.Bytes <= 0 || !protocol.ValidDigest(a.Identity.SHA256) {
			return nil, packageSelectionError("validation", "select an absolute native .deb archive and independently accepted byte identity")
		}
		// Never pass an untrusted user-writable parent or mutable symlink
		// as a privileged package source. Reobserve exact selected bytes
		// before invoking the native manager.
		if err := deployment.TrustedInstallDirectory(filepath.Dir(a.Path)); err != nil {
			return nil, err
		}
		f, err := openConfig(a.Path)
		if err != nil {
			return nil, diagnostic.Wrap("deployment.native_package_archive", err)
		}
		id, e := artifact.Hash(ctx, f)
		e = errors.Join(e, f.Close())
		if e != nil {
			return nil, e
		}
		if id != a.Identity {
			return nil, packageSelectionError("integrity", "selected native archive differs from accepted bytes")
		}
		args = append(args, a.Path)
	}
	return args, nil
}

// Resolve the exact native catalog name/version before apt-get sees a
// selection. This avoids APT's fallback expression/pattern interpretation
// for an unresolved name, and pins the candidate before preview/apply.
func resolveNativePackage(ctx context.Context, cache, selection string) (string, error) {
	if !aptExactSpec(selection) {
		return "", packageSelectionError("validation", "select exact native package name with optional architecture/version")
	}
	name, wantVersion, _ := strings.Cut(selection, "=")
	base, wantArch, qualified := strings.Cut(name, ":")
	cmd := exec.CommandContext(ctx, cache, "show", "--no-all-versions", "--", selection)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	raw, err := cmd.Output()
	if err != nil {
		return "", diagnostic.WithDetail("deployment.native_package_metadata", diagnostic.Describe(err).Class, "exact native package metadata unavailable", err)
	}
	var matches []string
	for paragraph := range strings.SplitSeq(string(raw), "\n\n") {
		var pkg, version, arch string
		for line := range strings.SplitSeq(paragraph, "\n") {
			field, value, ok := strings.Cut(line, ": ")
			if !ok {
				continue
			}
			switch field {
			case "Package":
				pkg = value
			case "Version":
				version = value
			case "Architecture":
				arch = value
			}
		}
		if pkg != base || !aptVersion(version) || arch == "" || wantVersion != "" && wantVersion != version || qualified && wantArch != "native" && wantArch != arch && arch != "all" {
			continue
		}
		exact := name + "=" + version
		if !slices.Contains(matches, exact) {
			matches = append(matches, exact)
		}
	}
	if len(matches) != 1 {
		return "", packageSelectionError("observation", "no unambiguous exact native package version; select a concrete available package/provider")
	}
	return matches[0], nil
}
func nativePackageArguments(ctx context.Context, p localNativePackagePlan) ([]string, []string, error) {
	if len(p.Packages)+len(p.Archives) == 0 {
		return nil, nil, packageSelectionError("validation", "select exact package names or accepted local archives")
	}
	resolved := []string{}
	if len(p.Packages) > 0 {
		cache, err := exec.LookPath("apt-cache")
		if err != nil {
			return nil, nil, diagnostic.Wrap("deployment.native_package_metadata", err)
		}
		for _, s := range p.Packages {
			exact, err := resolveNativePackage(ctx, cache, s)
			if err != nil {
				return nil, nil, err
			}
			resolved = append(resolved, exact)
		}
	}
	archives, err := nativeArchiveArgs(ctx, p.Archives)
	if err != nil {
		return nil, nil, err
	}
	return resolved, append(slices.Clone(resolved), archives...), nil
}

// Reuse application observations, plus the existing systemd/busctl
// selections for this local installer. No account/elevation inference.
func observeNativePackageRequirements(ctx context.Context, role deployment.Role, configPath string) (artifact.Identity, []installationComponent, error) {
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	_, id, err := deployment.ReadApplicationConfiguration(ctx, configPath, uid)
	if err != nil {
		return id, nil, err
	}
	observed, err := inspectInstallationApplication(ctx, installationProbeRequest{Role: role, Config: configPath, Configuration: id, UID: uid, GID: gid})
	if err != nil {
		return id, nil, err
	}
	for _, c := range observed.Checks {
		if c.Name == "configuration" && c.State != "observed" {
			return id, nil, packageSelectionError("configuration", "review selected application configuration")
		}
	}
	manager := installationComponents{}
	manager.executable("systemctl", "", "systemctl")
	manager.executable("busctl", "", "busctl")
	manager.observeNativePackages(ctx)
	return id, append(observed.Checks, manager.Checks...), ctx.Err()
}
func selectedNativePackageRequirement(checks []installationComponent, name string) (installationComponent, error) {
	for _, c := range checks {
		if c.Name == name && c.ExecutableLookup != "" {
			return c, nil
		}
	}
	return installationComponent{}, packageSelectionError("validation", "select a configured executable prerequisite, not a credential or other resource")
}

// APT's native simulation reports Inst/Conf/Remv/Purg. Preserve the
// complete stdout identity for freshness and extract only the native
// effect fields, not source URLs or arbitrary native diagnostic text.
func aptSimulationEffects(raw string) ([]nativePackageEffect, error) {
	out := []nativePackageEffect{}
	for line := range strings.SplitSeq(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] != "Inst" && f[0] != "Conf" && f[0] != "Remv" && f[0] != "Purg" {
			continue
		}
		if len(f) < 2 || !aptExactName(f[1]) {
			return nil, packageSelectionError("observation", "unrecognized native package effect; review native manager directly")
		}
		effect := nativePackageEffect{Action: f[0], Package: f[1]}
		for _, part := range f[2:] {
			if strings.HasPrefix(part, "[") && strings.HasSuffix(part, "]") && effect.Selected == "" && effect.Previous == "" {
				value := strings.TrimSuffix(strings.TrimPrefix(part, "["), "]")
				if aptVersion(value) {
					effect.Previous = value
				}
			} else if strings.HasPrefix(part, "(") && effect.Selected == "" {
				value := strings.TrimSuffix(strings.TrimPrefix(part, "("), ")")
				if aptVersion(value) {
					effect.Selected = value
				}
			}
		}
		if (effect.Action == "Inst" || effect.Action == "Conf") && effect.Selected == "" {
			return nil, packageSelectionError("observation", "native selected package version unavailable")
		}
		out = append(out, effect)
	}
	return out, nil
}
func nativeAPTSimulation(ctx context.Context, manager string, args []string) ([]nativePackageEffect, string, error) {
	argv := append([]string{"--simulate", "install", "--"}, args...)
	cmd := exec.CommandContext(ctx, manager, argv...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	raw, err := cmd.Output()
	if err != nil {
		return nil, "", diagnostic.WithDetail("deployment.native_package_simulate", diagnostic.Describe(err).Class, "native package simulation did not complete; inspect selected packages and native repository/manager state", err)
	}
	effects, err := aptSimulationEffects(string(raw))
	if err != nil {
		return nil, "", err
	}
	return effects, protocol.Digest(raw), nil
}
func finishNativePackagePreview(v nativePackagePreview) (nativePackagePreview, error) {
	v.PreviewSHA256 = ""
	raw, err := json.Marshal(v)
	if err != nil {
		return v, err
	}
	v.PreviewSHA256 = protocol.Digest(raw)
	return v, nil
}
func previewNativePackage(ctx context.Context, p localNativePackagePlan) (nativePackagePreview, error) {
	v := nativePackagePreview{Role: p.Role, Config: p.Config, State: "not_observed", UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}
	id, checks, err := observeNativePackageRequirements(ctx, p.Role, p.Config)
	v.Configuration = id
	if err != nil {
		return v, err
	}
	v.Component, err = selectedNativePackageRequirement(checks, p.Component)
	if err != nil {
		return v, err
	}
	if v.Component.State == "observed" || v.Component.State == "present" {
		v.State = "reuse_candidate"
		return finishNativePackagePreview(v)
	}
	if v.Component.State != "missing" {
		v.State = "observation_unknown"
		return finishNativePackagePreview(v)
	}
	// If a configured absolute path is absent, an independently installed
	// executable may already be usable. Report the candidate before
	// acquiring anything. The operator can reselect its actual path.
	if filepath.IsAbs(v.Component.ExecutableLookup) {
		alternative := installationComponents{}
		alternative.executable(p.Component, "", filepath.Base(v.Component.ExecutableLookup))
		if found := alternative.Checks[0]; found.State == "present" && found.Path != v.Component.ExecutableLookup {
			alternative.observeNativePackages(ctx)
			v.Alternative = &alternative.Checks[0]
			if len(p.Packages)+len(p.Archives) == 0 {
				v.State = "alternate_reuse_candidate"
				return finishNativePackagePreview(v)
			}
		}
	}
	v.State = "missing_selected_executable"
	if len(p.Packages)+len(p.Archives) == 0 {
		return finishNativePackagePreview(v)
	}
	manager, err := exec.LookPath("apt-get")
	if err != nil {
		v.State = "native_manager_unavailable"
		return finishNativePackagePreview(v)
	}
	resolved, args, err := nativePackageArguments(ctx, p)
	if err != nil {
		return v, err
	}
	v.ResolvedPackages = resolved
	v.Manager = manager
	v.Packages = p.Packages
	v.Archives = p.Archives
	v.Effects, v.SimulationSHA256, err = nativeAPTSimulation(ctx, manager, args)
	if err != nil {
		return v, err
	}
	if len(v.Effects) == 0 {
		v.State = "no_package_changes"
	} else {
		v.State = "native_effects_previewed"
	}
	return finishNativePackagePreview(v)
}

// The native package manager remains responsible for downloads, repository
// verification, locks, dependencies, scripts and interactive confirmation.
// No -y, sudo, package source rewrites or automatic retry. The fresh
// simulation is advisory (APT recomputes under its own transaction lock).
func applyNativePackage(ctx context.Context, p localNativePackagePlan, in io.Reader, nativeOut io.Writer) (out nativePackageApplyResult, err error) {
	out.State = "not_started"
	preview, err := previewNativePackage(ctx, p)
	out.Preview = preview
	if err != nil {
		return out, err
	}
	if !protocol.ValidDigest(p.ExpectedPreview) || p.ExpectedPreview != preview.PreviewSHA256 {
		return out, packageSelectionError("conflict", "native prerequisite preview changed; review current selection")
	}
	if preview.State != "native_effects_previewed" {
		out.State = preview.State
		return out, nil
	}
	archives, err := nativeArchiveArgs(ctx, p.Archives)
	if err != nil {
		return out, err
	}
	args := append(slices.Clone(preview.ResolvedPackages), archives...)
	if err := ctx.Err(); err != nil {
		return out, err
	}
	// Do not forcibly kill a native package transaction on parent context
	// cancellation; the operator and native manager own interruption.
	argv := append([]string{"-o", "APT::Get::Assume-Yes=false", "install", "--"}, args...)
	cmd := exec.Command(preview.Manager, argv...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, nativeOut, nativeOut
	if err = cmd.Start(); err != nil {
		return out, diagnostic.Wrap("deployment.native_package_start", err)
	}
	out.State = "native_outcome_unconfirmed"
	runErr := cmd.Wait()
	if runErr == nil {
		out.State = "native_completed"
	}
	id, checks, readErr := observeNativePackageRequirements(ctx, p.Role, p.Config)
	if readErr == nil && id != preview.Configuration {
		readErr = packageSelectionError("conflict", "configuration changed during native package operation; reconcile selected configuration")
	}
	if readErr == nil {
		var c installationComponent
		c, readErr = selectedNativePackageRequirement(checks, p.Component)
		if readErr == nil {
			out.Observation = &c
		}
	}
	if runErr != nil {
		failure := describeInstallationProbeFailure(runErr)
		out.Failure = &failure
		return out, diagnostic.WithDetail("deployment.native_package_apply", "outcome_unknown", "native package manager did not report successful completion; reconcile current package and component state before retrying", runErr)
	}
	if readErr != nil {
		out.State = "native_completed_component_unconfirmed"
		return out, diagnostic.Wrap("deployment.native_package_readback", readErr)
	}
	if out.Observation.State != "present" && out.Observation.State != "observed" {
		out.State = "native_completed_component_unconfirmed"
	}
	return out, nil
}
