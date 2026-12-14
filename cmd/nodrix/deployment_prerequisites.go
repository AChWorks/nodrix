package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/user"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// These are observations for the existing private local installation plan,
// never prerequisites that disable otherwise valid local/optional features.
// "present" means discovered, not qualified for the eventual service user.
type installationComponent struct {
	ExecutableLookup string                    `json:"executable_lookup,omitempty"`
	Name             string                    `json:"name"`
	State            string                    `json:"state"`
	Path             string                    `json:"path,omitempty"`
	Action           string                    `json:"action"`
	Reason           string                    `json:"reason,omitempty"`
	SQLState         string                    `json:"sql_state,omitempty"`
	Version          string                    `json:"version,omitempty"`
	Package          *nativePackageObservation `json:"native_package,omitempty"`
}

type installationComponents struct {
	Checks      []installationComponent `json:"checks"`
	executables []int
}

type installationPrerequisites struct {
	installationComponents
	Configuration  artifact.Identity                     `json:"configuration_identity,omitzero"`
	UID            uint32                                `json:"uid"`
	GID            uint32                                `json:"gid"`
	ObservedUID    uint32                                `json:"observed_uid"`
	ObservedGID    uint32                                `json:"observed_gid"`
	Application    *installationApplicationPrerequisites `json:"application,omitempty"`
	AccountFailure *installationProbeFailure             `json:"account_failure,omitempty"`
}

// A separately observed service account is not a claim to reproduce the
// effective systemd sandbox, service environment or running process.
type installationApplicationPrerequisites struct {
	installationComponents
	Configuration artifact.Identity                `json:"configuration_identity"`
	UID           uint32                           `json:"uid"`
	GID           uint32                           `json:"gid"`
	Database      *controller.InstallationDatabase `json:"database,omitempty"`
	Adapters      []engine.AdapterCapability       `json:"configured_adapters,omitempty"`
	Registration  *protocol.NodeRegistration       `json:"registration,omitempty"`
	Failure       *installationProbeFailure        `json:"failure,omitempty"`
}

type installationProbeRequest struct {
	Role                  deployment.Role
	Config                string
	Configuration         artifact.Identity
	UID, GID              uint32
	PGDump                string
	Enrollment            bool
	RegistrationExpiresAt string
	RegistrationEpoch     string
}

func component(name, state, path, reason string) installationComponent {
	action := "review"
	switch state {
	case "present", "observed":
		action = "reuse_candidate"
	case "missing":
		action = "locate_or_prepare_selected_component"
	case "not_applicable":
		action = "none"
	case "not_initialized":
		action = "initialize_via_selected_application"
	}
	return installationComponent{Name: name, State: state, Path: path, Action: action, Reason: reason}
}

func componentError(name, path string, err error) installationComponent {
	var unknownUser user.UnknownUserIdError
	var unknownGroup user.UnknownGroupIdError
	switch {
	case errors.Is(err, os.ErrNotExist), errors.Is(err, exec.ErrNotFound), errors.As(err, &unknownUser), errors.As(err, &unknownGroup):
		return component(name, "missing", path, "not_found_at_selected_location")
	case errors.Is(err, os.ErrPermission):
		return component(name, "unknown", path, "permission_denied")
	default:
		// Neither connection strings nor raw native output belong in
		// the installation report. Use the existing diagnostic class.
		return component(name, "unknown", path, diagnostic.Describe(err).Class)
	}
}

func (r *installationComponents) account(prefix string, uid, gid uint32) {
	if _, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err != nil {
		r.Checks = append(r.Checks, componentError(prefix+"_user", "", err))
	} else {
		r.Checks = append(r.Checks, component(prefix+"_user", "present", "", ""))
	}
	if _, err := user.LookupGroupId(strconv.FormatUint(uint64(gid), 10)); err != nil {
		r.Checks = append(r.Checks, componentError(prefix+"_group", "", err))
	} else {
		r.Checks = append(r.Checks, component(prefix+"_group", "present", "", ""))
	}
}

func (r *installationComponents) executable(name, selected, fallback string) {
	path := selected
	if path == "" {
		path = fallback
	}
	if path == "" {
		r.Checks = append(r.Checks, component(name, "unknown", "", "no_selected_path"))
		return
	}
	actual, err := exec.LookPath(path)
	if err != nil {
		r.Checks = append(r.Checks, componentError(name, path, err))
	} else {
		r.executables = append(r.executables, len(r.Checks))
		r.Checks = append(r.Checks, component(name, "present", actual, "executable_discovered"))
	}
	r.Checks[len(r.Checks)-1].ExecutableLookup = path
}

// Observe the actual selected native PostgreSQL client's version, including
// wrapper availability. Its presence or version string alone is not proof
// that a native backup/restore can be performed against a particular server.
func (r *installationComponents) postgresClient(ctx context.Context, name, selected string) {
	r.executable(name, selected, name)
	check := &r.Checks[len(r.Checks)-1]
	if check.State != "present" {
		return
	}
	lookup := check.ExecutableLookup
	defer func() { check.ExecutableLookup = lookup }()
	raw, err := exec.CommandContext(ctx, check.Path, "--version").Output()
	if err != nil {
		*check = component(name, "unknown", check.Path, diagnostic.Describe(err).Class)
		return
	}
	prefix := name + " (PostgreSQL) "
	rest, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), prefix)
	fields := strings.Fields(rest)
	if !ok || len(fields) == 0 || fields[0][0] < '0' || fields[0][0] > '9' ||
		strings.ContainsFunc(fields[0], func(c rune) bool {
			return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c == '.')
		}) {
		*check = component(name, "unknown", check.Path, "unrecognized_native_version_response")
		return
	}
	*check = component(name, "observed", check.Path, "native_client_version_observed")
	check.Version = fields[0]
}

func (r *installationComponents) file(name, path string) {
	if path == "" {
		r.Checks = append(r.Checks, component(name, "unknown", "", "no_selected_path"))
		return
	}
	st, err := os.Stat(path)
	if err != nil {
		r.Checks = append(r.Checks, componentError(name, path, err))
	} else if !st.Mode().IsRegular() {
		r.Checks = append(r.Checks, component(name, "unknown", path, "not_regular"))
	} else {
		r.Checks = append(r.Checks, component(name, "present", path, "file_discovered"))
	}
}

func (r *installationComponents) service(prefix string, c *nativeServiceConfig) {
	if c == nil {
		return
	}
	r.executable(prefix+"_binary", c.Binary, "")
	r.executable(prefix+"_systemctl", c.Systemctl, "")
	r.executable(prefix+"_busctl", c.Busctl, "busctl")
	r.executable(prefix+"_ss", c.SS, "")
	r.file(prefix+"_template", c.Template)
	if c.EngineUID > 0 && c.EngineGID > 0 {
		r.account(prefix, uint32(c.EngineUID), uint32(c.EngineGID))
	} else {
		r.Checks = append(r.Checks, component(prefix+"_account", "unknown", "", "existing_native_unprivileged_account_not_selected"))
	}
	keys := make([]string, 0, len(c.Instances))
	for k := range c.Instances {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := c.Instances[k]
		r.executable(prefix+"_instance_"+k+"_binary", v.Binary, "")
		r.file(prefix+"_instance_"+k+"_template", v.Template)
	}
	// Migration choices use the existing opaque selection identity and
	// remain optional. Observe configured artifacts, not a running instance.
	seen := make(map[string]bool)
	invalid := false
	for _, v := range c.MigrationTargets {
		id := v.ID()
		if id == "" {
			invalid = true
			continue
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		name := prefix + "_migration_" + id
		r.executable(name+"_binary", v.Binary, "")
		r.file(name+"_template", v.Template)
	}
	if invalid {
		r.Checks = append(r.Checks, component(prefix+"_migration_selection", "unknown", "", "invalid_native_artifact_selection"))
	}
}

func (r *installationComponents) journal(path string) {
	r.file("journal", path)
	check := &r.Checks[len(r.Checks)-1]
	if check.State == "missing" {
		*check = component("journal", "not_initialized", path, "first_activation_can_initialize_selected_journal")
	}
}

func (r *installationComponents) tls(c tlsFiles, server bool) {
	first := len(r.Checks)
	r.file("certificate", c.Cert)
	r.file("private_key", c.Key)
	r.file("ca", c.CA)
	for i := first; i < len(r.Checks); i++ {
		if r.Checks[i].State != "present" {
			r.Checks = append(r.Checks, component("tls_material", "unknown", "", "selected_regular_inputs_not_observed"))
			return
		}
	}
	if _, err := loadTLS(c, server); err != nil {
		r.Checks = append(r.Checks, component("tls_material", "unknown", "", diagnostic.Describe(err).Class))
	} else {
		r.Checks = append(r.Checks, component("tls_material", "observed", "", "selected_pair_and_ca_loaded"))
	}
}

// The optional delegated machine listener has its own TLS pair, not the
// Agent mTLS trust root. Observe only an enabled selection and never bind.
func (r *installationComponents) remoteAccess(c *remoteAccessConfig) {
	if c == nil || !c.Enabled {
		return
	}
	first := len(r.Checks)
	r.file("remote_access_certificate", c.Cert)
	r.file("remote_access_private_key", c.Key)
	for i := first; i < len(r.Checks); i++ {
		if r.Checks[i].State != "present" {
			r.Checks = append(r.Checks, component("remote_access_tls_material", "unknown", "", "selected_regular_inputs_not_observed"))
			return
		}
	}
	if _, err := loadRemoteAccessTLS(*c); err != nil {
		r.Checks = append(r.Checks, component("remote_access_tls_material", "unknown", "", diagnostic.Describe(err).Class))
	} else {
		r.Checks = append(r.Checks, component("remote_access_tls_material", "observed", "", "selected_pair_loaded"))
	}
}

func inspectInstallationPrerequisites(ctx context.Context, p localDeploymentPlan) installationPrerequisites {
	b := p.Binding
	r := installationPrerequisites{UID: b.UID, GID: b.GID, ObservedUID: uint32(os.Geteuid()), ObservedGID: uint32(os.Getegid()), installationComponents: installationComponents{Checks: []installationComponent{}}}
	r.account("service", b.UID, b.GID)
	r.executable("systemctl", b.Systemctl, "systemctl")
	r.executable("busctl", b.Busctl, "busctl")
	r.observeNativePackages(ctx)
	_, id, err := deployment.ReadApplicationConfiguration(ctx, b.Config, b.UID)
	if err != nil {
		r.Checks = append(r.Checks, componentError("configuration", b.Config, err))
		return r
	}
	r.Configuration = id
	req := installationProbeRequest{Role: b.Role, Config: b.Config, Configuration: id, UID: b.UID, GID: b.GID, PGDump: p.Preparation.PGDump}
	observed, err := observeSelectedApplication(ctx, req)
	if err != nil {
		failure := describeInstallationProbeFailure(err)
		r.AccountFailure = &failure
		reason := failure.Class
		if failure.Kind != "" {
			reason = failure.Kind
		}
		r.Checks = append(r.Checks, component("service_context", "unknown", "", reason))
		return r
	}
	r.Application = &observed
	r.Checks = append(r.Checks, component("service_context", "observed", "", "selected_account_not_systemd_sandbox"))
	return r
}

// Both local observations reuse the same selected-account binding and
// configuration identity check. No fallback as another user.
func observeSelectedApplication(ctx context.Context, req installationProbeRequest) (installationApplicationPrerequisites, error) {
	if req.UID == uint32(os.Geteuid()) && req.GID == uint32(os.Getegid()) {
		return inspectInstallationApplication(ctx, req)
	}
	// The child receives no credentials and reads its selected config
	// itself. This is not a claim to reproduce the systemd sandbox.
	return inspectInstallationAsAccount(ctx, req)
}

func inspectInstallationAsAccount(ctx context.Context, req installationProbeRequest) (out installationApplicationPrerequisites, err error) {
	raw, err := json.Marshal(req)
	if err != nil {
		return out, err
	}
	// Same binary, fixed read-only action. Linux /proc/self/exe binds
	// the running executable, not a replaceable path from argv. A
	// root-owned private bootstrap file cannot be executed by the
	// selected nonroot account. Only the dedicated root child may start
	// as the existing caller and drop to the selected account BEFORE
	// touching its configuration. Reuse the native account environment.
	action := "-prerequisite-probe"
	if os.Geteuid() == 0 {
		action = "-prerequisite-probe-as-account"
	}
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "deployment-local", action)
	cmd.Stdin = bytes.NewReader(raw)
	if err = deployment.BindApplicationCommandAccount(cmd, req.UID, req.GID); err != nil {
		return out, err
	}
	if action == "-prerequisite-probe-as-account" {
		// The child performs the same selected-account transition after
		// exec, with no configuration read in the privileged context.
		cmd.SysProcAttr = nil
	}
	raw, err = cmd.Output()
	return decodeInstallationProbeResult(ctx, req, raw, err)
}

// Private same-binary read-only helper, not an independent installer or
// effect executor. The ordinary entry still requires the selected account.
func runInstallationPrerequisiteProbe(ctx context.Context, in io.Reader, out io.Writer) error {
	var req installationProbeRequest
	if err := decodeConfig(in, &req); err != nil {
		return err
	}
	return emitInstallationPrerequisiteProbe(ctx, req, out)
}

// A dedicated local root child can run from the exact private executable
// without granting another user access to the stage. It may only drop to
// an existing selected OS account, never gain authority or run a command.
func runInstallationAccountPrerequisiteProbe(ctx context.Context, in io.Reader, out io.Writer) error {
	if os.Geteuid() != 0 {
		return diagnostic.Wrap("deployment.install_account_observation", os.ErrPermission)
	}
	var req installationProbeRequest
	if err := decodeConfig(in, &req); err != nil {
		return err
	}
	if err := deployment.EnterApplicationProbeAccount(req.UID, req.GID); err != nil {
		return err
	}
	return emitInstallationPrerequisiteProbe(ctx, req, out)
}

func emitInstallationPrerequisiteProbe(ctx context.Context, req installationProbeRequest, out io.Writer) error {
	v, err := inspectInstallationApplication(ctx, req)
	if err != nil {
		// Preserve the private child's causal stage/class, not its raw
		// stderr or configuration/credential material. The process still
		// exits unsuccessfully. No partial registration is emitted.
		v.Registration = nil
		failure := describeInstallationProbeFailure(err)
		v.Failure = &failure
		return errors.Join(err, emitRecovery(out, v))
	}
	return emitRecovery(out, v)
}

func inspectInstallationApplication(ctx context.Context, req installationProbeRequest) (r installationApplicationPrerequisites, err error) {
	r = installationApplicationPrerequisites{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), installationComponents: installationComponents{Checks: []installationComponent{}}}
	defer r.observeNativePackages(ctx)
	if r.UID != req.UID || r.GID != req.GID {
		return r, lifecycleArgument("prerequisite observation requires selected service account")
	}
	raw, id, err := deployment.ReadApplicationConfiguration(ctx, req.Config, req.UID)
	if err != nil {
		return r, err
	}
	if id != req.Configuration {
		return r, lifecycleArgument("selected configuration changed during prerequisite observation")
	}
	r.Configuration = id
	if req.Enrollment {
		if req.Role != deployment.AgentRole {
			return r, lifecycleArgument("select one Agent configuration for ordinary enrollment")
		}
		registration, err := prepareAgentRegistration(raw, req.RegistrationExpiresAt, req.RegistrationEpoch)
		if err != nil {
			return r, err
		}
		r.Registration = &registration
		return r, ctx.Err()
	}
	switch req.Role {
	case deployment.ControllerRole:
		c, err := decodeControllerRuntimeConfig(raw)
		if err != nil {
			r.Checks = append(r.Checks, componentError("configuration", req.Config, err))
			return r, nil
		}
		r.Checks = append(r.Checks, component("configuration", "observed", req.Config, "decoded"))
		r.tls(c.TLS, true)
		r.remoteAccess(c.RemoteAccess)
		// Reuse the selected application's request budget, not a new
		// installation timeout or an assumed native server version.
		// Observe each independent recovery client using the same
		// existing configured budget; client absence does not block a
		// selected database connection or the application.
		for _, tool := range []struct{ name, path string }{{"pg_dump", req.PGDump}, {"pg_restore", ""}} {
			clientCtx, cancelClient := context.WithTimeout(ctx, time.Duration(c.RequestTimeout))
			r.postgresClient(clientCtx, tool.name, tool.path)
			cancelClient()
		}
		probe, cancel := context.WithTimeout(ctx, time.Duration(c.RequestTimeout))
		defer cancel()
		db, err := controller.ObserveInstallationDatabase(probe, c.DSN, c.Epoch)
		if err != nil {
			d := diagnostic.Describe(err)
			check := component("postgresql", "unknown", "", d.Class)
			check.SQLState = d.SQLState
			r.Checks = append(r.Checks, check)
		} else {
			r.Database = &db
			state := "unknown"
			if db.State == "matching_identity" || db.State == "no_non_system_relations_observed" {
				state = "observed"
			}
			check := component("postgresql", state, "", db.State)
			if db.State == "no_non_system_relations_observed" {
				check.Action = "review_then_initialize_via_selected_application"
			}
			r.Checks = append(r.Checks, check)
		}
	case deployment.AgentRole:
		var c agentConfig
		if err := decodeConfig(bytes.NewReader(raw), &c); err != nil {
			r.Checks = append(r.Checks, componentError("configuration", req.Config, err))
			return r, nil
		}
		r.Checks = append(r.Checks, component("configuration", "observed", req.Config, "decoded"))
		// Retained managed profile selection is local configuration, not
		// journal state or an instruction to prepare an engine. Observe
		// the same effective configuration used by Agent restart/restore.
		var registry engine.Registry
		var registryErr error
		if c.ManagedEngineProvisioning {
			m := managedEngineFromVerifiedConfig(req.Config, c, raw)
			effective, selected, e := m.registry()
			registry, registryErr = selected, e
			if registryErr == nil {
				c = effective
			}
		} else {
			registry, registryErr = agentRegistry(c)
		}
		// The journal is intentionally not opened: even a SQLite read
		// can need WAL/shm activity. Absence is valid for first install.
		r.journal(c.Journal)
		if c.ControllerURL != "" {
			r.tls(c.TLS, false)
			// The join file is only needed when enrollment has not yet
			// completed; do not infer re-enrollment or a missing package.
			r.file("join_file", c.JoinFile)
			if v := &r.Checks[len(r.Checks)-1]; v.State == "missing" {
				*v = component("join_file", "unknown", c.JoinFile, "needed_only_for_pending_enrollment")
			}
		}
		if c.STL != nil {
			r.executable("stl_binary", c.STL.Binary, "")
			r.executable("stl_ip", c.STL.IP, "")
		}
		if c.LogicalAddressIP != "" {
			r.executable("address_ip", c.LogicalAddressIP, "")
		}
		if c.RouteBindings {
			ip := c.LogicalAddressIP
			if c.STL != nil && c.STL.IP != "" {
				ip = c.STL.IP
			}
			r.executable("route_ip", ip, "ip")
		}
		r.service("backhaul", c.Backhaul)
		if c.FRP != nil {
			r.service("frp_server", c.FRP.Server)
			r.service("frp_client", c.FRP.Client)
		}
		if c.PathWorkload != nil {
			r.executable("path_iperf3", c.PathWorkload.IPerf, "iperf3")
			r.executable("path_ss", c.PathWorkload.SS, "ss")
		}
		if registryErr != nil {
			r.Checks = append(r.Checks, componentError("configured_adapters", "", registryErr))
			return r, nil
		}
		if c.EffectTimeout <= 0 {
			r.Checks = append(r.Checks, component("configured_adapters", "unknown", "", "effect_budget_not_observed"))
			return r, nil
		}
		probe, cancel := context.WithTimeout(ctx, time.Duration(c.EffectTimeout))
		defer cancel()
		r.Adapters, err = registry.ObserveCapabilities(probe)
		for i := range r.Adapters {
			for j := range r.Adapters[i].Checks {
				r.Adapters[i].Checks[j].Detail = ""
			}
		}
		if err != nil {
			r.Checks = append(r.Checks, componentError("configured_adapters", "", err))
		} else {
			r.Checks = append(r.Checks, component("configured_adapters", "observed", "", "configured_only"))
		}
	default:
		return r, lifecycleArgument("select one application role")
	}
	return r, nil
}
