package deployment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

// ApplicationPreparation selects an existing application configuration and
// protected native backup storage. It is local trusted deployment input,
// not a remote command, new authorization mechanism or universal policy.
// Controller native client overrides use its existing recovery flags.
type ApplicationPreparation struct {
	BackupDirectory string `json:"backup_directory"`
	PGDump          string `json:"pg_dump,omitempty"`
	PGService       string `json:"pg_service,omitempty"`
	PGServiceFile   string `json:"pg_service_file,omitempty"`
	// Optional caller-selected overall local readiness observation budget.
	// Zero performs one bounded observation using the configured request budget.
	ReadinessTimeout time.Duration `json:"readiness_timeout,omitempty"`
}

type applicationConfig struct {
	Node           string `json:"node"`
	Epoch          string `json:"epoch"`
	Socket         string `json:"socket"`
	Journal        string `json:"journal"`
	RequestTimeout string `json:"request_timeout"`
	EffectTimeout  string `json:"effect_timeout"`
}

type applicationPreparation struct {
	store          VersionStore
	role           Role
	config         applicationConfig
	configPath     string
	configIdentity artifact.Identity
	selection      ApplicationPreparation
	uid, gid       uint32
	requestTimeout time.Duration
}

func applicationError(stage, class, detail string) error {
	return diagnostic.Known("deployment.application_"+stage, class, errors.New(detail))
}

// The same trust boundary as the application config loader, but an
// independently selected daemon owner can differ from the local worker.
// ReadApplicationConfiguration observes exact protected application bytes for
// internal local consumers. Callers must keep the bytes private; only the
// identity and sanitized observations may appear in deployment output.
func ReadApplicationConfiguration(ctx context.Context, path string, uid uint32) ([]byte, artifact.Identity, error) {
	if !filepath.IsAbs(path) {
		return nil, artifact.Identity{}, applicationError("config", "validation", "select an absolute application configuration path")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, artifact.Identity{}, diagnostic.Wrap("deployment.application_config_open", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, artifact.Identity{}, err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || !ok || (owner.Uid != 0 && owner.Uid != uid) || st.Mode().Perm()&0022 != 0 {
		return nil, artifact.Identity{}, applicationError("config", "integrity", "selected application configuration is not a protected file owned by its daemon or root")
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, artifact.Identity{}, err
	}
	now, err := os.Lstat(path)
	if err != nil || !sameObservation(st, now) {
		return nil, artifact.Identity{}, applicationError("config", "conflict", "application configuration changed during observation")
	}
	id, err := artifact.Hash(ctx, bytes.NewReader(raw))
	if err != nil {
		return nil, artifact.Identity{}, err
	}
	return raw, id, nil
}

func readApplicationConfig(ctx context.Context, path string, uid uint32) (applicationConfig, artifact.Identity, error) {
	var c applicationConfig
	raw, id, err := ReadApplicationConfiguration(ctx, path, uid)
	if err != nil {
		return c, artifact.Identity{}, err
	}
	// Project only the fields this consumer needs; the selected native
	// target's actual strict config decoder remains authoritative.
	if err = json.Unmarshal(raw, &c); err != nil {
		return c, artifact.Identity{}, diagnostic.Wrap("deployment.application_config_decode", err)
	}
	if !protocol.ValidID(c.Epoch) || !filepath.IsAbs(c.Socket) {
		return c, artifact.Identity{}, applicationError("config", "validation", "selected application identity and local management socket required")
	}
	return c, id, nil
}

func (a applicationPreparation) checkConfigIdentity(ctx context.Context) error {
	_, id, err := readApplicationConfig(ctx, a.configPath, a.uid)
	if err != nil {
		return err
	}
	if id != a.configIdentity {
		return applicationError("config", "conflict", "selected application configuration changed; reconcile before activation")
	}
	return nil
}
func (a applicationPreparation) checkConfig(ctx context.Context, _ ActivationRequest, _ Observation) error {
	if err := a.checkConfigIdentity(ctx); err != nil {
		return err
	}
	return a.checkBackupDirectory()
}

func (a applicationPreparation) checkBackupDirectory() error {
	path := a.selection.BackupDirectory
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return applicationError("backup_directory", "validation", "select an absolute resolved backup directory")
	}
	// The service owner or root may own existing protected ancestors.
	// Sticky root-owned ancestors permit private disposable fixture dirs.
	for dir := path; ; dir = filepath.Dir(dir) {
		st, err := os.Lstat(dir)
		if err != nil {
			return diagnostic.Wrap("deployment.application_backup_directory", err)
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || !st.IsDir() || (owner.Uid != 0 && owner.Uid != a.uid && owner.Uid != uint32(os.Geteuid())) ||
			(st.Mode().Perm()&0022 != 0 && !(dir != path && owner.Uid == 0 && st.Mode()&os.ModeSticky != 0)) {
			return applicationError("backup_directory", "integrity", "selected backup directory has an untrusted entry or ancestor")
		}
		if dir == "/" {
			break
		}
	}
	return nil
}

// BindApplicationPreparation connects the existing native recovery
// implementation and authenticated local management endpoints to one
// explicitly admitted service runtime. For an Agent, choose Quiesce in the
// request for its existing stopped-writer SQLite backup. Controller backup
// uses the native exported snapshot without stopping the writer.
// The target binary itself performs the native recovery capture, so
// downgrade compatibility is evaluated by the actual selected reader,
// not an invented minimum software version or the worker's decoder.
func (s VersionStore) BindApplicationPreparation(ctx context.Context, runtime ActivationRuntime, selection ApplicationPreparation) (ActivationRuntime, error) {
	if runtime.Role != ControllerRole && runtime.Role != AgentRole {
		return ActivationRuntime{}, applicationError("binding", "validation", "select Controller or Agent runtime")
	}
	if selection.ReadinessTimeout < 0 {
		return ActivationRuntime{}, applicationError("binding", "validation", "invalid readiness observation budget")
	}
	c, id, err := readApplicationConfig(ctx, runtime.Config, runtime.UID)
	if err != nil {
		return ActivationRuntime{}, err
	}
	timeout, err := time.ParseDuration(c.RequestTimeout)
	if runtime.Role == AgentRole {
		if !protocol.ValidID(c.Node) || !filepath.IsAbs(c.Journal) {
			return ActivationRuntime{}, applicationError("binding", "validation", "selected Agent journal and identity required")
		}
		// Local-only Agents need no configured remote request timeout.
		timeout, err = time.ParseDuration(c.EffectTimeout)
	}
	if err != nil || timeout <= 0 {
		return ActivationRuntime{}, applicationError("binding", "validation", "selected application's existing local request budget unavailable")
	}
	runtime.ConfigurationIdentity = id
	a := applicationPreparation{store: s, role: runtime.Role, config: c, configPath: runtime.Config, configIdentity: id, selection: selection, uid: runtime.UID, gid: runtime.GID, requestTimeout: timeout}
	if selection.BackupDirectory != "" {
		if err = a.checkBackupDirectory(); err != nil {
			return ActivationRuntime{}, err
		}
	}
	// Include the exact config and selected local recovery profile without
	// retaining config bytes or credentials in the deployment record.
	raw, err := json.Marshal(struct {
		Role      Role
		Service   string
		Config    artifact.Identity
		Selection ApplicationPreparation
		UID, GID  uint32
	}{runtime.Role, runtime.Service, id, selection, runtime.UID, runtime.GID})
	if err != nil {
		return ActivationRuntime{}, err
	}
	binding := protocol.Digest(raw)
	// A selected same-version start/readiness operation needs no new
	// recovery capture. Bind its exact config to the service identity too.
	if selection.BackupDirectory == "" {
		runtime.Service = binding
	} else {
		runtime.Preparation = binding
	}
	prior := runtime.Preflight
	runtime.Preflight = func(ctx context.Context, p ActivationRequest, o Observation) error {
		if prior != nil {
			if err := prior(ctx, p, o); err != nil {
				return err
			}
		}
		if selection.BackupDirectory == "" {
			// This consumer performs a same-version start or first
			// activation only, not an unprepared change of existing state.
			if (p.Previous != (artifact.Identity{}) && p.Previous != p.Target) ||
				(o.Running != nil && o.Running.File.Identity != p.Target) {
				return applicationError("preflight", "validation", "selected version change needs its independently prepared recovery evidence")
			}
			return a.checkConfigIdentity(ctx)
		}
		if p.Role == AgentRole && !p.Quiesce {
			return applicationError("preflight", "validation", "native Agent snapshot requires its selected stopped writer")
		}
		return a.checkConfig(ctx, p, o)
	}
	if selection.BackupDirectory != "" {
		runtime.PrepareState = a.capture
		runtime.VerifyPreparedState = a.verifyPreparedState
	}
	runtime.Ready = a.ready
	return runtime, nil
}

// Use the already selected service account for native recovery, preserving
// ordinary local PostgreSQL peer authentication and SQLite ownership. No
// sudo, shell or package installation. The trusted caller selects the
// environment/profile and accessible backup storage; do not read live argv
// or environment to reconstruct secrets from another process.
func (a applicationPreparation) nativeRecovery(ctx context.Context, executable string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, executable, append([]string{"recovery"}, args...)...)
	if err := BindApplicationCommandAccount(cmd, a.uid, a.gid); err != nil {
		return nil, err
	}
	raw, err := cmd.Output()
	if err != nil {
		return nil, diagnostic.Wrap("deployment.application_target_recovery", err)
	}
	return raw, nil
}

// BindApplicationCommandAccount reuses the existing native recovery account
// selection for an explicitly selected local application command. It changes
// no OS account, permission or service, and cannot grant the caller privilege.
// Callers own the command's typed scope and must handle unavailable execution.
func BindApplicationCommandAccount(cmd *exec.Cmd, uid, gid uint32) error {
	if uint32(os.Geteuid()) != uid || uint32(os.Getegid()) != gid {
		account, credential, err := selectedApplicationAccount(uid, gid)
		if err != nil {
			return err
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: credential}
		// Reuse the existing selected-account environment; do not expose
		// the installer's other environment or home.
		cmd.Env = recoveryChildEnvironment(os.Environ(), account)
	}
	return nil
}

func selectedApplicationAccount(uid, gid uint32) (*user.User, *syscall.Credential, error) {
	account, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return nil, nil, diagnostic.Wrap("deployment.application_recovery_account", err)
	}
	groupIDs, err := account.GroupIds()
	if err != nil {
		return nil, nil, diagnostic.Wrap("deployment.application_recovery_groups", err)
	}
	groups := make([]uint32, 0, len(groupIDs))
	for _, g := range groupIDs {
		n, err := strconv.ParseUint(g, 10, 32)
		if err != nil {
			return nil, nil, diagnostic.Wrap("deployment.application_recovery_groups", err)
		}
		groups = append(groups, uint32(n))
	}
	return account, &syscall.Credential{Uid: uid, Gid: gid, Groups: groups}, nil
}

// EnterApplicationProbeAccount is only for the dedicated one-shot
// same-executable prerequisite child, not a long-lived process or a
// general command runner. A root-owned 0700 bootstrap executable cannot
// be exec'd after changing credentials in the fork. Start the exact
// running executable under the existing local root authority, then drop
// all real/effective/saved identities and select the existing account's
// supplementary groups BEFORE opening its configuration. Never widen
// stage permissions, publish an extra executable or elevate a caller.
// Use syscall's process-wide credential operations, not a per-thread raw
// syscall; Go may run the subsequent observation on any runtime thread.
func EnterApplicationProbeAccount(uid, gid uint32) error {
	if os.Geteuid() != 0 {
		return diagnostic.Wrap("deployment.application_probe_account", os.ErrPermission)
	}
	_, credential, err := selectedApplicationAccount(uid, gid)
	if err != nil {
		return err
	}
	groups := make([]int, 0, len(credential.Groups))
	for _, g := range credential.Groups {
		groups = append(groups, int(g))
	}
	if err = syscall.Setgroups(groups); err != nil {
		return diagnostic.Wrap("deployment.application_probe_groups", err)
	}
	if err = syscall.Setresgid(int(gid), int(gid), int(gid)); err != nil {
		return diagnostic.Wrap("deployment.application_probe_gid", err)
	}
	if err = syscall.Setresuid(int(uid), int(uid), int(uid)); err != nil {
		return diagnostic.Wrap("deployment.application_probe_uid", err)
	}
	if uint32(os.Getuid()) != uid || uint32(os.Geteuid()) != uid ||
		uint32(os.Getgid()) != gid || uint32(os.Getegid()) != gid {
		return applicationError("probe_account", "conflict", "selected process account not observed")
	}
	return nil
}

func (a applicationPreparation) capture(ctx context.Context, p ActivationRequest, o Observation) (StatePreparation, error) {
	if err := a.checkConfig(ctx, p, o); err != nil {
		return StatePreparation{}, err
	}
	if p.Role != a.role || (a.role == AgentRole && o.Running != nil) {
		return StatePreparation{}, applicationError("capture", "conflict", "selected native recovery source is not in its required capture state")
	}
	target, err := a.store.VerifiedExecutable(ctx, p.Target)
	if err != nil {
		return StatePreparation{}, err
	}
	// Fresh no-replace native destination for each capture attempt. An
	// uncertain earlier backup is retained, not overwritten or silently
	// reused after a possible change in application state.
	dest := filepath.Join(a.selection.BackupDirectory, "nodrix-"+string(a.role)+"-"+diagnostic.NewRequestID())
	var prepared StatePreparation
	if a.role == AgentRole {
		raw, err := a.nativeRecovery(ctx, target, "node", "backup", "-config", a.configPath, "-artifact", dest)
		if err != nil {
			return StatePreparation{}, err
		}
		var m recovery.AgentStateManifest
		if err = json.Unmarshal(raw, &m); err != nil {
			return StatePreparation{}, diagnostic.Wrap("deployment.application_agent_manifest", err)
		}
		if err = recovery.ValidateAgentStateManifest(m); err != nil {
			return StatePreparation{}, err
		}
		if m.Node != a.config.Node || m.Epoch != a.config.Epoch {
			return StatePreparation{}, applicationError("capture", "conflict", "native Agent snapshot identity differs")
		}
		actual, err := recovery.ReadAgentStateManifest(ctx, dest)
		if err != nil {
			return StatePreparation{}, err
		}
		if !reflect.DeepEqual(m, actual) {
			return StatePreparation{}, applicationError("capture", "integrity", "published Agent manifest differs from target capture")
		}
		id, err := hashAgentPreparation(ctx, dest, actual)
		if err != nil {
			return StatePreparation{}, err
		}
		prepared = StatePreparation{Kind: "agent_state", Path: dest, Identity: id}
	} else {
		dest += ".zip"
		args := []string{"backup", "-config", a.configPath, "-archive", dest}
		for _, v := range [][2]string{{"-pg-dump", a.selection.PGDump}, {"-service", a.selection.PGService}, {"-service-file", a.selection.PGServiceFile}} {
			if v[1] != "" {
				args = append(args, v[0], v[1])
			}
		}
		raw, err := a.nativeRecovery(ctx, target, args...)
		if err != nil {
			return StatePreparation{}, err
		}
		var m recovery.Manifest
		if err = json.Unmarshal(raw, &m); err != nil {
			return StatePreparation{}, diagnostic.Wrap("deployment.application_controller_manifest", err)
		}
		if err = recovery.ValidateManifest(m); err != nil {
			return StatePreparation{}, err
		}
		if m.Snapshot.Epoch != a.config.Epoch {
			return StatePreparation{}, applicationError("capture", "conflict", "native Controller snapshot epoch differs")
		}
		// Existing target-side offline plan verifies archive integrity and
		// the actual target's config decoder/writer-schema capability. It
		// neither connects to a database nor prepares a recovered writer.
		raw, err = a.nativeRecovery(ctx, target, "plan", "-archive", dest)
		if err != nil {
			return StatePreparation{}, err
		}
		var preview struct {
			State  string `json:"state"`
			Report struct {
				Source   recovery.Manifest `json:"source"`
				Findings []struct {
					Scope string `json:"scope"`
					State string `json:"state"`
				} `json:"findings"`
			} `json:"report"`
		}
		if err = json.Unmarshal(raw, &preview); err != nil {
			return StatePreparation{}, diagnostic.Wrap("deployment.application_controller_preview", err)
		}
		if preview.State != "source_inspected" || !reflect.DeepEqual(preview.Report.Source, m) || len(preview.Report.Findings) == 0 {
			return StatePreparation{}, applicationError("capture", "integrity", "target native offline plan did not verify selected Controller archive")
		}
		for _, finding := range preview.Report.Findings {
			if finding.Scope == "writer_preparation_schema" && finding.State != "supported" {
				return StatePreparation{}, applicationError("capture", "configuration", "target runtime does not support the selected Controller writer schema")
			}
		}
		id, err := hashPreparedFile(ctx, dest)
		if err != nil {
			return StatePreparation{}, err
		}
		prepared = StatePreparation{Kind: "controller_archive", Path: dest, Identity: id}
	}
	// Do not select a target against a different config generation.
	if err = a.checkConfig(ctx, p, o); err != nil {
		return StatePreparation{}, err
	}
	return prepared, nil
}

// Reuse the original native manifest/member verification; no new backup
// or copy is needed simply because a worker stopped before restart intent.
func hashAgentPreparation(ctx context.Context, dir string, m recovery.AgentStateManifest) (artifact.Identity, error) {
	if err := recovery.CheckAgentStateSnapshotLayout(ctx, dir, m); err != nil {
		return artifact.Identity{}, err
	}
	for _, member := range m.Components {
		id, err := hashPreparedFile(ctx, filepath.Join(dir, member.Name))
		if err != nil {
			return artifact.Identity{}, err
		}
		if uint64(id.Bytes) != member.Bytes || id.SHA256 != member.SHA256 {
			return artifact.Identity{}, applicationError("backup", "integrity", "published Agent snapshot member differs from manifest")
		}
	}
	canonical, err := json.Marshal(m)
	if err != nil {
		return artifact.Identity{}, err
	}
	return artifact.Hash(ctx, bytes.NewReader(canonical))
}

func (a applicationPreparation) verifyPreparedState(ctx context.Context, selected StatePreparation) error {
	if err := a.checkBackupDirectory(); err != nil {
		return err
	}
	if !selected.valid() || filepath.Dir(selected.Path) != a.selection.BackupDirectory {
		return applicationError("backup", "conflict", "retained preparation differs from selected backup storage")
	}
	var actual artifact.Identity
	var err error
	switch {
	case a.role == AgentRole && selected.Kind == "agent_state":
		m, e := recovery.ReadAgentStateManifest(ctx, selected.Path)
		if e != nil {
			return e
		}
		if m.Node != a.config.Node || m.Epoch != a.config.Epoch {
			return applicationError("backup", "conflict", "retained Agent snapshot identity differs")
		}
		actual, err = hashAgentPreparation(ctx, selected.Path, m)
	case a.role == ControllerRole && selected.Kind == "controller_archive":
		actual, err = hashPreparedFile(ctx, selected.Path)
	default:
		return applicationError("backup", "conflict", "retained preparation kind differs from selected application")
	}
	if err != nil {
		return err
	}
	if actual != selected.Identity {
		return applicationError("backup", "integrity", "retained native preparation bytes changed")
	}
	return ctx.Err()
}

func hashPreparedFile(ctx context.Context, path string) (artifact.Identity, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return artifact.Identity{}, diagnostic.Wrap("deployment.application_backup_open", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return artifact.Identity{}, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return artifact.Identity{}, applicationError("backup", "integrity", "native backup member is not a private regular file")
	}
	id, err := artifact.Hash(ctx, f)
	if err != nil {
		return artifact.Identity{}, err
	}
	now, err := os.Lstat(path)
	if err != nil || !sameObservation(st, now) || id.Bytes != st.Size() {
		return artifact.Identity{}, applicationError("backup", "conflict", "native backup changed during readback")
	}
	return id, nil
}
