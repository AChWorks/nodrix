package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// This companion to the actual Agent config is protected local owner
// input, not an extension of the Controller's authority. Keeping it
// separate preserves ordinary compatible Agent configuration rollback.
type remoteUpdateLocal struct {
	Store       string                            `json:"store"`
	Binding     deployment.SystemdBinding         `json:"binding"`
	Preparation deployment.ApplicationPreparation `json:"preparation"`
	OwnedUnit   *deployment.NativeUnitPlan        `json:"owned_unit,omitempty"`
	Sources     map[string]remoteUpdateSource     `json:"sources"`
}

type remoteUpdateSource struct {
	Release        *deployment.ReleaseExecutable  `json:"release,omitempty"`
	Sources        []deployment.ArtifactSource    `json:"sources,omitempty"`
	ReleaseInstall *deployment.ReleaseInstallPlan `json:"release_install,omitempty"`
	SourceTimeout  duration                       `json:"source_timeout,omitempty"`
}

func remoteUpdateError(stage, detail string) error {
	return diagnostic.Known("agent.remote_update."+stage, "configuration", errors.New(detail))
}

// Resolve only a locally selected source profile. For reusable metadata
// sources the literal final /{version} selects an escaped tag segment;
// it cannot change URL authority or become a local filesystem traversal.
// Exact fixed metadata and local retained release selections also work.
func remoteUpdateSelection(profile remoteUpdateSource, req protocol.AgentUpdateRequest) (p localLifecyclePlan, err error) {
	if req.ManagementChange != nil || req.TelemetryChange != nil || req.Validate() != nil || req.OS != runtime.GOOS || req.Arch != runtime.GOARCH {
		return p, remoteUpdateError("platform", "selected release does not match this Agent platform")
	}
	if (profile.Release == nil) == (profile.ReleaseInstall == nil) || profile.SourceTimeout < 0 {
		return p, remoteUpdateError("source", "select one locally accepted exact release or metadata profile")
	}
	expected := deployment.ReleaseExecutable{Component: "nodrix", Version: req.Release, OS: req.OS, Arch: req.Arch, Identity: req.Artifact}
	p.SourceTimeout = profile.SourceTimeout
	if profile.Release != nil {
		if *profile.Release != expected {
			return p, remoteUpdateError("release", "selected release differs from the locally accepted exact release")
		}
		p.Release, p.Sources = profile.Release, profile.Sources
		return p, nil
	}
	plan := *profile.ReleaseInstall
	if plan.Request.Component != expected.Component || plan.Request.OS != req.OS || plan.Request.Arch != req.Arch ||
		(plan.Request.Version != "" && plan.Request.Version != req.Release) ||
		(plan.ExpectedIdentity != (artifact.Identity{}) && plan.ExpectedIdentity != req.Artifact) {
		return p, remoteUpdateError("release", "selected release differs from the locally accepted metadata profile")
	}
	if req.Guided != nil && plan.Channel != req.Guided.Channel {
		return p, remoteUpdateError("release", "selected channel differs from the locally accepted metadata profile")
	}
	plan.Request.Version = req.Release
	plan.ExpectedIdentity = req.Artifact
	plan.MetadataSources = slices.Clone(plan.MetadataSources)
	for i := range plan.MetadataSources {
		source := &plan.MetadataSources[i]
		if !strings.HasSuffix(source.Locator, "/{version}") {
			continue
		}
		// Dot and encoded separator segments have native URL/filesystem
		// traversal semantics (including intermediary decoding).
		// Fixed exact metadata locators remain available for unusual tags.
		if req.Release == "." || req.Release == ".." || strings.ContainsAny(req.Release, "/\\%\x00\r\n") {
			return p, remoteUpdateError("release", "selected tag is not a usable metadata path segment")
		}
		base := strings.TrimSuffix(source.Locator, "{version}")
		switch source.Kind {
		case deployment.LocalSource:
			if !filepath.IsAbs(base) {
				return p, remoteUpdateError("source", "absolute local metadata base required")
			}
		case deployment.OfficialSource, deployment.MirrorSource:
			u, e := url.Parse(base)
			if e != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.RawQuery != "" || u.Fragment != "" {
				return p, remoteUpdateError("source", "selected metadata base must be an HTTP(S) path")
			}
		default:
			return p, remoteUpdateError("source", "unknown metadata source kind")
		}
		source.Locator = base + url.PathEscape(req.Release)
	}
	p.ReleaseInstall = &plan
	return p, nil
}

func readRemoteUpdateLocal(configPath string) (local remoteUpdateLocal, digest string, err error) {
	f, err := openConfig(configPath + ".remote-update.json")
	if err != nil {
		return local, "", err
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil {
		return local, "", err
	}
	if err = decodeConfig(bytes.NewReader(raw), &local); err != nil {
		return local, "", err
	}
	return local, protocol.Digest(raw), nil
}

func updateReport(req protocol.AgentUpdateRequest, phase, failure string) protocol.AgentUpdateReport {
	return protocol.AgentUpdateReport{Operation: req.ID, Fingerprint: req.Fingerprint(), Phase: phase, Failure: failure}
}

// A durable admission is always inspected using its original store, not
// a newly selected companion. Never schedule again just because a reply,
// a manager job, the Agent process, or the Controller has disappeared.
func observeRemoteUpdate(ctx context.Context, req protocol.AgentUpdateRequest, a agent.UpdateAdmission) (protocol.AgentUpdateReport, error) {
	if a.Failure != "" {
		return updateReport(req, protocol.UpdateRejected, a.Failure), nil
	}
	out := updateReport(req, protocol.UpdateUnconfirmed, "")
	store, err := deployment.OpenVersionStore(ctx, a.Store)
	if err != nil {
		out.Failure = "store_unavailable"
		return out, nil
	}
	worker, raw, err := store.WorkerPlan(ctx, a.Operation)
	if err != nil || protocol.Digest(raw) != a.PlanSHA256 {
		out.Failure = "plan_unavailable"
		return out, nil
	}
	var plan localDeploymentPlan
	if decodeConfig(bytes.NewReader(raw), &plan) != nil || plan.Store != a.Store || plan.Operation != a.Operation ||
		plan.Binding.Role != deployment.AgentRole || plan.ExpectedRequest == nil || plan.Target != req.Artifact ||
		plan.ExpectedRunning != worker || plan.RemoteRequestSHA256 != req.Fingerprint() ||
		plan.GuidedAgent != (req.Guided != nil) || (req.Guided != nil && (!plan.Quiesce || plan.Previous != req.Guided.Previous || worker != plan.Previous ||
		plan.ExpectedRequest.ID != a.Operation || plan.ExpectedRequest.Role != deployment.AgentRole ||
		plan.ExpectedRequest.Previous != plan.Previous || plan.ExpectedRequest.Target != req.Artifact ||
		!plan.ExpectedRequest.Quiesce || plan.ExpectedRequest.ExpectedRunning != worker)) {
		out.Failure = "plan_conflict"
		return out, nil
	}
	if req.ManagementChange != nil {
		if plan.ManagementChange == nil || !plan.Restart || plan.ManagementChange.ExpectedSHA256() != req.ManagementChange.ExpectedSHA256() ||
			plan.ManagementPathsSHA256 != req.ManagementChange.Desired.Fingerprint() || plan.ManagementChange.Desired.Fingerprint() != plan.ManagementPathsSHA256 {
			out.Failure = "plan_conflict"
			return out, nil
		}
	} else if plan.ManagementChange != nil {
		out.Failure = "plan_conflict"
		return out, nil
	}
	if req.TelemetryChange != nil {
		c := req.TelemetryChange
		if plan.TelemetryChange == nil || !plan.Restart || plan.TelemetryChange.Previous.Fingerprint() != c.Previous.Fingerprint() || plan.TelemetryChange.Desired.Fingerprint() != c.Desired.Fingerprint() || plan.TelemetryConfigurationSHA256 != c.Desired.Fingerprint() {
			out.Failure = "plan_conflict"
			return out, nil
		}
	} else if plan.TelemetryChange != nil {
		out.Failure = "plan_conflict"
		return out, nil
	}
	record, err := store.ActivationStatus(ctx, a.Operation)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil || record.Request != *plan.ExpectedRequest {
		out.Failure = "activation_unavailable"
		return out, nil
	}
	expected, phase := req.Artifact, protocol.UpdateActivated
	if req.Guided != nil {
		// No attempt to resume from here. Only a matching durable native
		// reverse receipt can turn an uncertain failure into a rollback.
		reverse, e := store.ActivationStatus(ctx, deployment.GuidedRollbackOperation(a.Operation))
		if e == nil {
			undo, ok := deployment.GuidedRollbackRequest(record)
			if !ok || undo != reverse.Request {
				out.Failure = "recovery_conflict"
				return out, nil
			}
			if reverse.Phase != "verified" {
				out.Failure = "recovery_unconfirmed"
				return out, nil
			}
			record, expected, phase = reverse, req.Guided.Previous, protocol.UpdateRolledBack
		} else if !errors.Is(e, os.ErrNotExist) {
			out.Failure = "recovery_unconfirmed"
			return out, nil
		}
	}
	switch record.Phase {
	case "preparing", "prepared", "restart_requested":
		out.Phase = record.Phase
	case "verified":
		p := record.VerifiedProcess
		if p == nil || p.File == nil {
			out.Failure = "activation_unavailable"
			return out, nil
		}
		identity := protocol.AgentRuntimeIdentity{Artifact: p.File.Identity, PID: p.PID, BootID: p.BootID, StartTicks: p.StartTicks, OS: req.OS, Arch: req.Arch}
		if identity.Validate() != nil || identity.Artifact != expected {
			out.Failure = "activation_conflict"
			return out, nil
		}
		out.Phase, out.Activated = phase, &identity
	default:
		out.Failure = "activation_unavailable"
	}
	return out, nil
}

func makeRemoteUpdateHandler(j *agent.Journal, configPath string) func(context.Context, protocol.AgentUpdateRequest, protocol.AgentRuntimeIdentity) (protocol.AgentUpdateReport, error) {
	return func(ctx context.Context, req protocol.AgentUpdateRequest, current protocol.AgentRuntimeIdentity) (protocol.AgentUpdateReport, error) {
		if a, found, err := j.UpdateAdmission(ctx, req); err != nil {
			return protocol.AgentUpdateReport{}, err
		} else if found {
			return observeRemoteUpdate(ctx, req, a)
		}
		reject := func(code string, cause error) (protocol.AgentUpdateReport, error) {
			if ctx.Err() != nil {
				return protocol.AgentUpdateReport{}, ctx.Err()
			}
			slog.WarnContext(ctx, "Agent update not admitted", append([]any{"operation", req.ID, "reason", code}, diagnostic.Describe(cause).Attrs()...)...)
			if err := j.RejectUpdate(ctx, req, code); err != nil {
				return protocol.AgentUpdateReport{}, err
			}
			return updateReport(req, protocol.UpdateRejected, code), nil
		}
		if req.ManagementChange != nil || req.TelemetryChange != nil {
			store, plan, err := prepareRemoteConfigurationChange(ctx, configPath, req, current)
			if err != nil {
				reason := "management_selection"
				if req.TelemetryChange != nil {
					reason = "telemetry_selection"
				}
				return reject(reason, err)
			}
			return admitRemoteDeployment(ctx, j, req, store, plan, current.Artifact, nil, reject)
		}
		if req.Guided != nil {
			if err := checkGuidedAgent(configPath, req, current); err != nil {
				return reject("predecessor_conflict", err)
			}
		}
		authority, err := readAgentAuthority(configPath, updateHome, req.Guided != nil)
		if err != nil {
			return reject("local_selection_unavailable", err)
		}
		local := authority.local
		var input localLifecyclePlan
		var client *http.Client
		if authority.profiles != nil {
			if _, ok := authority.profiles[req.Source]; !ok {
				return reject("source_unavailable", remoteUpdateError("source", "selected source is not locally configured"))
			}
			local, err = ordinaryAgentBinding(ctx, configPath, current)
			if err != nil {
				return reject("native_binding", err)
			}
			d, e := openUpdateDirectory(updateHome)
			if e != nil {
				return reject("preparation_failed", e)
			}
			local.Preparation.BackupDirectory = string(d)
			local.Preparation.ReadinessTimeout, err = setupReadinessTimeout()
			if err != nil {
				return reject("preparation_failed", err)
			}
		} else {
			source, ok := local.Sources[req.Source]
			if !ok {
				return reject("source_unavailable", remoteUpdateError("source", "selected source is not locally configured"))
			}
			input, err = remoteUpdateSelection(source, req)
			if err != nil {
				return reject("release_selection", err)
			}
			if input.SourceTimeout > 0 {
				client = &http.Client{Timeout: time.Duration(input.SourceTimeout)}
			}
		}
		// This is the actual running Agent service, never an arbitrary
		// locally configured unit that happens to be reachable.
		if local.Binding.Role != deployment.AgentRole || local.Binding.Config != configPath ||
			local.Binding.UID != uint32(os.Geteuid()) || local.Binding.GID != uint32(os.Getegid()) ||
			current.Validate() != nil || current.PID != os.Getpid() {
			return reject("own_service_required", remoteUpdateError("binding", "selected local binding differs from the running Agent"))
		}
		p := localDeploymentPlan{Store: local.Store, Operation: req.NativeOperation(), Binding: local.Binding,
			Previous: current.Artifact, ExpectedRunning: current.Artifact, Target: req.Artifact,
			Preparation: local.Preparation, Quiesce: current.Artifact != req.Artifact,
			OwnedUnit: local.OwnedUnit, RemoteRequestSHA256: req.Fingerprint(), GuidedAgent: req.Guided != nil}
		if !p.Quiesce {
			// Already selected bytes need no native snapshot or stop.
			p.Preparation.BackupDirectory = ""
		}
		store, native, _, err := bindLocalDeployment(ctx, p)
		if err != nil {
			return reject("native_binding", err)
		}
		pid, err := native.MainPID(ctx)
		if err != nil || pid != current.PID {
			if err == nil {
				err = remoteUpdateError("binding", "selected service main PID differs from this Agent")
			}
			return reject("own_service_required", err)
		}
		selected, err := store.Selected(ctx, deployment.AgentRole)
		if err != nil || selected != current.Artifact.SHA256 {
			if err == nil {
				err = remoteUpdateError("binding", "selected predecessor differs from the running Agent")
			}
			return reject("predecessor_conflict", err)
		}
		if authority.profiles != nil {
			client = deployment.UpdateClient(updateHTTPClient())
			input, err = guidedAgentSelection(ctx, authority.profiles[req.Source], req, client)
			if err != nil {
				return reject("release_selection", err)
			}
		}
		input.Store, input.Activation = local.Store, &p
		prepared, err := prepareLocalUpdate(ctx, store, input, client)
		if err != nil {
			return reject("preparation_failed", err)
		}
		if prepared.Plan == nil || prepared.Preview == nil || prepared.Preview.Observation == nil ||
			prepared.Preview.State != "preflight_passed" {
			return reject("preparation_conflict", remoteUpdateError("preflight", "fresh own-service preparation not established"))
		}
		process := prepared.Preview.Observation.Running
		if process == nil || process.File == nil || process.PID != current.PID || process.BootID != current.BootID ||
			process.StartTicks != current.StartTicks || process.File.Identity != current.Artifact {
			return reject("own_service_required", remoteUpdateError("preflight", "selected running incarnation changed"))
		}
		// The protected plan is durable first. Then commit its exact
		// identity in the existing Agent journal before the native worker
		// can be submitted. If interrupted after commit, observe only.
		// A local authority change during a long acquisition must not
		// silently admit the obsolete selection. Once the journal commits,
		// the selected operation is durable and needs reconciliation.
		recheck := func() error {
			if req.Guided != nil {
				selected, e := store.Selected(ctx, deployment.AgentRole)
				if e != nil {
					return e
				}
				if selected != current.Artifact.SHA256 {
					return remoteUpdateError("binding", "Agent predecessor changed during preparation")
				}
			}
			return authority.recheck(configPath, updateHome, req, current)
		}
		return admitRemoteDeployment(ctx, j, req, store, *prepared.Plan, current.Artifact, recheck, reject)
	}
}

// Both typed maintenance operations share the protected immutable plan,
// journal admission and one native worker submission/reconciliation.
func admitRemoteDeployment(ctx context.Context, j *agent.Journal, req protocol.AgentUpdateRequest, store deployment.VersionStore, p localDeploymentPlan, worker artifact.Identity, recheck func() error, reject func(string, error) (protocol.AgentUpdateReport, error)) (protocol.AgentUpdateReport, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return reject("plan_encoding", err)
	}
	if _, err = store.PrepareWorkerPlan(ctx, p.Operation, worker, raw); err != nil {
		return reject("plan_preparation", err)
	}
	if recheck != nil {
		if err = recheck(); err != nil {
			return reject("local_selection_changed", err)
		}
	}
	first, err := j.AdmitUpdate(ctx, req, p.Store, protocol.Digest(raw))
	if err != nil {
		return protocol.AgentUpdateReport{}, err
	}
	if first {
		if err = scheduleLocalDeployment(ctx, p, worker, io.Discard); err != nil {
			slog.WarnContext(ctx, "Agent maintenance worker submission unconfirmed", append([]any{"operation", req.ID}, diagnostic.Describe(err).Attrs()...)...)
		}
	}
	a, found, err := j.UpdateAdmission(ctx, req)
	if err != nil || !found {
		if err == nil {
			err = remoteUpdateError("admission", "durable Agent maintenance admission unavailable")
		}
		return protocol.AgentUpdateReport{}, err
	}
	return observeRemoteUpdate(ctx, req, a)
}
