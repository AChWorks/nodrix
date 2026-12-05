package protocol

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
)

// AgentUpdateSelection is the exact operator-selected release and named
// locally accepted source. It carries no locator, service/config path,
// native command, credential or worker input.
type AgentUpdateSelection struct {
	ID       string            `json:"id"`
	Node     string            `json:"node"`
	Release  string            `json:"release"`
	OS       string            `json:"os"`
	Arch     string            `json:"arch"`
	Artifact artifact.Identity `json:"artifact"`
	Source   string            `json:"source"`
}

func (s AgentUpdateSelection) Validate() error {
	if !ValidID(s.ID) || !ValidID(s.Node) || s.Release == "" ||
		!ValidID(s.OS) || !ValidID(s.Arch) || !ValidID(s.Source) ||
		s.Artifact.Bytes <= 0 || !ValidDigest(s.Artifact.SHA256) {
		return errors.New("exact Agent update operation, node, release, platform, artifact and source required")
	}
	return nil
}

type AgentUpdateRequest struct {
	AgentUpdateSelection
	Version          int    `json:"version"`
	Epoch            string `json:"epoch"`
	WriterGeneration string `json:"writer_generation,omitempty"`
	Actor            string `json:"actor"`
}

func (r AgentUpdateRequest) Validate() error {
	if r.Version != Version || !ValidID(r.Epoch) || !ValidWriterGeneration(r.WriterGeneration) || r.Actor == "" {
		return errors.New("invalid Agent update authority identity")
	}
	return r.AgentUpdateSelection.Validate()
}

func (r AgentUpdateRequest) Fingerprint() string {
	raw, _ := json.Marshal(r)
	return Digest(raw)
}

// The local operation ID is scoped independently of the chosen bytes.
// Reusing a remote operation with a changed selection cannot create a
// second local operation, nor collide with an ordinary local selection.
func (r AgentUpdateRequest) NativeOperation() string {
	raw, _ := json.Marshal([4]string{r.Node, r.Epoch, r.WriterGeneration, r.ID})
	return "agent-update-" + Digest(raw)
}

const (
	UpdateRejected         = "rejected"
	UpdateUnconfirmed      = "submission_unconfirmed"
	UpdatePreparing        = "preparing"
	UpdatePrepared         = "prepared"
	UpdateRestartRequested = "restart_requested"
	UpdateActivated        = "activated"
)

// Activated is a redacted projection of the durable native activation
// receipt. Runtime is the actually running process observed on this
// authenticated exchange, not a path or an attestation of arbitrary code.
type AgentUpdateReport struct {
	Operation   string                `json:"operation"`
	Fingerprint string                `json:"fingerprint"`
	Phase       string                `json:"phase"`
	Failure     string                `json:"failure,omitempty"`
	Activated   *AgentRuntimeIdentity `json:"activated,omitempty"`
}

func (r AgentUpdateReport) ValidateFor(req AgentUpdateRequest) error {
	if r.Operation != req.ID || r.Fingerprint != req.Fingerprint() ||
		(r.Failure != "" && !ValidID(r.Failure)) {
		return errors.New("Agent update report identity differs")
	}
	switch r.Phase {
	case UpdateRejected, UpdateUnconfirmed, UpdatePreparing, UpdatePrepared, UpdateRestartRequested:
		if r.Activated != nil {
			return errors.New("unverified phase has activation evidence")
		}
	case UpdateActivated:
		if r.Activated == nil || r.Activated.Validate() != nil || r.Activated.Artifact != req.Artifact ||
			r.Activated.OS != req.OS || r.Activated.Arch != req.Arch {
			return errors.New("exact verified native activation evidence required")
		}
	default:
		return errors.New("unknown Agent update phase")
	}
	return nil
}

// AgentUpdateResolution records the explicitly reconciled local owner's
// decision, not a native activation receipt or a current health assertion.
// Never use it to promote an unresolved update to verified.
type AgentUpdateResolution struct {
	Operation   string    `json:"operation"`
	Fingerprint string    `json:"fingerprint"`
	Actor       string    `json:"actor"`
	ResolvedAt  time.Time `json:"resolved_at"`
	Note        string    `json:"note,omitempty"`
}

func (r AgentUpdateResolution) ValidateFor(req AgentUpdateRequest) error {
	if r.Operation != req.ID || r.Fingerprint != req.Fingerprint() || r.Actor == "" || r.ResolvedAt.IsZero() {
		return errors.New("exact local update resolution identity required")
	}
	return nil
}

func (r AgentUpdateResolution) Equal(other AgentUpdateResolution) bool {
	return r.Operation == other.Operation && r.Fingerprint == other.Fingerprint &&
		r.Actor == other.Actor && r.ResolvedAt.Equal(other.ResolvedAt) && r.Note == other.Note
}

type AgentUpdateExchange struct {
	Version          int                    `json:"version"`
	Node             string                 `json:"node"`
	Epoch            string                 `json:"epoch"`
	WriterGeneration string                 `json:"writer_generation,omitempty"`
	Runtime          *AgentRuntimeIdentity  `json:"runtime,omitempty"`
	Report           *AgentUpdateReport     `json:"report,omitempty"`
	Resolution       *AgentUpdateResolution `json:"resolution,omitempty"`
}

type AgentUpdateReply struct {
	Version          int    `json:"version"`
	Node             string `json:"node"`
	Epoch            string `json:"epoch"`
	WriterGeneration string `json:"writer_generation,omitempty"`
}

func (x AgentUpdateExchange) Validate() error {
	if x.Version != Version || !ValidID(x.Node) || !ValidID(x.Epoch) || !ValidWriterGeneration(x.WriterGeneration) ||
		(x.Runtime != nil && x.Runtime.Validate() != nil) ||
		(x.Report == nil) == (x.Resolution == nil) ||
		(x.Resolution != nil && (!ValidID(x.Resolution.Operation) || !ValidDigest(x.Resolution.Fingerprint))) ||
		(x.Report != nil && (!ValidID(x.Report.Operation) || !ValidDigest(x.Report.Fingerprint))) {
		return errors.New("invalid Agent update exchange")
	}
	return nil
}

// Reconnect classification is historical activation plus current matching
// bytes on an authenticated request. A later process (including after a
// reboot) is distinguished from the exact originally verified incarnation.
func (r AgentUpdateReport) Reconnect(req AgentUpdateRequest, runtime *AgentRuntimeIdentity) string {
	if r.Phase != UpdateActivated || r.ValidateFor(req) != nil || runtime == nil ||
		runtime.Validate() != nil || runtime.Artifact != req.Artifact ||
		runtime.OS != req.OS || runtime.Arch != req.Arch {
		return ""
	}
	if *runtime == *r.Activated {
		return "activation_incarnation"
	}
	return "subsequent_incarnation"
}
