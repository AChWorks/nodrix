package recovery

import (
	"encoding/json"
	"errors"
	"sort"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Management evidence compares saved application state, not host effects,
// network liveness, enrollment trust or writer authority. In particular,
// equality between independently observed snapshots is not activation proof.
// Use the existing source-qualified operation namespace (remote job IDs
// and local evidence IDs may legitimately coincide).
type OperationIdentity struct {
	Source string `json:"source"`
	ID     string `json:"id"`
}

type ManagementOperation struct {
	Identity      OperationIdentity `json:"identity"`
	Resource      string            `json:"resource"`
	Fingerprint   string            `json:"fingerprint"`
	State         string            `json:"state"`
	ReceiptSHA256 string            `json:"receipt_sha256,omitempty"`
	// Agent delivery bookkeeping, not evidence of present Controller receipt.
	Sent *bool `json:"sent,omitempty"`
}

type LocalResourceEvidence struct {
	Managed          bool               `json:"managed"`
	DesiredLifecycle string             `json:"desired_lifecycle,omitempty"`
	SpecSHA256       string             `json:"spec_sha256,omitempty"`
	Pending          *OperationIdentity `json:"pending,omitempty"`
}

// Controller desired and returned state are historical intent/observations,
// not proof of currently present effects on an unavailable Agent.
type HistoricalResourceEvidence struct {
	Fence            int64  `json:"fence"`
	Present          bool   `json:"present"`
	SpecSHA256       string `json:"spec_sha256"`
	Operation        string `json:"operation_id"`
	DesiredLifecycle string `json:"desired_lifecycle,omitempty"`
	NativeLifecycle  string `json:"native_lifecycle,omitempty"`
}

type ManagementAuthority struct {
	Resource       string                      `json:"resource"`
	AuthorityKnown bool                        `json:"authority_known"`
	Fence          int64                       `json:"fence"`
	LocalAuthority bool                        `json:"local_authority"`
	Local          *LocalResourceEvidence      `json:"local,omitempty"`
	Desired        *HistoricalResourceEvidence `json:"desired,omitempty"`
	Returned       *HistoricalResourceEvidence `json:"returned,omitempty"`
}

type ManagementEvidence struct {
	PreviousWriterGeneration string                `json:"previous_writer_generation,omitempty"`
	WriterGeneration         string                `json:"writer_generation,omitempty"`
	Resources                []ManagementAuthority `json:"resources"`
	Operations               []ManagementOperation `json:"operations"`
}

// This evidence comes from the exact private copy verified by offline
// staging. A failed historical observation is distinct from failed
// staging, and does not restrict the existing recovery path.
type AgentManagementObservation struct {
	Telemetry    *AgentTelemetryObservation `json:"telemetry,omitempty"`
	Manifest     AgentStateManifest         `json:"manifest"`
	Evidence     *ManagementEvidence        `json:"evidence,omitempty"`
	FailureStage string                     `json:"failure_stage,omitempty"`
	FailureClass string                     `json:"failure_class,omitempty"`
}

func invalidManagement(stage, detail string) error {
	return diagnostic.Known("recovery.management."+stage, "validation", errors.New(detail))
}

// Project typed values (canonical command and receipt semantics, not
// PostgreSQL JSONB vs SQLite JSON text). Never expose raw commands,
// receipt detail, credentials or resource specs in comparison results.
// Do not replay or revalidate old commands under today's engine policies.
func ProjectManagementOperation(key OperationIdentity, node, epoch, state string, storedResource, storedFingerprint *string, command, receipt []byte, sent *bool) (ManagementOperation, error) {
	if key.Source != "remote" && key.Source != "local" || !protocol.ValidID(key.ID) {
		return ManagementOperation{}, invalidManagement("operation_identity", "invalid saved operation identity")
	}
	var c protocol.Command
	if err := json.Unmarshal(command, &c); err != nil {
		return ManagementOperation{}, diagnostic.Wrap("recovery.management.command_decode", err)
	}
	// Workloads have an immutable run/direction/role scope and no resource.
	// Validate even an interrupted task, before there is a receipt to match.
	if (c.IsPathWorkload() || c.Path != nil) && (key.Source != "remote" || c.Validate() != nil) {
		return ManagementOperation{}, invalidManagement("command_identity", "invalid saved path workload")
	}
	if c.ID != key.ID || c.Node != node || c.Epoch != epoch || (storedResource != nil && c.Scope() != *storedResource) {
		return ManagementOperation{}, invalidManagement("command_identity", "saved operation and command identity differ")
	}
	fingerprint := c.Fingerprint()
	if storedFingerprint != nil && *storedFingerprint != fingerprint {
		return ManagementOperation{}, invalidManagement("command_fingerprint", "saved operation fingerprint differs from command")
	}
	v := ManagementOperation{Identity: key, Resource: c.Scope(), Fingerprint: fingerprint, State: state, Sent: sent}
	if len(receipt) == 0 {
		if state != "pending" && state != "queued" && state != "dispatched" || sent != nil && *sent {
			return ManagementOperation{}, invalidManagement("receipt_missing", "saved operation has inconsistent missing receipt")
		}
		return v, nil
	}
	var r protocol.Receipt
	if err := json.Unmarshal(receipt, &r); err != nil {
		return ManagementOperation{}, diagnostic.Wrap("recovery.management.receipt_decode", err)
	}
	if !r.Match(c) || r.State != state || r.Validate() != nil || (c.IsPathWorkload() || c.InstanceLifecycle != nil || c.QuickPairing != nil) && r.ValidateFor(c, key.Source) != nil {
		return ManagementOperation{}, invalidManagement("receipt_identity", "saved receipt and operation evidence differ")
	}
	b, err := json.Marshal(r)
	if err != nil {
		return ManagementOperation{}, diagnostic.Wrap("recovery.management.receipt_encode", err)
	}
	v.ReceiptSHA256 = protocol.Digest(b)
	return v, nil
}

func ManagementSpecDigest(resource string, raw []byte) (string, error) {
	if len(raw) == 0 {
		return "", nil
	}
	var spec protocol.Resource
	if err := json.Unmarshal(raw, &spec); err != nil {
		return "", diagnostic.Wrap("recovery.management.spec_decode", err)
	}
	if spec.Key() != resource {
		return "", invalidManagement("spec_identity", "saved resource spec and key differ")
	}
	b, err := json.Marshal(spec)
	if err != nil {
		return "", diagnostic.Wrap("recovery.management.spec_encode", err)
	}
	return protocol.Digest(b), nil
}

type AuthorityDifference struct {
	Resource   string               `json:"resource"`
	State      string               `json:"state"`
	Controller *ManagementAuthority `json:"controller,omitempty"`
	Agent      *ManagementAuthority `json:"agent,omitempty"`
}
type OperationDifference struct {
	Identity   OperationIdentity    `json:"identity"`
	State      string               `json:"state"`
	Controller *ManagementOperation `json:"controller,omitempty"`
	Agent      *ManagementOperation `json:"agent,omitempty"`
}
type ManagementComparison struct {
	ControllerWriterGeneration string                `json:"controller_writer_generation,omitempty"`
	AgentWriterGeneration      string                `json:"agent_writer_generation,omitempty"`
	Authority                  []AuthorityDifference `json:"authority"`
	Operations                 []OperationDifference `json:"operations"`
	MatchingTerminalReceipts   int                   `json:"matching_terminal_receipts"`
}

// Compare only independently selected evidence for one node and epoch.
// Missing rows are explicit; do not infer nonexecution, an initial
// fence, permission to replay, or temporal ordering from either absence.
// Keep unresolved operations visible even if their evidence agrees.
// Matching terminal receipt pairs are counted, not duplicated in output.
func CompareManagement(controller, agent ManagementEvidence) ManagementComparison {
	out := ManagementComparison{ControllerWriterGeneration: controller.WriterGeneration, AgentWriterGeneration: agent.WriterGeneration, Authority: []AuthorityDifference{}, Operations: []OperationDifference{}}
	resources := map[string]*AuthorityDifference{}
	for _, v := range controller.Resources {
		r := AuthorityDifference{Resource: v.Resource, State: "controller_only", Controller: &v}
		resources[v.Resource] = &r
	}
	for _, v := range agent.Resources {
		r, ok := resources[v.Resource]
		if !ok {
			r = &AuthorityDifference{Resource: v.Resource, State: "agent_only"}
			resources[v.Resource] = r
		} else if !r.Controller.AuthorityKnown || !v.AuthorityKnown {
			r.State = "authority_unavailable"
		} else if r.Controller.Fence == v.Fence && r.Controller.LocalAuthority == v.LocalAuthority {
			r.State = "matching_authority"
		} else {
			r.State = "different_authority"
		}
		r.Agent = &v
	}
	for _, r := range resources {
		out.Authority = append(out.Authority, *r)
	}
	sort.Slice(out.Authority, func(i, j int) bool { return out.Authority[i].Resource < out.Authority[j].Resource })
	operations := map[OperationIdentity]*OperationDifference{}
	for _, v := range controller.Operations {
		op := OperationDifference{Identity: v.Identity, State: "controller_only", Controller: &v}
		operations[v.Identity] = &op
	}
	for _, v := range agent.Operations {
		op, ok := operations[v.Identity]
		if !ok {
			operations[v.Identity] = &OperationDifference{Identity: v.Identity, State: "agent_only", Agent: &v}
			continue
		}
		op.Agent = &v
		c := op.Controller
		switch {
		case c.Resource != v.Resource || c.Fingerprint != v.Fingerprint:
			op.State = "different_command"
		case c.ReceiptSHA256 == "" && v.ReceiptSHA256 == "":
			op.State = "both_unresolved"
		case c.ReceiptSHA256 == "":
			op.State = "agent_receipt_only"
		case v.ReceiptSHA256 == "":
			op.State = "controller_receipt_only"
		case c.ReceiptSHA256 != v.ReceiptSHA256 || c.State != v.State:
			op.State = "different_receipt"
		case c.State == "uncertain":
			op.State = "matching_uncertain"
		default:
			out.MatchingTerminalReceipts++
			delete(operations, v.Identity)
		}
	}
	for _, op := range operations {
		out.Operations = append(out.Operations, *op)
	}
	sort.Slice(out.Operations, func(i, j int) bool {
		a, b := out.Operations[i].Identity, out.Operations[j].Identity
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return a.ID < b.ID
	})
	return out
}
