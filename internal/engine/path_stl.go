package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Read the producer's machine contract rather than matching versions or
// parsing help output. Its ranges select a capable executor, never restrict
// the generic path workload or impose new product-wide limits.
type stlThroughputRange struct{ Min, Max *uint64 }

func (r stlThroughputRange) supports(n uint64) bool {
	return r.Min != nil && r.Max != nil && *r.Min <= n && n <= *r.Max
}

type stlThroughputCapabilities struct {
	Schema                  int    `json:"schema_version"`
	Operation               string `json:"operation"`
	EvidenceVersion         int    `json:"native_evidence_schema_version"`
	AttemptVersion          int    `json:"attempt_schema_version"`
	LocalRole               bool   `json:"native_local_role_verification"`
	ToolStatus              string `json:"tool_status"`
	Protocols, Directions   []string
	Seconds, Parallel, Port stlThroughputRange
	Bitrate                 stlThroughputRange `json:"bitrate_bps_per_stream"`
	UDPExplicitBitrate      bool               `json:"udp_explicit_bitrate_required"`
	UDPBlock                stlThroughputRange `json:"udp_payload_bytes"`
	TCPBlock                stlThroughputRange `json:"tcp_block_bytes"`
	RevisionVersion         int                `json:"expected_link_revision_version"`
	IfIndex                 bool               `json:"expected_ifindex_supported"`
}

func (c stlThroughputCapabilities) supports(d protocol.PathDirection) bool {
	if c.Schema != 1 || c.Operation != "link_throughput_capabilities" || c.EvidenceVersion != 1 || c.AttemptVersion != 1 || !c.LocalRole || c.ToolStatus != "available" || c.RevisionVersion != 1 || !c.IfIndex || !slices.Contains(c.Protocols, d.Protocol) || !slices.Contains(c.Directions, "send") || !c.Seconds.supports(uint64(d.DurationSeconds)) || !c.Parallel.supports(uint64(d.Streams)) || !c.Port.supports(uint64(d.Port)) {
		return false
	}
	if d.Bitrate == nil {
		if d.Protocol == "udp" && c.UDPExplicitBitrate {
			return false
		}
	} else if !c.Bitrate.supports(*d.Bitrate) {
		return false
	}
	if d.PayloadBytes != nil {
		r := c.TCPBlock
		if d.Protocol == "udp" {
			r = c.UDPBlock
		}
		if !r.supports(uint64(*d.PayloadBytes)) {
			return false
		}
	}
	return true
}

// Internal immutable request-scoped selection. No NODRIX dependency lock
// spans traffic; the provider owns its admission lease and exact revision.
type STLPathSender struct {
	adapter          STL
	linkID, revision string
	index            int
}

func (s STL) SelectPathSender(ctx context.Context, t protocol.PathTask, obs Observation) *STLPathSender {
	if t.Validate() != nil || t.Role != "sender" || t.Direction.Service != nil || len(t.Direction.Sender.Dependencies) != 1 || !obs.Exact || obs.PassiveLink == nil || !protocol.ValidSTLThroughputRevision(obs.ThroughputRevision) || obs.PassiveLink.Interface != t.Endpoint().Interface || obs.PassiveLink.IfIndex <= 0 {
		return nil
	}
	id := strings.TrimPrefix(t.Endpoint().Dependencies[0].Resource, "stl:")
	if !protocol.ValidSTLLinkID(id) || verifyBinary(ctx, s.Binary, s.Digest) != nil {
		return nil
	}
	raw, err := exec.CommandContext(ctx, s.Binary, "link", "throughput-capabilities", "--json").Output()
	var c stlThroughputCapabilities
	if err != nil || json.Unmarshal(raw, &c) != nil || !c.supports(t.Direction) {
		return nil
	}
	return &STLPathSender{adapter: s, linkID: id, revision: obs.ThroughputRevision, index: obs.PassiveLink.IfIndex}
}
func (s STLPathSender) args(t protocol.PathTask) []string {
	d := t.Direction
	args := []string{"link", "throughput", s.linkID, "--confirm", s.linkID, "--expected-link", s.revision, "--expected-ifindex", strconv.Itoa(s.index), "--direction", "send", "--protocol", d.Protocol, "--seconds", strconv.FormatUint(uint64(d.DurationSeconds), 10), "--parallel", strconv.FormatUint(uint64(d.Streams), 10), "--port", strconv.Itoa(int(d.Port))}
	if d.Bitrate != nil {
		args = append(args, "--bitrate", strconv.FormatUint(*d.Bitrate, 10))
	}
	if d.PayloadBytes != nil {
		flag := "--tcp-block"
		if d.Protocol == "udp" {
			flag = "--payload"
		}
		args = append(args, flag, strconv.FormatUint(uint64(*d.PayloadBytes), 10))
	}
	return append(args, "--json")
}

// A native invocation is a single attempt, including provider-owned
// preflight. Never retry via iperf3 on a failed or interrupted invocation.
// Cleanup=reaped describes the owned wrapper, not its descendant tree;
// the retained typed provider receipt describes direct payload-child cleanup.
func (s STLPathSender) Run(ctx context.Context, t protocol.PathTask, receiverProcess string, ready func(string)) (out protocol.PathAttempt) {
	out = protocol.PathAttempt{StartedAt: time.Now().UTC(), Outcome: "unavailable", Reason: "native_workload_unavailable", Cleanup: "not_started", ReceiverProcess: receiverProcess}
	defer func() { out.ObservedAt = time.Now().UTC() }()
	if t.Validate() != nil || t.Role != "sender" || t.Direction.Service != nil || !protocol.ValidDigest(receiverProcess) {
		out.Reason = "invalid_workload_scope"
		return
	}
	if _, ok := ctx.Deadline(); !ok {
		out.Reason = "selected_window_required"
		return
	}
	if ctx.Err() != nil {
		out.Outcome, out.Reason = pathContextOutcome(ctx)
		return
	}
	out.Native = &protocol.PathNativeContext{Executor: protocol.PathSTLExecutor, ArtifactSHA256: s.adapter.Digest, Selection: "stl_native_exact", Before: observePathInterface(t.Endpoint())}
	defer func() {
		out.Native.After = observePathInterface(t.Endpoint())
		if out.Outcome == "completed" {
			attempt, err := protocol.ReadSTLThroughputAttempt(out.Report)
			if err != nil || attempt.ValidateSender(t, out.Native, s.revision) != nil {
				out.Outcome, out.Reason = "unqualified", "native_report_scope_unqualified"
			}
		}
	}()
	if !out.Native.Before.Matches(t.Endpoint()) || out.Native.Before.Index != s.index {
		out.Outcome, out.Reason = "scope_changed", "selected_dependency_changed"
		return
	}
	if verifyBinary(ctx, s.adapter.Binary, s.adapter.Digest) != nil {
		out.Reason = "stl_artifact_unavailable"
		return
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		out.Reason = "process_identity_unavailable"
		return
	}
	cmd := exec.CommandContext(ctx, s.adapter.Binary, s.args(t)...)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	// Prefer the producer's graceful signal path to retain a typed
	// cancellation/child-cleanup receipt. WaitDelay bounds shutdown, not
	// measurement duration. Hard death remains unknown, never re-executed.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	var raw bytes.Buffer
	cmd.Stdout = &raw
	if err := cmd.Start(); err != nil {
		out.Reason = "native_process_start_failed"
		return
	}
	pid := cmd.Process.Pid
	start, _ := peerProcessStart(pid)
	out.Process = protocol.Digest([]byte(fmt.Sprintf("%x:%d:%s", nonce, pid, start)))
	err := cmd.Wait()
	out.Cleanup = "reaped"
	if cmd.ProcessState != nil {
		code := cmd.ProcessState.ExitCode()
		out.Native.ExitCode = &code
	}
	// The provider's documented machine output is redacted. Do not
	// persist arbitrary malformed stdout/stderr from a failed executable.
	if b := raw.Bytes(); json.Valid(b) {
		out.Report = bytes.Clone(b)
		out.ReportSHA256 = protocol.Digest(out.Report)
	}
	if err == nil && len(out.Report) > 0 {
		out.Outcome, out.Reason = "completed", "native_report_captured"
	} else if ctx.Err() != nil {
		out.Outcome, out.Reason = pathContextOutcome(ctx)
	} else {
		out.Reason = "native_process_failed"
	}
	return
}
