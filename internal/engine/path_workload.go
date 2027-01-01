package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// PathRunner owns only the one foreground native measurement process.
// It neither installs a listener service nor mutates routes/MTU. Optional
// absolute binary overrides reuse compatible installed native tools.
type PathRunner struct {
	IPerf    string `json:"iperf3,omitempty"`
	SS       string `json:"ss,omitempty"`
	services *serviceListeners
}

func pathBinary(selected, name string) (string, error) {
	if selected != "" {
		if !filepath.IsAbs(selected) {
			return "", errors.New("absolute native tool path required")
		}
		return selected, nil
	}
	return exec.LookPath(name)
}

// IPerf3Available follows the same selection as Run without invoking the
// executable. An explicit override is authoritative even when missing.
func (r PathRunner) IPerf3Available() bool {
	path, err := pathBinary(r.IPerf, "iperf3")
	if err == nil && r.IPerf != "" {
		_, err = exec.LookPath(path)
	}
	return err == nil
}

func pathArgs(t protocol.PathTask) []string {
	e, d := t.Endpoint(), t.Direction
	args := []string{"-J", "-i", "0", "-B", e.Address, "-p", strconv.Itoa(int(d.Port))}
	a, _ := protocol.ParseProbeAddress(e.Address)
	if a.Is4() {
		args = append(args, "-4")
	} else {
		args = append(args, "-6")
	}
	if e.Interface != "" {
		args = append(args, "--bind-dev", e.Interface)
	}
	if t.Role == "receiver" {
		return append(args, "-s", "-1")
	}
	args = append(args, "-c", d.Receiver.Address, "-t", strconv.FormatUint(uint64(d.DurationSeconds), 10), "-P", strconv.FormatUint(uint64(d.Streams), 10))
	if d.Protocol == "udp" {
		args = append(args, "-u")
	}
	if d.Bitrate != nil {
		args = append(args, "-b", strconv.FormatUint(*d.Bitrate, 10))
	}
	if d.PayloadBytes != nil {
		args = append(args, "-l", strconv.FormatUint(uint64(*d.PayloadBytes), 10))
	}
	return args
}

func ownedPathListener(raw string, pid int, endpoint protocol.PathEndpoint, port uint16) bool {
	expected, err := protocol.ParseProbeAddress(endpoint.Address)
	if err != nil {
		return false
	}
	found := false
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "LISTEN" {
			continue
		}
		// iproute2 may print device scope outside IPv6 brackets
		// or append it to an IPv4 address, which netip rejects.
		endpointText := f[3]
		zone := ""
		if i := strings.Index(endpointText, "]%"); i >= 0 {
			if j := strings.LastIndexByte(endpointText, ':'); j > i+2 {
				zone, endpointText = endpointText[i+2:j], endpointText[:i+1]+endpointText[j:]
			}
		}
		host, portText, err := net.SplitHostPort(endpointText)
		if err != nil {
			continue
		}
		if h, z, ok := strings.Cut(host, "%"); ok {
			host, zone = h, z
		}
		a, err := netip.ParseAddr(host)
		if err != nil || portText != strconv.Itoa(int(port)) || a.Unmap().WithZone("") != expected.WithZone("") {
			continue
		}
		if zone != "" && endpoint.Interface != "" && zone != endpoint.Interface {
			return false
		}
		if listenerOwner(line, pid) != "verified" {
			return false
		}
		found = true
	}
	return found
}

// Observe only the requested local attachment. No route lookup, kernel
// tuning or guessed path MTU. Missing evidence remains unknown.
func observePathInterface(e protocol.PathEndpoint) *protocol.PathInterfaceObservation {
	if e.Interface == "" {
		return nil
	}
	i, err := net.InterfaceByName(e.Interface)
	if err != nil || i.Index <= 0 || i.MTU <= 0 {
		return nil
	}
	return &protocol.PathInterfaceObservation{Name: i.Name, Index: i.Index, MTU: i.MTU, ObservedAt: time.Now().UTC()}
}

// Ready only follows exact owned socket readback; probing the TCP port
// would consume an iperf3 one-off receiver and is deliberately avoided.
// The caller must provide the selected run's cancellation/deadline.
func (r PathRunner) Run(ctx context.Context, t protocol.PathTask, receiverProcess string, ready func(string)) (out protocol.PathAttempt) {
	if t.Direction.Service != nil {
		return r.runService(ctx, t, receiverProcess, ready)
	}
	out = protocol.PathAttempt{StartedAt: time.Now().UTC(), Outcome: "unavailable", Reason: "native_workload_unavailable", Cleanup: "not_started", ReceiverProcess: receiverProcess}
	defer func() { out.ObservedAt = time.Now().UTC() }()
	if t.Validate() != nil || t.Role == "sender" && !protocol.ValidDigest(receiverProcess) || t.Role == "receiver" && receiverProcess != "" {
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
	bin, err := pathBinary(r.IPerf, "iperf3")
	if err != nil {
		out.Reason = "iperf3_unavailable"
		return
	}
	ss := ""
	if t.Role == "receiver" {
		ss, err = pathBinary(r.SS, "ss")
		if err != nil {
			out.Reason = "listener_observer_unavailable"
			return
		}
	}
	out.Native = &protocol.PathNativeContext{Executor: "iperf3", Selection: "generic_native", Before: observePathInterface(t.Endpoint())}
	defer func() { out.Native.After = observePathInterface(t.Endpoint()) }()
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		out.Reason = "process_identity_unavailable"
		return
	}
	op, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(op, bin, pathArgs(t)...)
	// On Linux Pdeathsig refers to the creating thread. Keep that thread
	// alive until Wait completes; parent death stops the exact child, not
	// an unrelated process with a reused PID. systemd also owns the cgroup.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	var raw bytes.Buffer
	cmd.Stdout = &raw
	// Native stderr can include unrelated host details. Only stable
	// diagnostic reason codes enter the operation receipt.
	if err = cmd.Start(); err != nil {
		out.Reason = "native_process_start_failed"
		return
	}
	pid := cmd.Process.Pid
	start, startErr := peerProcessStart(pid)
	out.Process = protocol.Digest([]byte(fmt.Sprintf("%x:%d:%s", nonce, pid, start)))
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	waited := false
	var waitErr error
	if t.Role == "receiver" {
		if startErr != nil {
			out.Reason = "native_process_identity_unavailable"
			cancel()
		} else {
			timer := time.NewTicker(25 * time.Millisecond)
			defer timer.Stop()
			for {
				before, be := peerProcessStart(pid)
				if be == nil && before == start {
					listeners, se := exec.CommandContext(op, ss, "-H", "-lntp", "sport", "=", ":"+strconv.Itoa(int(t.Direction.Port))).Output()
					after, ae := peerProcessStart(pid)
					if se == nil && ae == nil && after == start && ownedPathListener(string(listeners), pid, t.Endpoint(), t.Direction.Port) {
						if ready != nil {
							ready(out.Process)
						}
						break
					}
					if se != nil && op.Err() == nil {
						out.Reason = "listener_observation_failed"
						cancel()
						break
					}
				}
				select {
				case waitErr = <-done:
					waited = true
				case <-op.Done():
				case <-timer.C:
					continue
				}
				break
			}
		}
	}
	if !waited {
		waitErr = <-done
	}
	out.Cleanup = "reaped"
	if cmd.ProcessState != nil {
		n := cmd.ProcessState.ExitCode()
		out.Native.ExitCode = &n
	}
	if raw.Len() != 0 {
		out.Report = raw.Bytes()
		out.ReportSHA256 = protocol.Digest(out.Report)
	}
	if waitErr == nil && len(out.Report) != 0 {
		// A native exit is not the final qualification. The evidence decoder
		// checks exact role, cookie, endpoints, workload and receiver totals.
		out.Outcome, out.Reason = "completed", "native_report_captured"
	} else if ctx.Err() != nil {
		out.Outcome, out.Reason = pathContextOutcome(ctx)
	} else if out.Reason == "native_workload_unavailable" {
		out.Reason = "native_process_failed"
	}
	return
}
func pathContextOutcome(ctx context.Context) (string, string) {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "timeout", "selected_window_elapsed"
	}
	return "canceled", "context_canceled"
}
