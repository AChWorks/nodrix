package agent

import (
	"context"
	"errors"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
)

const (
	nodeCPUPath     = "/proc/stat"
	nodeMemoryPath  = "/proc/meminfo"
	nodeNetworkPath = "/proc/net/dev"
	nodeMountNSPath = "/proc/self/ns/mnt"
	nodeTimeNSPath  = "/proc/self/ns/time"
)

// This is an on-demand local observation, not a second telemetry worker.
// Only caller-selected absolute filesystem paths are inspected; nil/empty
// paths intentionally request no filesystem reads. No journal transaction,
// claim, operation lock, external process or network probe is involved.
func (j *Journal) ObserveNodeResources(ctx context.Context, filesystemPaths []string) (evidence.NodeResourceEvidence, error) {
	return observeNativeNodeResources(ctx, j.node, j.epoch, filesystemPaths)
}

// This helper deliberately has no journal dependency. The collector can
// isolate one blocked native acquisition without retaining the journal.
func observeNativeNodeResources(ctx context.Context, node, epoch string, paths []string) (evidence.NodeResourceEvidence, error) {
	return observeNodeResources(ctx, node, epoch, paths, nodeResourceSource{
		readFile: os.ReadFile, readlink: os.Readlink, statfs: unix.Statfs, clock: evidence.BootTimeNS, interfaces: net.Interfaces,
	})
}

// Native I/O seams for deterministic incomplete/failure/identity tests.
// Production uses only the Linux procfs view and statfs.
type nodeResourceSource struct {
	readFile   func(string) ([]byte, error)
	readlink   func(string) (string, error)
	statfs     func(string, *unix.Statfs_t) error
	clock      func() (int64, bool)
	interfaces func() ([]net.Interface, error)
}

func unobserved[T any](reason string) evidence.ResourceReading[T] {
	return evidence.ResourceReading[T]{State: "unknown", Reason: reason}
}

func observedFields[T any](v T, have, want int) evidence.ResourceReading[T] {
	switch {
	case have == 0:
		return unobserved[T]("fields_missing_or_invalid")
	case have < want:
		return evidence.ResourceReading[T]{State: "partial", Reason: "fields_missing_or_invalid", Value: &v}
	default:
		return evidence.ResourceReading[T]{State: "observed", Value: &v}
	}
}

// Classify each native failure separately, not by stringifying a joined
// error or input-bearing paths/content. The returned joined error retains
// the underlying typed causes for callers that need them.
func nodeReadFailure[T any](stage string, err error, failures *[]error) evidence.ResourceReading[T] {
	wrapped := diagnostic.Wrap(stage, err)
	*failures = append(*failures, wrapped)
	detail := diagnostic.Describe(wrapped)
	return evidence.ResourceReading[T]{State: "unknown", Reason: "read_failed", Failure: &detail}
}

// The optional window is measured around native I/O, not parsing or
// other resource reads. A clock failure does not invalidate raw counters.
func readNodeProc[T any](ctx context.Context, source nodeResourceSource, path, stage string, decode func([]byte) evidence.ResourceReading[T], window func(*T, *evidence.BootTimeWindow), failures *[]error) evidence.ResourceReading[T] {
	if ctx.Err() != nil {
		return unobserved[T]("context_done")
	}
	var start, end int64
	var startOK, endOK bool
	if window != nil {
		start, startOK = source.clock()
		if ctx.Err() != nil {
			return unobserved[T]("context_done")
		}
	}
	raw, err := source.readFile(path)
	if window != nil {
		end, endOK = source.clock()
	}
	if err != nil {
		return nodeReadFailure[T](stage, err, failures)
	}
	out := decode(raw)
	if window != nil && out.Value != nil && startOK && endOK && start >= 0 && end >= start {
		window(out.Value, &evidence.BootTimeWindow{StartNS: start, EndNS: end})
	}
	return out
}

func readNodeIdentity(ctx context.Context, read func() (string, error), stage string, failures *[]error) evidence.ResourceReading[string] {
	if ctx.Err() != nil {
		return unobserved[string]("context_done")
	}
	value, err := read()
	if err != nil {
		return nodeReadFailure[string](stage, err, failures)
	}
	if value == "" {
		return unobserved[string]("identity_unavailable")
	}
	return evidence.ResourceReading[string]{State: "observed", Value: &value}
}

func confirmNodeIdentity(ctx context.Context, before evidence.ResourceReading[string], read func() (string, error), stage string, failures *[]error) evidence.ResourceReading[string] {
	if before.Value == nil {
		return before
	}
	after := readNodeIdentity(ctx, read, stage, failures)
	if after.Value == nil {
		return after
	}
	if *before.Value != *after.Value {
		return unobserved[string]("identity_changed")
	}
	return before
}

func observeNodeResources(ctx context.Context, node, epoch string, paths []string, source nodeResourceSource) (out evidence.NodeResourceEvidence, err error) {
	out = evidence.NodeResourceEvidence{Node: node, Epoch: epoch, Resource: protocol.TelemetryNodeResource, StartedAt: time.Now().UTC(),
		Filesystems: []evidence.NodeFilesystemObservation{}}
	defer func() { out.ObservedAt = time.Now().UTC() }()
	var failures []error
	boot := func() (string, error) { return readBootID(source.readFile) }
	netNS := func() (string, error) { return source.readlink(localNetworkNamespacePath) }
	mountNS := func() (string, error) { return source.readlink(nodeMountNSPath) }
	timeNS := func() (string, error) {
		v, err := source.readlink(nodeTimeNSPath)
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return v, err
	}
	out.BootID = readNodeIdentity(ctx, boot, "observation.node.boot.before", &failures)
	out.NetworkNamespace = readNodeIdentity(ctx, netNS, "observation.node.network_namespace.before", &failures)
	out.MountNamespace = readNodeIdentity(ctx, mountNS, "observation.node.mount_namespace.before", &failures)
	out.TimeNamespace = readNodeIdentity(ctx, timeNS, "observation.node.time_namespace.before", &failures)
	out.CPU = readNodeProc(ctx, source, nodeCPUPath, "observation.node.cpu.read", parseNodeCPU,
		func(r *evidence.NodeCPUReading, w *evidence.BootTimeWindow) { r.CounterWindow = w }, &failures)
	out.Memory = readNodeProc(ctx, source, nodeMemoryPath, "observation.node.memory.read", parseNodeMemory, nil, &failures)
	// Index snapshots bracket the procfs inventory, not the whole sample.
	beforeIndices, beforeFailure := nodeInterfaceIndices(ctx, source, &failures)
	out.Network = readNodeProc(ctx, source, nodeNetworkPath, "observation.node.network.read", parseNodeNetwork,
		func(r *evidence.NodeNetworkReading, w *evidence.BootTimeWindow) { r.CounterWindow = w }, &failures)
	if out.Network.Value != nil {
		afterIndices, afterFailure := nodeInterfaceIndices(ctx, source, &failures)
		out.Network.Value.IndexBeforeFailure, out.Network.Value.IndexAfterFailure = beforeFailure, afterFailure
		for i := range out.Network.Value.Interfaces {
			row := &out.Network.Value.Interfaces[i]
			name := row.Name
			if len(row.NameBytes) != 0 {
				name = string(row.NameBytes)
			}
			a, b := beforeIndices[name], afterIndices[name]
			switch {
			case a <= 0 || b <= 0:
				row.IdentityReason = "interface_index_unavailable"
			case a != b:
				row.IdentityReason = "interface_index_changed"
			default:
				row.IfIndex = &a
			}
		}
	}
	seen := map[string]bool{}
	for _, path := range paths {
		// Exact repeats need no second filesystem syscall. Do not clean
		// or canonicalize paths: symlink/.. traversal can change meaning.
		if seen[path] {
			continue
		}
		seen[path] = true
		var reading evidence.ResourceReading[evidence.NodeFilesystemReading]
		switch {
		case ctx.Err() != nil:
			reading = unobserved[evidence.NodeFilesystemReading]("context_done")
		case !filepath.IsAbs(path):
			reading = unobserved[evidence.NodeFilesystemReading]("absolute_path_required")
		default:
			var stat unix.Statfs_t
			if e := source.statfs(path, &stat); e != nil {
				reading = nodeReadFailure[evidence.NodeFilesystemReading]("observation.node.filesystem.statfs", e, &failures)
			} else {
				reading = projectNodeFilesystem(stat)
			}
		}
		text, raw := nativeTextIdentity(path)
		out.Filesystems = append(out.Filesystems, evidence.NodeFilesystemObservation{Path: text, PathBytes: raw, Reading: reading})
	}
	out.BootID = confirmNodeIdentity(ctx, out.BootID, boot, "observation.node.boot.after", &failures)
	out.NetworkNamespace = confirmNodeIdentity(ctx, out.NetworkNamespace, netNS, "observation.node.network_namespace.after", &failures)
	out.MountNamespace = confirmNodeIdentity(ctx, out.MountNamespace, mountNS, "observation.node.mount_namespace.after", &failures)
	out.TimeNamespace = confirmNodeIdentity(ctx, out.TimeNamespace, timeNS, "observation.node.time_namespace.after", &failures)
	// Cancellation is cooperative between native syscalls. Do not
	// discard completed readings or launch an unbounded async statfs.
	if ctx.Err() != nil {
		failures = append(failures, ctx.Err())
	}
	return out, errors.Join(failures...)
}

// net.Interfaces reads the current Linux link inventory without a
// separate process or probe. Missing or contradictory identities do not
// erase the original procfs counters. Index reuse between observations
// remains possible; consumers may infer, never certify, continuity.
func nodeInterfaceIndices(ctx context.Context, source nodeResourceSource, failures *[]error) (map[string]int, *diagnostic.Details) {
	if source.interfaces == nil || ctx.Err() != nil {
		return nil, nil
	}
	list, err := source.interfaces()
	if err != nil {
		wrapped := diagnostic.Wrap("observation.node.network.identity", err)
		*failures = append(*failures, wrapped)
		detail := diagnostic.Describe(wrapped)
		return nil, &detail
	}
	names, indices := make(map[string]int, len(list)), make(map[int]int, len(list))
	for _, row := range list {
		names[row.Name]++
		indices[row.Index]++
	}
	out := make(map[string]int, len(list))
	for _, row := range list {
		if row.Name != "" && row.Index > 0 && names[row.Name] == 1 && indices[row.Index] == 1 {
			out[row.Name] = row.Index
		}
	}
	return out, nil
}

func nativeTextIdentity(raw string) (string, []byte) {
	if utf8.ValidString(raw) {
		return raw, nil
	}
	return "", []byte(raw)
}

func nativeUint(raw string) *uint64 {
	v, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return nil
	}
	return &v
}

func checkedProduct(a, b uint64) *uint64 {
	if b == 0 || a > math.MaxUint64/b {
		return nil
	}
	v := a * b
	return &v
}

func presentFields(fields ...*uint64) int {
	n := 0
	for _, v := range fields {
		if v != nil {
			n++
		}
	}
	return n
}

func parseNodeCPU(raw []byte) evidence.ResourceReading[evidence.NodeCPUReading] {
	r := evidence.NodeCPUReading{Source: "linux_proc_stat"}
	fields := []**uint64{&r.User, &r.Nice, &r.System, &r.Idle, &r.IOWait, &r.IRQ, &r.SoftIRQ, &r.Steal, &r.Guest, &r.GuestNice}
	aggregateSeen, aggregateAmbiguous, cpusAmbiguous := false, false, false
	cpus := map[uint64]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] == "cpu" {
			if aggregateSeen {
				aggregateAmbiguous = true
				continue
			}
			aggregateSeen = true
			for i, field := range fields {
				if i+1 < len(f) {
					*field = nativeUint(f[i+1])
				}
			}
		} else if suffix, ok := strings.CutPrefix(f[0], "cpu"); ok {
			id := nativeUint(suffix)
			if id == nil || cpus[*id] {
				cpusAmbiguous = true
			} else {
				cpus[*id] = true
			}
		}
	}
	if aggregateAmbiguous {
		for _, field := range fields {
			*field = nil
		}
	}
	if !cpusAmbiguous && len(cpus) > 0 {
		n := uint64(len(cpus))
		r.LogicalCPUs = &n
		for id := range cpus {
			r.LogicalCPUIDs = append(r.LogicalCPUIDs, id)
		}
		sort.Slice(r.LogicalCPUIDs, func(i, j int) bool { return r.LogicalCPUIDs[i] < r.LogicalCPUIDs[j] })
	}
	have := presentFields(r.LogicalCPUs)
	for _, field := range fields {
		have += presentFields(*field)
	}
	return observedFields(r, have, len(fields)+1)
}

func parseNodeMemory(raw []byte) evidence.ResourceReading[evidence.NodeMemoryReading] {
	r := evidence.NodeMemoryReading{Source: "linux_proc_meminfo"}
	fields := map[string]**uint64{
		"MemTotal": &r.Total, "MemAvailable": &r.Available, "MemFree": &r.Free,
		"SwapTotal": &r.SwapTotal, "SwapFree": &r.SwapFree,
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		name, value, ok := strings.Cut(line, ":")
		target := fields[name]
		if !ok || target == nil {
			continue
		}
		if seen[name] {
			*target = nil
			continue
		}
		seen[name] = true
		parts := strings.Fields(value)
		if len(parts) == 2 && parts[1] == "kB" {
			if n := nativeUint(parts[0]); n != nil {
				*target = checkedProduct(*n, 1024)
			}
		}
	}
	out := observedFields(r, presentFields(r.Total, r.Available, r.Free, r.SwapTotal, r.SwapFree), len(fields))
	greater := func(a, b *uint64) bool { return a != nil && b != nil && *a > *b }
	if greater(r.Available, r.Total) || greater(r.Free, r.Total) || greater(r.SwapFree, r.SwapTotal) {
		out.State, out.Reason = "partial", "inconsistent_values"
	}
	return out
}

func projectNodeFilesystem(stat unix.Statfs_t) evidence.ResourceReading[evidence.NodeFilesystemReading] {
	r := evidence.NodeFilesystemReading{Source: "linux_statfs", FilesystemType: int64(stat.Type), FSID: stat.Fsid.Val,
		Blocks: uint64(stat.Blocks), FreeBlocks: uint64(stat.Bfree), AvailableBlocks: uint64(stat.Bavail),
		Inodes: uint64(stat.Files), FreeInodes: uint64(stat.Ffree)}
	out := evidence.ResourceReading[evidence.NodeFilesystemReading]{State: "observed", Value: &r}
	if stat.Frsize > 0 {
		size := uint64(stat.Frsize)
		r.FragmentBytes = &size
		r.TotalBytes = checkedProduct(r.Blocks, size)
		if r.FreeBlocks <= r.Blocks {
			r.FreeBytes = checkedProduct(r.FreeBlocks, size)
		}
		if r.AvailableBlocks <= r.FreeBlocks && r.AvailableBlocks <= r.Blocks {
			r.AvailableBytes = checkedProduct(r.AvailableBlocks, size)
		}
	}
	if presentFields(r.TotalBytes, r.FreeBytes, r.AvailableBytes) < 3 {
		out.State, out.Reason = "partial", "byte_conversion_unavailable"
	}
	if r.FreeBlocks > r.Blocks || r.AvailableBlocks > r.FreeBlocks || r.FreeInodes > r.Inodes {
		out.State, out.Reason = "partial", "inconsistent_values"
	}
	return out
}

// The procfs header separates receive/transmit columns. Resolve the
// selected names rather than guessing offsets when the inventory changes.
type nodeNetworkColumns struct {
	width    int
	selected [4]int
}

func networkColumns(raw string) nodeNetworkColumns {
	f := strings.Fields(raw)
	c := nodeNetworkColumns{width: len(f), selected: [4]int{-1, -1, -1, -1}}
	for i, name := range []string{"bytes", "packets", "errs", "drop"} {
		for j, column := range f {
			if column != name {
				continue
			}
			if c.selected[i] >= 0 {
				c.selected[i] = -1
				break
			}
			c.selected[i] = j
		}
	}
	return c
}

func (c nodeNetworkColumns) direction(f []string) (r evidence.NodeNetworkDirection, have int) {
	fields := []**uint64{&r.Bytes, &r.Packets, &r.Errors, &r.Dropped}
	for i, index := range c.selected {
		if index >= 0 {
			*fields[i] = nativeUint(f[index])
			have += presentFields(*fields[i])
		}
	}
	return r, have
}

func parseNodeNetwork(raw []byte) evidence.ResourceReading[evidence.NodeNetworkReading] {
	lines := strings.Split(string(raw), "\n")
	if len(lines) < 2 {
		return unobserved[evidence.NodeNetworkReading]("inventory_header_unavailable")
	}
	directions, columns := strings.Split(lines[0], "|"), strings.Split(lines[1], "|")
	if len(directions) != 3 || len(columns) != 3 || strings.TrimSpace(directions[0]) != "Inter-" ||
		strings.TrimSpace(directions[1]) != "Receive" || strings.TrimSpace(directions[2]) != "Transmit" ||
		strings.TrimSpace(columns[0]) != "face" {
		return unobserved[evidence.NodeNetworkReading]("inventory_header_unavailable")
	}
	rx, tx := networkColumns(columns[1]), networkColumns(columns[2])
	if rx.width == 0 || tx.width == 0 {
		return unobserved[evidence.NodeNetworkReading]("inventory_header_unavailable")
	}
	r := evidence.NodeNetworkReading{Source: "linux_proc_net_dev", Interfaces: []evidence.NodeInterfaceReading{}}
	out := evidence.ResourceReading[evidence.NodeNetworkReading]{State: "observed", Value: &r}
	incomplete := false
	for _, c := range []nodeNetworkColumns{rx, tx} {
		for _, index := range c.selected {
			incomplete = incomplete || index < 0
		}
	}
	byName := map[string]evidence.NodeInterfaceReading{}
	for _, line := range lines[2:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		i := strings.LastIndexByte(line, ':')
		if i < 0 {
			incomplete = true
			continue
		}
		// procfs pads interface names with ASCII spaces. Do not strip
		// Unicode whitespace or change arbitrary Linux name bytes.
		name := strings.TrimLeft(line[:i], " ")
		if name == "" || strings.ContainsAny(name, " \t\r\n\v\f:/") {
			incomplete = true
			continue
		}
		text, rawName := nativeTextIdentity(name)
		row := evidence.NodeInterfaceReading{Name: text, NameBytes: rawName, State: "unknown"}
		f := strings.Fields(line[i+1:])
		if _, exists := byName[name]; exists {
			row.Reason = "duplicate_interface_name"
		} else if len(f) != rx.width+tx.width {
			row.Reason = "column_count_mismatch"
		} else {
			var a, b int
			row.Ingress, a = rx.direction(f[:rx.width])
			row.Egress, b = tx.direction(f[rx.width:])
			switch a + b {
			case 0:
				row.Reason = "fields_missing_or_invalid"
			case 8:
				row.State = "observed"
			default:
				row.State, row.Reason = "partial", "fields_missing_or_invalid"
			}
		}
		incomplete = incomplete || row.State != "observed"
		byName[name] = row
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		r.Interfaces = append(r.Interfaces, byName[name])
	}
	if incomplete {
		out.State, out.Reason = "partial", "inventory_incomplete"
	}
	return out
}
