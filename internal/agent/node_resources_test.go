package agent

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/evidence"
	"golang.org/x/sys/unix"
)

const nodeCPUFixture = "cpu 18446744073709551615 0 3 40 5 6 7 8 9 10 99\ncpu0 1 2 3 4\ncpu8 1 2 3 4\nintr 7\n"
const nodeMemoryFixture = "MemTotal: 1048576 kB\nMemAvailable: 524288 kB\nMemFree: 0 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\nHugePages_Total: 0\n"
const nodeNetworkHeader = "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n"
const nodeNetworkFixture = nodeNetworkHeader + " eth0: 18446744073709551615 2 0 4 5 6 7 8 9 10 11 12 13 14 15 16\n lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"

func nodeUintIs(p *uint64, want uint64) bool { return p != nil && *p == want }

func TestNodeCPUProjection(t *testing.T) {
	got := parseNodeCPU([]byte(nodeCPUFixture))
	if got.State != "observed" || got.Value == nil {
		t.Fatalf("complete CPU: %+v", got)
	}
	r := got.Value
	if !nodeUintIs(r.LogicalCPUs, 2) || !reflect.DeepEqual(r.LogicalCPUIDs, []uint64{0, 8}) || !nodeUintIs(r.User, math.MaxUint64) ||
		!nodeUintIs(r.Nice, 0) || !nodeUintIs(r.System, 3) || !nodeUintIs(r.Idle, 40) ||
		!nodeUintIs(r.IOWait, 5) || !nodeUintIs(r.IRQ, 6) || !nodeUintIs(r.SoftIRQ, 7) ||
		!nodeUintIs(r.Steal, 8) || !nodeUintIs(r.Guest, 9) || !nodeUintIs(r.GuestNice, 10) {
		t.Fatalf("raw CPU fields changed: %+v", r)
	}
	// Guest fields remain raw (already included in user/nice); no total,
	// utilization, or fabricated optional tick values.
	partial := parseNodeCPU([]byte("cpu 0 -1 broken 99 18446744073709551616\ncpu3 0\n"))
	if partial.State != "partial" || partial.Value == nil || !nodeUintIs(partial.Value.User, 0) ||
		partial.Value.Nice != nil || partial.Value.System != nil || !nodeUintIs(partial.Value.Idle, 99) ||
		partial.Value.IOWait != nil || partial.Value.Guest != nil || !nodeUintIs(partial.Value.LogicalCPUs, 1) {
		t.Fatalf("partial CPU: %+v", partial)
	}
	duplicate := parseNodeCPU([]byte(nodeCPUFixture + "cpu 8 8 8 8\ncpu0 0\n"))
	if duplicate.State != "unknown" || duplicate.Value != nil {
		t.Fatalf("ambiguous aggregate and CPU rows qualified: %+v", duplicate)
	}
	count := parseNodeCPU([]byte(nodeCPUFixture + "cpu0 0\n"))
	if count.State != "partial" || count.Value.LogicalCPUs != nil || len(count.Value.LogicalCPUIDs) != 0 || !nodeUintIs(count.Value.User, math.MaxUint64) {
		t.Fatalf("ambiguous CPU count discarded independent ticks: %+v", count)
	}
	for _, raw := range []string{"", "intr 1\n", "cpu nonsense\n"} {
		if v := parseNodeCPU([]byte(raw)); v.State != "unknown" || v.Value != nil {
			t.Fatalf("missing CPU values became observation: %+v", v)
		}
	}
}

func TestNodeMemoryProjection(t *testing.T) {
	got := parseNodeMemory([]byte(nodeMemoryFixture))
	if got.State != "observed" || got.Value == nil || !nodeUintIs(got.Value.Total, 1<<30) ||
		!nodeUintIs(got.Value.Available, 1<<29) || !nodeUintIs(got.Value.Free, 0) ||
		!nodeUintIs(got.Value.SwapTotal, 0) || !nodeUintIs(got.Value.SwapFree, 0) {
		t.Fatalf("memory unit/zero semantics: %+v", got)
	}
	partial := parseNodeMemory([]byte("MemTotal: 4 kB\nMemFree: 1 MB\nSwapTotal: 18014398509481984 kB\nSwapFree: 0 kB\n"))
	if partial.State != "partial" || partial.Value == nil || !nodeUintIs(partial.Value.Total, 4096) ||
		partial.Value.Available != nil || partial.Value.Free != nil || partial.Value.SwapTotal != nil ||
		!nodeUintIs(partial.Value.SwapFree, 0) {
		t.Fatalf("missing/invalid memory converted to value: %+v", partial)
	}
	dup := parseNodeMemory([]byte(nodeMemoryFixture + "MemTotal: 8 kB\nMemTotal: 9 kB\n"))
	if dup.State != "partial" || dup.Value.Total != nil || !nodeUintIs(dup.Value.Available, 1<<29) {
		t.Fatalf("ambiguous memory field: %+v", dup)
	}
	inconsistent := parseNodeMemory([]byte("MemTotal: 1 kB\nMemAvailable: 2 kB\nMemFree: 0 kB\nSwapTotal: 0 kB\nSwapFree: 1 kB\n"))
	if inconsistent.State != "partial" || inconsistent.Reason != "inconsistent_values" ||
		!nodeUintIs(inconsistent.Value.Available, 2048) || !nodeUintIs(inconsistent.Value.SwapFree, 1024) {
		t.Fatalf("inconsistent source facts lost: %+v", inconsistent)
	}
	if v := parseNodeMemory([]byte("HugePages_Total: 0\n")); v.State != "unknown" || v.Value != nil {
		t.Fatalf("unknown memory became zero: %+v", v)
	}
}

func TestNodeFilesystemProjection(t *testing.T) {
	s := unix.Statfs_t{Type: 0xef53, Bsize: 8192, Frsize: 4096, Blocks: 100, Bfree: 30, Bavail: 20,
		Files: 50, Ffree: 10, Fsid: unix.Fsid{Val: [2]int32{1, 2}}}
	got := projectNodeFilesystem(s)
	if got.State != "observed" || got.Value == nil || !nodeUintIs(got.Value.FragmentBytes, 4096) ||
		!nodeUintIs(got.Value.TotalBytes, 409600) || !nodeUintIs(got.Value.FreeBytes, 122880) ||
		!nodeUintIs(got.Value.AvailableBytes, 81920) || got.Value.Inodes != 50 || got.Value.FreeInodes != 10 ||
		got.Value.FSID != [2]int32{1, 2} || got.Value.FilesystemType != 0xef53 {
		t.Fatalf("filesystem capacity projection: %+v", got)
	}
	s.Frsize = 0
	missing := projectNodeFilesystem(s)
	if missing.State != "partial" || missing.Value.FragmentBytes != nil || missing.Value.TotalBytes != nil ||
		missing.Value.Blocks != 100 || missing.Value.AvailableBlocks != 20 {
		t.Fatalf("unknown fragment size guessed: %+v", missing)
	}
	s.Frsize, s.Blocks, s.Bfree, s.Bavail = 4096, math.MaxUint64, 1, 0
	overflow := projectNodeFilesystem(s)
	if overflow.State != "partial" || overflow.Value.TotalBytes != nil || overflow.Value.Blocks != math.MaxUint64 ||
		!nodeUintIs(overflow.Value.FreeBytes, 4096) || !nodeUintIs(overflow.Value.AvailableBytes, 0) {
		t.Fatalf("overflow discarded valid sibling or fabricated total: %+v", overflow)
	}
	s.Blocks, s.Bfree, s.Bavail = 100, 30, math.MaxUint64
	inconsistent := projectNodeFilesystem(s)
	if inconsistent.State != "partial" || inconsistent.Reason != "inconsistent_values" ||
		inconsistent.Value.AvailableBytes != nil || inconsistent.Value.AvailableBlocks != math.MaxUint64 ||
		!nodeUintIs(inconsistent.Value.FreeBytes, 30*4096) {
		t.Fatalf("unqualified available blocks converted: %+v", inconsistent)
	}
}

func TestNodeNetworkProjection(t *testing.T) {
	got := parseNodeNetwork([]byte(nodeNetworkFixture))
	if got.State != "observed" || got.Value == nil || len(got.Value.Interfaces) != 2 {
		t.Fatalf("complete network: %+v", got)
	}
	eth, lo := got.Value.Interfaces[0], got.Value.Interfaces[1]
	if eth.Name != "eth0" || lo.Name != "lo" || eth.State != "observed" ||
		!nodeUintIs(eth.Ingress.Bytes, math.MaxUint64) || !nodeUintIs(eth.Ingress.Packets, 2) ||
		!nodeUintIs(eth.Ingress.Errors, 0) || !nodeUintIs(eth.Ingress.Dropped, 4) ||
		!nodeUintIs(eth.Egress.Bytes, 9) || !nodeUintIs(eth.Egress.Packets, 10) ||
		!nodeUintIs(eth.Egress.Errors, 11) || !nodeUintIs(eth.Egress.Dropped, 12) ||
		!nodeUintIs(lo.Ingress.Bytes, 0) || !nodeUintIs(lo.Egress.Dropped, 0) {
		t.Fatalf("direction/zero/exactness: %+v %+v", eth, lo)
	}
	// Additional/reordered columns are interpreted from header names.
	reordered := parseNodeNetwork([]byte("Inter-| Receive | Transmit\nface |drop packets future bytes errs|errs bytes drop packets\n x: 4 2 77 1 3 7 5 8 6\n"))
	if reordered.State != "observed" || !nodeUintIs(reordered.Value.Interfaces[0].Ingress.Bytes, 1) ||
		!nodeUintIs(reordered.Value.Interfaces[0].Egress.Bytes, 5) || !nodeUintIs(reordered.Value.Interfaces[0].Egress.Dropped, 8) {
		t.Fatalf("header-selected columns: %+v", reordered)
	}
	partial := parseNodeNetwork([]byte(nodeNetworkFixture + "bad row\n z: 1 2\n y: 1 2 3 4 5 6 7 8 broken 10 11 12 13 14 15 16\n eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"))
	if partial.State != "partial" || partial.Value == nil || len(partial.Value.Interfaces) != 4 {
		t.Fatalf("partial inventory: %+v", partial)
	}
	rows := partial.Value.Interfaces
	if rows[0].Name != "eth0" || rows[0].State != "unknown" || rows[0].Reason != "duplicate_interface_name" ||
		rows[0].Ingress.Bytes != nil || rows[1].Name != "lo" || rows[1].State != "observed" ||
		rows[2].Name != "y" || rows[2].State != "partial" || rows[2].Egress.Bytes != nil ||
		!nodeUintIs(rows[2].Egress.Packets, 10) || rows[3].Name != "z" || rows[3].State != "unknown" {
		t.Fatalf("invalid rows overwrote valid independent evidence: %+v", rows)
	}
	ambiguous := parseNodeNetwork([]byte("Inter-| Receive | Transmit\nface |bytes bytes packets errs drop|bytes packets errs drop\n x: 1 2 3 4 5 6 7 8 9\n"))
	if ambiguous.State != "partial" || ambiguous.Value.Interfaces[0].Ingress.Bytes != nil ||
		!nodeUintIs(ambiguous.Value.Interfaces[0].Ingress.Packets, 3) || !nodeUintIs(ambiguous.Value.Interfaces[0].Egress.Bytes, 6) {
		t.Fatalf("ambiguous header attributed values: %+v", ambiguous)
	}
	for _, raw := range []string{"", "bad\nheader\n x: 0 0\n", "Inter-| Transmit | Receive\nface|bytes|bytes\nx: 1 2\n"} {
		if v := parseNodeNetwork([]byte(raw)); v.State != "unknown" || v.Value != nil {
			t.Fatalf("unverified direction header: %+v", v)
		}
	}
	empty := parseNodeNetwork([]byte(nodeNetworkHeader))
	if empty.State != "observed" || empty.Value == nil || empty.Value.Interfaces == nil || len(empty.Value.Interfaces) != 0 {
		t.Fatalf("observed empty differs from unknown: %+v", empty)
	}
}

func fixtureNodeSource() nodeResourceSource {
	var clock int64
	return nodeResourceSource{
		readFile: func(path string) ([]byte, error) {
			switch path {
			case localBootIDPath:
				return []byte("fixture-boot\n"), nil
			case nodeCPUPath:
				return []byte(nodeCPUFixture), nil
			case nodeMemoryPath:
				return []byte(nodeMemoryFixture), nil
			case nodeNetworkPath:
				return []byte(nodeNetworkFixture), nil
			default:
				return nil, errors.New("unexpected fixture path")
			}
		},
		readlink: func(path string) (string, error) {
			switch path {
			case localNetworkNamespacePath:
				return "net:[1]", nil
			case nodeMountNSPath:
				return "mnt:[2]", nil
			case nodeTimeNSPath:
				return "time:[3]", nil
			default:
				return "", errors.New("unexpected fixture identity")
			}
		},
		statfs: func(_ string, s *unix.Statfs_t) error {
			*s = unix.Statfs_t{Frsize: 4096, Blocks: 100, Bfree: 50, Bavail: 40}
			return nil
		},
		clock: func() (int64, bool) { clock += 10; return clock, true },
	}
}

func TestNodeResourceObservationIsolation(t *testing.T) {
	s := fixtureNodeSource()
	fileCalls := map[string]int{}
	baseRead := s.readFile
	s.readFile = func(p string) ([]byte, error) { fileCalls[p]++; return baseRead(p) }
	linkCalls := map[string]int{}
	baseLink := s.readlink
	s.readlink = func(p string) (string, error) { linkCalls[p]++; return baseLink(p) }
	var paths []string
	baseStat := s.statfs
	s.statfs = func(p string, v *unix.Statfs_t) error { paths = append(paths, p); return baseStat(p, v) }
	got, err := observeNodeResources(context.Background(), "node-a", "epoch-a", []string{"/", "/srv", "/", "relative", "/srv/link/../disk"}, s)
	if err != nil || got.Node != "node-a" || got.Epoch != "epoch-a" || got.ObservedAt.Before(got.StartedAt) ||
		got.BootID.Value == nil || *got.BootID.Value != "fixture-boot" ||
		got.NetworkNamespace.Value == nil || *got.NetworkNamespace.Value != "net:[1]" ||
		got.MountNamespace.Value == nil || *got.MountNamespace.Value != "mnt:[2]" ||
		got.TimeNamespace.Value == nil || *got.TimeNamespace.Value != "time:[3]" ||
		got.CPU.State != "observed" || got.Memory.State != "observed" || got.Network.State != "observed" {
		t.Fatalf("node evidence: %+v err=%v", got, err)
	}
	if got.CPU.Value.CounterWindow == nil || *got.CPU.Value.CounterWindow != (evidence.BootTimeWindow{StartNS: 10, EndNS: 20}) ||
		got.Network.Value.CounterWindow == nil || *got.Network.Value.CounterWindow != (evidence.BootTimeWindow{StartNS: 30, EndNS: 40}) {
		t.Fatal("counter acquisition windows not independent")
	}
	if !reflect.DeepEqual(paths, []string{"/", "/srv", "/srv/link/../disk"}) || len(got.Filesystems) != 4 ||
		got.Filesystems[2].Path != "relative" || got.Filesystems[2].Reading.Reason != "absolute_path_required" ||
		got.Filesystems[2].Reading.Value != nil || got.Filesystems[3].Reading.State != "observed" {
		t.Fatalf("filesystem scope/dedup/order: paths=%v got=%+v", paths, got.Filesystems)
	}
	if !reflect.DeepEqual(fileCalls, map[string]int{localBootIDPath: 2, nodeCPUPath: 1, nodeMemoryPath: 1, nodeNetworkPath: 1}) ||
		!reflect.DeepEqual(linkCalls, map[string]int{localNetworkNamespacePath: 2, nodeMountNSPath: 2, nodeTimeNSPath: 2}) {
		t.Fatalf("duplicate/missing native acquisition: %v %v", fileCalls, linkCalls)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var round evidence.NodeResourceEvidence
	if err = json.Unmarshal(raw, &round); err != nil || !reflect.DeepEqual(round, got) ||
		!nodeUintIs(round.CPU.Value.User, math.MaxUint64) || !nodeUintIs(round.Network.Value.Interfaces[0].Ingress.Bytes, math.MaxUint64) ||
		!nodeUintIs(round.Memory.Value.SwapTotal, 0) {
		t.Fatal("exact evidence JSON round trip", err)
	}
	paths = nil
	if out, err := observeNodeResources(context.Background(), "node-a", "epoch-a", nil, s); err != nil || len(paths) != 0 || out.Filesystems == nil || len(out.Filesystems) != 0 {
		t.Fatal("unsolicited filesystem discovery", err)
	}
}

func TestNodeResourcePartialFailuresAndScope(t *testing.T) {
	s := fixtureNodeSource()
	baseRead := s.readFile
	s.readFile = func(p string) ([]byte, error) {
		if p == nodeMemoryPath {
			return []byte(nodeMemoryFixture), &os.PathError{Op: "read", Path: "private-fixture-input", Err: unix.EACCES}
		}
		return baseRead(p)
	}
	baseLink := s.readlink
	netReads := 0
	s.readlink = func(p string) (string, error) {
		switch p {
		case localNetworkNamespacePath:
			netReads++
			if netReads == 2 {
				return "net:[9]", nil
			}
		case nodeMountNSPath:
			return "", unix.EIO
		case nodeTimeNSPath:
			return "", os.ErrNotExist // kernel/view without optional identity
		}
		return baseLink(p)
	}
	baseStat := s.statfs
	s.statfs = func(p string, v *unix.Statfs_t) error {
		if p == "/bad" {
			return &os.PathError{Op: "statfs", Path: "private-fixture-fs", Err: unix.ENOENT}
		}
		return baseStat(p, v)
	}
	s.clock = func() (int64, bool) { return 0, false }
	got, err := observeNodeResources(context.Background(), "node-a", "epoch-a", []string{"/bad", "/good"}, s)
	if !errors.Is(err, unix.EACCES) || !errors.Is(err, unix.EIO) || !errors.Is(err, unix.ENOENT) ||
		strings.Contains(err.Error(), "private-fixture") || got.CPU.State != "observed" || got.CPU.Value.CounterWindow != nil ||
		got.Network.State != "observed" || got.Network.Value.CounterWindow != nil ||
		got.NetworkNamespace.State != "unknown" || got.NetworkNamespace.Value != nil || got.NetworkNamespace.Reason != "identity_changed" ||
		got.MountNamespace.Failure == nil || got.MountNamespace.Failure.Stage != "observation.node.mount_namespace.before" ||
		got.TimeNamespace.Value != nil || got.TimeNamespace.Reason != "identity_unavailable" || got.TimeNamespace.Failure != nil ||
		got.Memory.Value != nil || got.Memory.Failure == nil || got.Memory.Failure.Stage != "observation.node.memory.read" ||
		got.Memory.Failure.Class != "system" || got.Filesystems[0].Reading.Value != nil ||
		got.Filesystems[0].Reading.Failure == nil || got.Filesystems[0].Reading.Failure.Stage != "observation.node.filesystem.statfs" ||
		got.Filesystems[1].Reading.State != "observed" {
		t.Fatalf("partial evidence or typed failure lost: %+v err=%v", got, err)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "private-fixture") {
		t.Fatal("untrusted native error leaked into evidence")
	}
}

func TestNodeResourceCancellationRetainsCompletedReads(t *testing.T) {
	s := fixtureNodeSource()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	baseRead := s.readFile
	var readPaths []string
	s.readFile = func(p string) ([]byte, error) {
		readPaths = append(readPaths, p)
		b, e := baseRead(p)
		if p == nodeCPUPath {
			cancel()
		}
		return b, e
	}
	s.statfs = func(string, *unix.Statfs_t) error { t.Fatal("filesystem read after cancellation"); return nil }
	got, err := observeNodeResources(ctx, "node-a", "epoch-a", []string{"/"}, s)
	if !errors.Is(err, context.Canceled) || got.CPU.State != "observed" || got.CPU.Value.CounterWindow == nil ||
		got.Memory.Reason != "context_done" || got.Network.Reason != "context_done" ||
		got.Filesystems[0].Reading.Reason != "context_done" || got.BootID.Value != nil ||
		got.NetworkNamespace.Value != nil || got.MountNamespace.Value != nil || got.TimeNamespace.Value != nil ||
		!reflect.DeepEqual(readPaths, []string{localBootIDPath, nodeCPUPath}) {
		t.Fatalf("cancellation lost evidence or started more I/O: %+v reads=%v err=%v", got, readPaths, err)
	}
}

// Opt-in on the authorized worker host. No namespace changes, shell commands,
// privileged access, network traffic, or actual managed resource effects.
func TestNativeNodeResourceEvidence(t *testing.T) {
	if os.Getenv("NODRIX_TEST_NATIVE_NODE_RESOURCES") != "1" {
		t.Skip("requires explicit native host validation")
	}
	ctx := context.Background()
	path := t.TempDir()
	j, err := Open(ctx, filepath.Join(path, "journal.db"), "native-node", "native-epoch", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	before, err := j.Outbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got, err := j.ObserveNodeResources(ctx, []string{path, "/", path})
	if err != nil || got.Node != "native-node" || got.Epoch != "native-epoch" || got.BootID.Value == nil ||
		got.NetworkNamespace.Value == nil || got.MountNamespace.Value == nil ||
		got.CPU.State != "observed" || got.CPU.Value == nil || got.CPU.Value.LogicalCPUs == nil || *got.CPU.Value.LogicalCPUs == 0 ||
		got.CPU.Value.CounterWindow == nil || got.Memory.State != "observed" || got.Memory.Value.Total == nil || *got.Memory.Value.Total == 0 ||
		got.Network.State != "observed" || got.Network.Value.CounterWindow == nil || len(got.Network.Value.Interfaces) == 0 ||
		len(got.Filesystems) != 2 {
		t.Fatalf("native observation unavailable on this test host: cpu=%s memory=%s network=%s scope=%s/%s/%s filesystems=%d err=%v",
			got.CPU.State, got.Memory.State, got.Network.State, got.BootID.State, got.NetworkNamespace.State, got.MountNamespace.State, len(got.Filesystems), err)
	}
	for _, fs := range got.Filesystems {
		var actual unix.Statfs_t
		if err := unix.Statfs(fs.Path, &actual); err != nil {
			t.Fatal(err)
		}
		r := fs.Reading.Value
		if fs.Reading.State != "observed" || r == nil || r.FSID != actual.Fsid.Val || r.FilesystemType != int64(actual.Type) ||
			!nodeUintIs(r.FragmentBytes, uint64(actual.Frsize)) || r.TotalBytes == nil {
			t.Fatal("native filesystem identity/capacity not qualified")
		}
	}
	after, err := j.Outbox(ctx)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("node observation changed outbox", err)
	}
	for _, table := range []string{"resources", "claims", "operations"} {
		var count int
		if err := j.db.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&count); err != nil || count != 0 {
			t.Fatal("node observation changed journal table", table, count, err)
		}
	}
	t.Logf("actual Linux procfs CPU/memory/network, %d interface rows, %d requested filesystems, boot/net/mount identity and independent acquisition windows; journal unchanged", len(got.Network.Value.Interfaces), len(got.Filesystems))
}

func TestNodeResourceNativeByteIdentities(t *testing.T) {
	// Kernel interface names and caller-selected paths are byte strings.
	// Preserve exact identities across JSON, including valid non-ASCII
	// whitespace and invalid UTF-8. Never merge them via replacement.
	const asciiRow = ": 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
	rawName := "if\xff"
	unicodeName := "\u00a0if"
	rawPath := "/fixture/\xff"
	s := fixtureNodeSource()
	baseRead := s.readFile
	s.readFile = func(path string) ([]byte, error) {
		if path == nodeNetworkPath {
			return []byte(nodeNetworkHeader + " " + rawName + asciiRow + " " + unicodeName + asciiRow), nil
		}
		return baseRead(path)
	}
	baseStat := s.statfs
	s.statfs = func(path string, stat *unix.Statfs_t) error {
		if path != rawPath {
			t.Fatal("native path altered")
		}
		return baseStat(path, stat)
	}
	got, err := observeNodeResources(context.Background(), "node-a", "epoch-a", []string{rawPath}, s)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var round evidence.NodeResourceEvidence
	if err = json.Unmarshal(raw, &round); err != nil || !reflect.DeepEqual(round, got) {
		t.Fatal("byte identities lost during round trip", err)
	}
	rows := round.Network.Value.Interfaces
	if round.Network.State != "observed" || len(rows) != 2 || rows[0].Name != "" || string(rows[0].NameBytes) != rawName ||
		rows[1].Name != unicodeName || rows[1].NameBytes != nil || round.Filesystems[0].Path != "" ||
		string(round.Filesystems[0].PathBytes) != rawPath {
		t.Fatal("ambiguous native names or paths")
	}
}

func TestNodeInterfaceIdentityBracketing(t *testing.T) {
	s := fixtureNodeSource()
	calls := 0
	s.interfaces = func() ([]net.Interface, error) {
		calls++
		if calls == 1 {
			return []net.Interface{{Name: "eth0", Index: 7}, {Name: "lo", Index: 1}}, nil
		}
		return []net.Interface{{Name: "eth0", Index: 8}, {Name: "lo", Index: 1}}, nil
	}
	got, err := observeNodeResources(context.Background(), "node-a", "epoch-a", nil, s)
	if err != nil || calls != 2 || got.Network.State != "observed" || got.Network.Value.Interfaces[0].IfIndex != nil ||
		got.Network.Value.Interfaces[0].IdentityReason != "interface_index_changed" ||
		got.Network.Value.Interfaces[1].IfIndex == nil || *got.Network.Value.Interfaces[1].IfIndex != 1 {
		t.Fatal(got.Network, err, calls)
	}
	s.interfaces = func() ([]net.Interface, error) {
		return []net.Interface{{Name: "eth0", Index: 7}, {Name: "other", Index: 7}, {Name: "lo", Index: 1}}, nil
	}
	got, err = observeNodeResources(context.Background(), "node-a", "epoch-a", nil, s)
	if err != nil || got.Network.Value.Interfaces[0].IfIndex != nil || got.Network.Value.Interfaces[0].IdentityReason != "interface_index_unavailable" || got.Network.Value.Interfaces[0].Ingress.Bytes == nil {
		t.Fatal("ambiguous index erased raw counters or qualified identity", got.Network, err)
	}
	s.interfaces = func() ([]net.Interface, error) { return nil, unix.EIO }
	got, err = observeNodeResources(context.Background(), "node-a", "epoch-a", nil, s)
	if !errors.Is(err, unix.EIO) || got.Network.Value.IndexBeforeFailure == nil || got.Network.Value.IndexAfterFailure == nil ||
		got.Network.Value.Interfaces[0].IfIndex != nil || got.Network.Value.Interfaces[0].Ingress.Bytes == nil {
		t.Fatal("optional identity failure lost raw evidence or diagnostic", got.Network, err)
	}
}
