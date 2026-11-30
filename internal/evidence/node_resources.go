package evidence

import (
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// ResourceReading is one advisory native observation. "observed" means
// the selected fields were read, not that the resource is healthy.
// Partial readings retain valid fields; unknown has no usable value.
type ResourceReading[T any] struct {
	State   string              `json:"state"`
	Reason  string              `json:"reason,omitempty"`
	Value   *T                  `json:"value,omitempty"`
	Failure *diagnostic.Details `json:"failure,omitempty"`
}

// NodeResourceEvidence describes the Agent's current Linux view, not
// necessarily the physical host or its cgroup allowance. The sequential
// acquisition window is not atomic. Scope IDs are retained only when
// both boundary observations agree. No rates, aggregate network totals,
// peer/service health, or automatic sampling policy are inferred.
type NodeResourceEvidence struct {
	Node             string                              `json:"node"`
	Epoch            string                              `json:"epoch"`
	Resource         string                              `json:"resource"`
	CounterSeries    string                              `json:"counter_series,omitempty"`
	CounterSequence  uint64                              `json:"counter_sequence,omitempty"`
	StartedAt        time.Time                           `json:"started_at"`
	ObservedAt       time.Time                           `json:"observed_at"`
	SourceAnchor     protocol.SourceAnchor               `json:"source_anchor,omitempty"`
	BootID           ResourceReading[string]             `json:"boot_id"`
	NetworkNamespace ResourceReading[string]             `json:"network_namespace"`
	MountNamespace   ResourceReading[string]             `json:"mount_namespace"`
	TimeNamespace    ResourceReading[string]             `json:"time_namespace"`
	CPU              ResourceReading[NodeCPUReading]     `json:"cpu"`
	Memory           ResourceReading[NodeMemoryReading]  `json:"memory"`
	Network          ResourceReading[NodeNetworkReading] `json:"network"`
	Filesystems      []NodeFilesystemObservation         `json:"filesystems"`
}

// Aggregate /proc/stat cpu counters are in USER_HZ ticks. Guest time is
// already included in user/nice; iowait can decrease. A nil field is not
// an observed zero, and this one reading is not CPU utilization.
type NodeCPUReading struct {
	CounterWindow *BootTimeWindow `json:"counter_window,omitempty"`
	Source        string          `json:"source"`
	LogicalCPUs   *uint64         `json:"logical_cpus,omitempty"`
	// Exact sorted CPU row IDs from the same procfs read, not entitlement.
	LogicalCPUIDs []uint64 `json:"logical_cpu_ids,omitempty"`
	User          *uint64  `json:"user_ticks,omitempty"`
	Nice          *uint64  `json:"nice_ticks,omitempty"`
	System        *uint64  `json:"system_ticks,omitempty"`
	Idle          *uint64  `json:"idle_ticks,omitempty"`
	IOWait        *uint64  `json:"iowait_ticks,omitempty"`
	IRQ           *uint64  `json:"irq_ticks,omitempty"`
	SoftIRQ       *uint64  `json:"softirq_ticks,omitempty"`
	Steal         *uint64  `json:"steal_ticks,omitempty"`
	Guest         *uint64  `json:"guest_ticks,omitempty"`
	GuestNice     *uint64  `json:"guest_nice_ticks,omitempty"`
}

type NodeMemoryReading struct {
	Source    string  `json:"source"`
	Total     *uint64 `json:"total_bytes,omitempty"`
	Available *uint64 `json:"available_bytes,omitempty"`
	Free      *uint64 `json:"free_bytes,omitempty"`
	SwapTotal *uint64 `json:"swap_total_bytes,omitempty"`
	SwapFree  *uint64 `json:"swap_free_bytes,omitempty"`
}

// Statfs gives capacity at the caller-selected path, not physical block
// device size or a mount enumeration. FSID is the raw local filesystem ID,
// not globally unique or sufficient for deduplication.
type NodeFilesystemReading struct {
	Source          string   `json:"source"`
	FilesystemType  int64    `json:"filesystem_type"`
	FSID            [2]int32 `json:"fsid"`
	FragmentBytes   *uint64  `json:"fragment_bytes,omitempty"`
	Blocks          uint64   `json:"blocks"`
	FreeBlocks      uint64   `json:"free_blocks"`
	AvailableBlocks uint64   `json:"available_blocks"`
	TotalBytes      *uint64  `json:"total_bytes,omitempty"`
	FreeBytes       *uint64  `json:"free_bytes,omitempty"`
	AvailableBytes  *uint64  `json:"available_bytes,omitempty"`
	Inodes          uint64   `json:"inodes"`
	FreeInodes      uint64   `json:"free_inodes"`
}

type NodeFilesystemObservation struct {
	// Linux paths can contain non-UTF-8 bytes. PathBytes is the exact
	// requested identity in that case (JSON base64); Path is then empty.
	PathBytes []byte                                 `json:"path_bytes,omitempty"`
	Path      string                                 `json:"path"`
	Reading   ResourceReading[NodeFilesystemReading] `json:"reading"`
}

// /proc/net/dev is a name-scoped local inventory, not native-link
// ownership or interface incarnation identity. Its drop fields have the
// kernel procfs aggregation semantics, not peer packet-loss measurements.
type NodeNetworkDirection struct {
	engine.DirectionCounters
	Dropped *uint64 `json:"dropped,omitempty"`
}

type NodeInterfaceReading struct {
	// NameBytes preserves non-UTF-8 kernel names without JSON replacement.
	// Name is empty only when the exact identity is carried by NameBytes.
	NameBytes []byte `json:"name_bytes,omitempty"`
	Name      string `json:"name"`
	// Optional name/index agreement across native inventory reads bracketing procfs.
	IfIndex        *int                 `json:"ifindex,omitempty"`
	IdentityReason string               `json:"identity_reason,omitempty"`
	State          string               `json:"state"`
	Reason         string               `json:"reason,omitempty"`
	Ingress        NodeNetworkDirection `json:"ingress"`
	Egress         NodeNetworkDirection `json:"egress"`
}

type NodeNetworkReading struct {
	CounterWindow      *BootTimeWindow        `json:"counter_window,omitempty"`
	Source             string                 `json:"source"`
	Interfaces         []NodeInterfaceReading `json:"interfaces"`
	IndexBeforeFailure *diagnostic.Details    `json:"index_before_failure,omitempty"`
	IndexAfterFailure  *diagnostic.Details    `json:"index_after_failure,omitempty"`
}
