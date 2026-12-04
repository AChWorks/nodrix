package protocol

import (
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// PathRun is an explicit operator-selected workload. WindowSeconds is the
// entire coordination window, not a product-imposed throughput limit.
type PathRun struct {
	ID            string          `json:"id"`
	PlanID        string          `json:"plan_id"`
	Revision      uint64          `json:"revision"`
	WindowSeconds uint32          `json:"window_seconds"`
	Directions    []PathDirection `json:"directions"`
}
type PathEndpoint struct {
	Node         string            `json:"node"`
	Address      string            `json:"address"`
	Interface    string            `json:"interface,omitempty"`
	Dependencies []ProbeDependency `json:"dependencies,omitempty"`
}

// PathService selects an explicit TCP application entry independently of
// traffic direction. The other node owns the one-off backend listener.
type PathService struct {
	Entry         string `json:"entry"`
	ConnectorRole string `json:"connector_role"`
}

type PathDirection struct {
	Direction       string       `json:"direction"`
	Sender          PathEndpoint `json:"sender"`
	Receiver        PathEndpoint `json:"receiver"`
	Port            uint16       `json:"port"`
	Protocol        string       `json:"protocol"`
	DurationSeconds uint32       `json:"duration_seconds"`
	Streams         uint32       `json:"streams"`
	Bitrate         *uint64      `json:"bitrate,omitempty"`
	PayloadBytes    *uint32      `json:"payload_bytes,omitempty"`
	Service         *PathService `json:"service,omitempty"`
}

func (e PathEndpoint) Validate() error {
	if !ValidID(e.Node) || strings.ContainsAny(e.Interface, "\x00\n\r") {
		return errors.New("invalid path endpoint identity")
	}
	if _, err := ParseProbeAddress(e.Address); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, d := range e.Dependencies {
		if d.Validate() != nil || d.Node != e.Node || seen[d.Resource] {
			return errors.New("invalid or duplicate endpoint-local dependency")
		}
		seen[d.Resource] = true
	}
	return nil
}
func (d PathDirection) ListenerEndpoint() PathEndpoint {
	if d.Service != nil && d.Service.ConnectorRole == "receiver" {
		return d.Sender
	}
	return d.Receiver
}
func (d PathDirection) ListenerAddress() string {
	ip, err := ParseProbeAddress(d.ListenerEndpoint().Address)
	if err != nil {
		return ""
	}
	return netip.AddrPortFrom(ip, d.Port).String()
}

func (d PathDirection) Validate(window uint32) error {
	if !slices.Contains([]string{"a_to_b", "b_to_a"}, d.Direction) || d.Sender.Validate() != nil || d.Receiver.Validate() != nil || d.Sender.Node == d.Receiver.Node || d.Port == 0 {
		return errors.New("invalid directed workload endpoints")
	}
	a, _ := ParseProbeAddress(d.Sender.Address)
	b, _ := ParseProbeAddress(d.Receiver.Address)
	if d.Service == nil {
		if a.Is4() != b.Is4() {
			return errors.New("path endpoint address families differ")
		}
	} else {
		entry, err := netip.ParseAddrPort(d.Service.Entry)
		ip, ie := ParseProbeAddress(entry.Addr().String())
		source := a
		if d.Service.ConnectorRole == "receiver" {
			source = b
		}
		if err != nil || ie != nil || entry.Port() == 0 || ip.Is4() != source.Is4() ||
			!slices.Contains([]string{"sender", "receiver"}, d.Service.ConnectorRole) {
			return errors.New("explicit numeric service entry and connection initiator required")
		}
		if d.Protocol != "tcp" {
			return errors.New("translated application workload supports TCP; use a direct native path for UDP")
		}
	}
	// iperf3's duration, parallel and block-length arguments are native
	// signed integers. Do not invent narrower product-wide usage bounds.
	if !slices.Contains([]string{"tcp", "udp"}, d.Protocol) || d.DurationSeconds == 0 || d.DurationSeconds > math.MaxInt32 || d.DurationSeconds > window || d.Streams == 0 || d.Streams > math.MaxInt32 || (d.PayloadBytes != nil && (*d.PayloadBytes == 0 || *d.PayloadBytes > math.MaxInt32)) {
		return errors.New("invalid native workload or insufficient selected execution window")
	}
	return nil
}
func (r PathRun) Validate() error {
	if !ValidID(r.ID) || !ValidID(r.PlanID) || r.WindowSeconds == 0 || len(r.Directions) == 0 || len(r.Directions) > 2 {
		return errors.New("explicit path run identity, window and directed pair required")
	}
	for _, d := range r.Directions {
		if err := d.Validate(r.WindowSeconds); err != nil {
			return err
		}
	}
	if len(r.Directions) == 2 {
		a, b := r.Directions[0], r.Directions[1]
		if a.Direction == b.Direction || a.Sender.Node != b.Receiver.Node || a.Receiver.Node != b.Sender.Node {
			return errors.New("directions must identify the reciprocal selected node pair")
		}
	}
	return nil
}

// OfferedBytes is the rounded-up nominal application payload implied by
// a selected positive per-stream bitrate. Nil means unknown/unlimited.
// It is an estimate, not actual wire traffic or a runtime limiter.
func (d PathDirection) OfferedBytes() *big.Int {
	if d.Bitrate == nil || *d.Bitrate == 0 {
		return nil
	}
	n := new(big.Int).SetUint64(*d.Bitrate)
	n.Mul(n, new(big.Int).SetUint64(uint64(d.Streams)))
	n.Mul(n, new(big.Int).SetUint64(uint64(d.DurationSeconds)))
	n.Add(n, big.NewInt(7))
	return n.Quo(n, big.NewInt(8))
}
func (r PathRun) OfferedBytes() *big.Int {
	n := new(big.Int)
	for _, d := range r.Directions {
		b := d.OfferedBytes()
		if b == nil {
			return nil
		}
		n.Add(n, b)
	}
	return n
}
func (r PathRun) Fingerprint() string { raw, _ := json.Marshal(r); return Digest(raw) }
func PathOperationID(run, direction, role string) string {
	return "path-" + Digest([]byte(run+":"+direction+":"+role))
}

// Each node-scoped child has a stable immutable identity and a separate
// job scope; it is not a managed resource and creates no authority row.
type PathTask struct {
	RunID         string        `json:"run_id"`
	RunSHA256     string        `json:"run_sha256"`
	PlanID        string        `json:"plan_id"`
	Revision      uint64        `json:"revision"`
	WindowSeconds uint32        `json:"window_seconds"`
	Direction     PathDirection `json:"direction"`
	Role          string        `json:"role"`
}

func (t PathTask) Action() string {
	if t.Direction.Service != nil {
		return PathServiceAction
	}
	return PathDirectAction
}

// IsConnector distinguishes connection initiation from payload direction.
func (t PathTask) IsConnector() bool {
	role := "sender"
	if t.Direction.Service != nil {
		role = t.Direction.Service.ConnectorRole
	}
	return t.Role == role
}
func (t PathTask) Endpoint() PathEndpoint {
	if t.Role == "receiver" {
		return t.Direction.Receiver
	}
	return t.Direction.Sender
}
func (t PathTask) OperationID() string {
	return PathOperationID(t.RunID, t.Direction.Direction, t.Role)
}
func (t PathTask) PeerOperationID() string {
	role := "receiver"
	if t.Role == "receiver" {
		role = "sender"
	}
	return PathOperationID(t.RunID, t.Direction.Direction, role)
}
func (t PathTask) Scope() string {
	return "path-run:" + t.RunID + ":" + t.Direction.Direction + ":" + t.Role
}
func (t PathTask) Validate() error {
	if !ValidID(t.RunID) || !ValidID(t.PlanID) || !ValidDigest(t.RunSHA256) || !slices.Contains([]string{"sender", "receiver"}, t.Role) {
		return errors.New("invalid workload task identity")
	}
	return t.Direction.Validate(t.WindowSeconds)
}

// A readiness observation is sent only while this exact preparing attempt
// owns its one-off listener. RemainingMS is an advisory local window,
// not cross-node clock proof or a guarantee of subsequent reachability.
type PathReady struct {
	OperationID string `json:"operation_id"`
	Fingerprint string `json:"fingerprint"`
	Process     string `json:"process"`
	RemainingMS int64  `json:"remaining_ms"`
}

func (r PathReady) Validate() bool {
	return ValidID(r.OperationID) && ValidDigest(r.Fingerprint) && ValidDigest(r.Process) && r.RemainingMS > 0
}

type PathDispatch struct {
	RemainingMS     int64  `json:"remaining_ms"`
	StartAllowed    bool   `json:"start_allowed"`
	ReceiverProcess string `json:"receiver_process,omitempty"`
}

// PathInterfaceObservation is a point-in-time local Linux interface
// reading, not effective data-stream MSS, PMTU, or evidence of traversal.
type PathInterfaceObservation struct {
	Name       string    `json:"name"`
	Index      int       `json:"ifindex"`
	MTU        int       `json:"mtu_bytes"`
	ObservedAt time.Time `json:"observed_at"`
}

func (o *PathInterfaceObservation) Matches(e PathEndpoint) bool {
	return o != nil && e.Interface != "" && o.Name == e.Interface && o.Index > 0 && o.MTU > 0 && !o.ObservedAt.IsZero()
}

// Keep execution selection and local attachment observations
// alongside (not inside or substituted for) the independent raw report.
const PathSTLExecutor = "stl_throughput_v1"

type PathNativeContext struct {
	Executor       string                    `json:"executor"`
	ArtifactSHA256 string                    `json:"artifact_sha256,omitempty"`
	Selection      string                    `json:"selection,omitempty"`
	ExitCode       *int                      `json:"exit_code,omitempty"`
	Before         *PathInterfaceObservation `json:"interface_before,omitempty"`
	After          *PathInterfaceObservation `json:"interface_after,omitempty"`
}

func (n *PathNativeContext) InterfaceState(e PathEndpoint) string {
	if e.Interface == "" {
		return "not_selected"
	}
	if n == nil || !n.Before.Matches(e) || !n.After.Matches(e) || n.Before.ObservedAt.After(n.After.ObservedAt) {
		return "unknown"
	}
	if n.Before.Index != n.After.Index || n.Before.MTU != n.After.MTU {
		return "changed"
	}
	return "observed_at_boundaries"
}

// Native report bytes retain exact provenance across JSONB serialization.
// The cookie/endpoint and measured data are qualified by the shared
// evidence decoder, not inferred from a sender's aggregate.
type PathAttempt struct {
	StartedAt       time.Time          `json:"started_at"`
	ObservedAt      time.Time          `json:"observed_at"`
	Outcome         string             `json:"outcome"`
	Reason          string             `json:"reason"`
	Process         string             `json:"process,omitempty"`
	ReceiverProcess string             `json:"receiver_process,omitempty"`
	Cleanup         string             `json:"cleanup"`
	Report          []byte             `json:"report,omitempty"`
	ReportSHA256    string             `json:"report_sha256,omitempty"`
	Native          *PathNativeContext `json:"native,omitempty"`
}

func (a PathAttempt) Validate(t PathTask) error {
	cleanup := "reaped"
	if t.Direction.Service != nil {
		cleanup = "closed"
	}
	if a.StartedAt.IsZero() || a.ObservedAt.IsZero() || !ValidID(a.Reason) || !slices.Contains([]string{"completed", "unqualified", "unavailable", "canceled", "timeout", "scope_changed"}, a.Outcome) || !slices.Contains([]string{"not_started", cleanup}, a.Cleanup) {
		return errors.New("invalid workload attempt")
	}
	if (a.Cleanup == cleanup) != ValidDigest(a.Process) || (a.Cleanup == "not_started" && a.Process != "") {
		return errors.New("invalid owned workload cleanup evidence")
	}
	if len(a.Report) == 0 {
		if a.ReportSHA256 != "" {
			return errors.New("report digest without data")
		}
	} else if a.Cleanup != cleanup || a.ReportSHA256 != Digest(a.Report) {
		return errors.New("report does not bind completed owned workload lifetime")
	}
	if (!t.IsConnector() && a.ReceiverProcess != "") || (a.ReceiverProcess != "" && !ValidDigest(a.ReceiverProcess)) {
		return errors.New("invalid peer receiver readiness identity")
	}
	if a.Outcome == "completed" && (len(a.Report) == 0 || a.Cleanup != cleanup || (t.IsConnector() && !ValidDigest(a.ReceiverProcess))) {
		return errors.New("completed workload missing exact native evidence")
	}
	return nil
}
