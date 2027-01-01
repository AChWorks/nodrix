package controller

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// ConnectionProbePlan contains only data needed to set up a check. Neither
// engine credentials nor a serialized native configuration leave this read.
type ConnectionProbePlan struct {
	Kind, ID, Name, Revision string
	Nodes                    []string
	Dependencies             []protocol.ProbeDependency
	Targets                  []ConnectionProbeTarget
	Pending, Blocked         bool
	Changes                  []ProbeMemberChange
	Selections               []InspectSelection
}
type probeBinding struct {
	Kind       string             `json:"kind"`
	Selections []InspectSelection `json:"selections"`
}

type ProbeMemberChange struct {
	Previous, Current InspectSelection
	Inspection        string
	Ready             bool
}

func (p ConnectionProbePlan) Snapshot() string {
	raw, _ := json.Marshal(p)
	return protocol.Digest(raw)
}

type ConnectionProbeTarget struct {
	Node, Address, Method string
	Port, EndPort         uint16
}

// ProbeTargets projects planned listeners for the optional setup step.
// Actual bindings always come from a fresh, verified ConnectionProbePlan.
func (r CreationOwnerReview) ProbeTargets() []ConnectionProbeTarget {
	var p ConnectionProbePlan
	var records []protocol.Resource
	for _, stage := range r.Plan.Stages {
		for _, cmd := range stage.Commands {
			if cmd.Action == "ensure" {
				p.Dependencies = append(p.Dependencies, protocol.ProbeDependency{Node: cmd.Node})
				records = append(records, cmd.Resource)
			}
		}
	}
	p.targets(records)
	return p.Targets
}

// Match the exact suggestion, independent of the verified member order.
func (t ConnectionProbeTarget) Key() string {
	raw, _ := json.Marshal(t)
	return protocol.Digest(raw)
}

func (p *ConnectionProbePlan) Independent(node string) bool {
	return !connectionCheckOrigin(node, p.Dependencies)
}

func (p *ConnectionProbePlan) add(node, address string, port, end uint16, method string) {
	if a, err := protocol.ParseProbeAddress(address); err != nil || a.IsUnspecified() {
		address = ""
	}
	p.Targets = append(p.Targets, ConnectionProbeTarget{node, address, method, port, end})
}

func (p *ConnectionProbePlan) targets(records []protocol.Resource) {
	var server, bind string
	var listener *protocol.FRPServer
	var clients []protocol.FRPProxy
	for i, r := range records {
		node := p.Dependencies[i].Node
		if b := r.Backhaul; b != nil {
			for _, m := range b.PortMappings() {
				a, end, err := m.Interval()
				if err != nil {
					continue
				}
				method := "tcp"
				if b.Transport == "udp" {
					method = "udp_echo"
				}
				p.add(node, a.Addr().String(), a.Port(), end, method)
				if b.UDP && method == "tcp" {
					p.add(node, a.Addr().String(), a.Port(), end, "udp_echo")
				}
			}
		}
		if f := r.FRP; f != nil {
			if f.Server != nil {
				if server != "" {
					server = "-"
				} else {
					server = node
					listener = f.Server
					bind = f.Server.EffectiveProxyBind()
				}
			}
			if f.Client != nil {
				clients = append(clients, f.Client.Proxies...)
			}
		}
	}
	if protocol.ValidID(server) && listener != nil {
		shared := map[uint16]bool{}
		for _, proxy := range clients {
			if !proxy.IsEnabled() {
				continue
			}
			if protocol.FRPRoutedProxy(proxy.Protocol) {
				port := listener.RoutePort(proxy.Protocol)
				if port != 0 && !shared[port] {
					shared[port] = true
					p.add(server, bind, port, port, "tcp")
				}
				continue
			}
			m := "tcp"
			if proxy.Protocol == "udp" {
				m = "udp_echo"
			}
			p.add(server, bind, proxy.RemotePort, proxy.RemotePort, m)
		}
	}
	for i, r := range records {
		if l := r.Link; l != nil {
			address := l.Peer
			if a, err := netip.ParsePrefix(address); err == nil {
				address = a.Addr().String()
			}
			p.add(p.Dependencies[i].Node, address, 0, 0, "icmp")
		}
	}
	if len(p.Targets) == 0 {
		for _, node := range p.Nodes {
			p.add(node, "", 0, 0, "tcp")
		}
	}
}

// A new check starts from the connection. An edit starts from the
// operation records previously reviewed for that exact managed revision.
type ConnectionProbeEdit struct {
	Node, ID, Revision string
}

// Owner-only panel workflow. Wait for verified membership before binding
// a probe. Review the same snapshot again on form submission.
func (s *Store) ReadConnectionProbePlan(ctx context.Context, kind, id string, edit ConnectionProbeEdit) (ConnectionProbePlan, error) {
	var p ConnectionProbePlan
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return p, err
	}
	defer tx.Rollback(ctx)
	p, err = s.connectionProbePlan(ctx, tx, kind, id, edit, false)
	if err != nil {
		return p, err
	}
	return p, tx.Commit(ctx)
}

func (s *Store) connectionProbePlan(ctx context.Context, tx pgx.Tx, kind, id string, edit ConnectionProbeEdit, admitting bool) (ConnectionProbePlan, error) {
	var p ConnectionProbePlan
	d, members, err := s.connectionFrom(ctx, tx, ConnectionSelection{Kind: kind, ID: id})
	if err != nil {
		return p, err
	}
	if d.Retired {
		return p, ErrConflict
	}
	p = ConnectionProbePlan{Kind: kind, ID: id, Name: d.Name, Revision: strconv.FormatInt(d.Revision, 10), Nodes: d.Nodes}
	if d.Progress != nil && d.Progress.State != "complete" {
		switch d.Progress.State {
		case "pending", "ready", "waiting_handoff", "running", "queued", "dispatched":
			p.Pending = true
		default:
			p.Blocked = true
		}
		return p, nil
	}
	if edit.Revision != "" {
		// Reconstruct the signed review even after its job becomes the
		// desired record. Only exact retries may use a superseded revision.
		var prior *probeBinding
		var current bool
		err = tx.QueryRow(ctx, `SELECT j.probe_selection, d.operation_id IS NOT NULL
 FROM jobs j LEFT JOIN desired d ON d.node=j.node AND d.resource=j.resource AND d.operation_id=j.id AND d.present
 WHERE j.node=$1 AND j.resource=$2 AND j.resource LIKE 'probe:%' AND j.state='verified'
 AND j.fingerprint=$3 AND j.command->'resource'->'probe'->'spec'->'path'=$4::jsonb
 ORDER BY j.seq DESC LIMIT 1`,
			edit.Node, protocol.TelemetryProbePrefix+edit.ID, edit.Revision, protocol.ProbeObjectRef{ID: id, Revision: p.Revision}).Scan(&prior, &current)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return p, err
		}
		if prior != nil {
			if admitting && !current {
				return p, ErrConflict
			}
			members = probeMembers(kind, members, prior)
			if members == nil {
				return p, ErrConflict
			}
		}
	}
	var changed []CreationEvidenceMember
	for i := range members {
		m := &members[i]
		if err = s.readPairMemberRecord(ctx, tx, m); err != nil {
			return p, err
		}
		if m.RecordState == "retained_match" {
			continue
		}
		if m.Current == nil || !m.Current.Present || m.Current.LocalAuthority {
			p.Blocked = true
			continue
		}
		changed = append(changed, CreationEvidenceMember{CreationPairMember: *m})
	}
	if err = s.fillConnectionMemberInspections(ctx, tx, changed, nil); err != nil {
		return p, err
	}
	for _, m := range changed {
		v := ProbeMemberChange{Previous: m.Selection, Current: m.Current.Selection}
		if m.Inspection != nil {
			v.Inspection = m.Inspection.ID
			v.Ready = m.Inspection.readyForProbe
		}
		p.Changes = append(p.Changes, v)
		if !v.Ready {
			p.Blocked = true
		}
	}
	if p.Blocked {
		return p, nil
	}
	var records []protocol.Resource
	for _, m := range members {
		sel := m.Current.Selection
		rec, err := s.readInspectionRecordFrom(ctx, tx, sel)
		if err != nil {
			return p, err
		}
		if len(changed) > 0 && (rec.LocalAuthority || !rec.Present || rec.RecordedFence != sel.Fence) {
			p.Blocked = true
			return p, nil
		}
		dep := protocol.ProbeDependency{Node: sel.Node, Resource: sel.Resource, Fence: sel.Fence, Epoch: sel.Epoch}
		raw, err := json.Marshal(rec.Spec)
		if err != nil {
			return p, err
		}
		dep.SpecSHA256 = protocol.Digest(raw)
		if dep.Validate() != nil {
			p.Dependencies = nil
			p.Selections = nil
			records = nil
			p.Blocked = len(changed) > 0
			break
		}
		p.Dependencies = append(p.Dependencies, dep)
		p.Selections = append(p.Selections, sel)
		records = append(records, rec.Spec)
	}
	p.targets(records)
	return p, nil
}

// Keep the connection's historical creation and service selections immutable.
// A rebind belongs to just one reviewed job, whose fingerprint identifies
// the applied definition and its observations even on a same-spec restart.
func (s *Store) SubmitConnectionProbe(ctx context.Context, c protocol.Command, plan ConnectionProbePlan, actor string) error {
	if c.Action != "ensure" || c.Resource.Probe == nil || plan.Blocked || plan.Pending || !validConnectionKind(plan.Kind) {
		return ErrConflict
	}
	spec := c.Resource.Probe.Spec
	if spec.PathRef == nil || spec.PathRef.ID != plan.ID || spec.PathRef.Revision != plan.Revision || !slices.Equal(spec.NativeDependencies(), plan.Dependencies) || !slices.Contains(plan.Nodes, c.Node) {
		return ErrConflict
	}
	prepared, err := s.prepareStageCommands([]protocol.Command{c}, actor)
	if err != nil {
		return err
	}
	tx, err := s.beginEffect(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Match the group/workflow edit lock order, including retirement
	// with no new member references. Only lock nodes used by this check.
	if err = lockConnectionSelection(ctx, tx, plan.Kind, plan.ID); err != nil {
		return err
	}
	binding := probeBinding{Kind: plan.Kind, Selections: plan.Selections}
	nodes := []string{c.Node}
	for _, sel := range plan.Selections {
		nodes = append(nodes, sel.Node)
	}
	slices.Sort(nodes)
	for _, node := range slices.Compact(nodes) {
		// An unchanged dependency is metadata. Only the initiating
		// Agent must be active to edit or pause its existing check.
		if node == c.Node {
			err = s.lockActiveNode(ctx, tx, node)
		} else {
			_, err = tx.Exec(ctx, "SELECT id FROM nodes WHERE id=$1 FOR NO KEY UPDATE", node)
		}
		if err != nil {
			return err
		}
	}
	// Never attach a new selection to a previous job, even if its command
	// bytes match. Replay must agree with the original selection as well.
	exists, err := exactRetainedJob(ctx, tx, c)
	if err != nil {
		return err
	}
	if exists {
		var same bool
		if err = tx.QueryRow(ctx, "SELECT coalesce(probe_selection=$2::jsonb,false) FROM jobs WHERE id=$1", c.ID, binding).Scan(&same); err != nil {
			return err
		}
		if !same {
			return ErrConflict
		}
		return nil
	}
	current, err := s.connectionProbePlan(ctx, tx, plan.Kind, plan.ID, ConnectionProbeEdit{Node: c.Node, ID: c.Resource.Instance, Revision: c.PreviousProbeRevision}, true)
	if err != nil {
		return err
	}
	if current.Snapshot() != plan.Snapshot() {
		return ErrConflict
	}
	var dependencies []InspectSelection
	if len(plan.Changes) > 0 {
		dependencies = plan.Selections
	}
	if err = s.enqueueCommandsTx(ctx, tx, prepared, dependencies); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "UPDATE jobs SET probe_selection=$2 WHERE id=$1", c.ID, binding); err != nil {
		return err
	}
	if err = s.checkHumanRequest(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
