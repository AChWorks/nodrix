package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Metadata is presentation only: ordinary editable labels do not replace
// the stable authenticated Node ID or affect scope, routing or ownership.
func panelNodeName(n protocol.NodeInventory) string {
	if n.Metadata != nil {
		if name := strings.TrimSpace(n.Metadata.Labels["name"]); name != "" {
			return name
		}
	}
	return n.Node
}
func panelNodeLocation(n protocol.NodeInventory) string {
	if n.Metadata == nil {
		return ""
	}
	return strings.TrimSpace(n.Metadata.Labels["location"])
}

// A page's database evaluation time and existing freshness policy qualify
// authenticated contact, not native process or payload health. No new
// heartbeat, per-row query, admission prerequisite or guessed clock.
func panelNodeContact(n protocol.NodeInventory, epoch string, at time.Time) string {
	if !n.Enrolled || n.Revoked {
		return ""
	}
	if n.WriterGeneration != n.ControllerWriterGeneration {
		return "unknown"
	}
	h, err := evidence.AssessManagementContact(n, epoch, at, controller.DefaultDiscoveryPolicy().ContactMaxAge)
	if err != nil {
		return "unknown"
	}
	return h.State
}
func panelNodeContactWindow() string {
	return controller.DefaultDiscoveryPolicy().ContactMaxAge.String()
}

type nodeReportedRoute struct {
	Label, Locator string
	Index          int
}

func panelNodeReportedRoute(n protocol.NodeInventory) *nodeReportedRoute {
	r := n.LastRuntime
	if r == nil || n.Revoked || !n.Enrolled || n.WriterGeneration != n.ControllerWriterGeneration || r.WriterGeneration != n.WriterGeneration ||
		n.LastSeen == nil || !r.ReceivedAt.Equal(*n.LastSeen) || r.ManagementPath < 0 {
		return nil
	}
	v := &nodeReportedRoute{Label: "node_route_index", Index: r.ManagementPath}
	p := r.ManagementPaths
	if p == nil {
		return v
	}
	if p.Node != n.Node || r.ManagementPath > len(p.Alternates) || p.Validate() != nil {
		return nil
	}
	if r.ManagementPath == 0 {
		v.Label = "management_primary"
		v.Locator = p.Primary
		if p.Primary == "" {
			v.Label = "management_direct"
			v.Locator = p.ControllerURL
		}
	} else {
		v.Label = "node_route_alternate"
		v.Locator = p.Alternates[r.ManagementPath-1]
	}
	return v
}

func panelNodeURL(human bool, node string) string {
	base := "/nodes/"
	if human {
		base = "/human/nodes/"
	}
	return base + url.PathEscape(node)
}

// Supplemental reads never turn a successful basic inventory read into
// an empty list. Permission absence is represented by nil components;
// actual failures retain the request reference in normal diagnostics.
func (p *panel) loadNodeFleet(ctx context.Context, w http.ResponseWriter, r *http.Request, v *panelPage, s panelSession, nodes []protocol.NodeInventory, detail bool) {
	if len(nodes) == 0 {
		return
	}
	ids := make([]string, 0, len(nodes))
	for _, n := range nodes {
		ids = append(ids, n.Node)
	}
	var data controller.NodeFleetSnapshot
	var err error
	if detail {
		q := r.URL.Query()
		sel := controller.NodeFleetSelection{PathRun: q.Get("path_run"), PathCursor: q.Get("path_cursor")}
		if q.Has("connection_kind") || q.Has("connection_id") {
			sel.Connection = &controller.ConnectionSelection{Kind: q.Get("connection_kind"), ID: q.Get("connection_id")}
		}
		if s.Human != nil {
			data, err = p.humanAccess.ReadNodeFleetDetail(ctx, *s.Human, ids[0], sel)
		} else {
			data, err = p.backup.store.ReadNodeFleetDetail(ctx, ids[0], sel)
		}
	} else if s.Human != nil {
		data, err = p.humanAccess.ReadNodeFleet(ctx, *s.Human, ids, detail)
	} else {
		data, err = p.backup.store.ReadNodeFleet(ctx, ids, detail)
	}
	if err != nil {
		v.NodeFleetFailed = true
		slog.Warn("node fleet supplemental read failed", append([]any{"request_id", w.Header().Get(diagnostic.RequestIDHeader)}, diagnostic.Describe(err).Attrs()...)...)
		return
	}
	v.NodeFleet = &data
}

func panelNodeFleetEntry(v *controller.NodeFleetSnapshot, id string) *controller.NodeFleetEntry {
	if v == nil {
		return nil
	}
	return v.Nodes[id]
}
func panelOptionalBytes(v *uint64) string {
	if v == nil {
		return "—"
	}
	return panelBytes(*v)
}

func panelNodeConnectionURL(human bool, node, kind, id string) string {
	return panelNodeURL(human, node) + "?" + url.Values{"connection_kind": {kind}, "connection_id": {id}}.Encode() + "#node-connection-evidence"
}
func panelNodePathURL(human bool, node, run, cursor string) string {
	q := url.Values{}
	if run != "" {
		q.Set("path_run", run)
	}
	if cursor != "" {
		q.Set("path_cursor", cursor)
	}
	link := panelNodeURL(human, node)
	if len(q) != 0 {
		link += "?" + q.Encode()
	}
	if run != "" {
		return link + "#node-path-evidence"
	}
	return link + "#node-path-runs"
}
