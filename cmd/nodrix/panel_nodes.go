package main

import (
	"net/url"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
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
	if !n.Enrolled || n.Revoked || n.WriterGeneration != n.ControllerWriterGeneration {
		return ""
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
