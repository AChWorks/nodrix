package controller

import "github.com/AChWorks/nodrix/internal/protocol"

// NodeReportedRoute is the selected route from the latest qualified contact.
type NodeReportedRoute struct {
	Label, Locator string
	Index          int
}

// ReportedNodeRoute shares the inventory's route qualification with search.
func ReportedNodeRoute(n protocol.NodeInventory) *NodeReportedRoute {
	r := n.LastRuntime
	if r == nil || n.Revoked || !n.Enrolled || n.WriterGeneration != n.ControllerWriterGeneration || r.WriterGeneration != n.WriterGeneration ||
		n.LastSeen == nil || !r.ReceivedAt.Equal(*n.LastSeen) || r.ManagementPath < 0 {
		return nil
	}
	v := &NodeReportedRoute{Label: "node_route_index", Index: r.ManagementPath}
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
