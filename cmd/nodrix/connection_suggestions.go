package main

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func connectionSuggestionSelection(v url.Values) controller.ConnectionSuggestionSelection {
	return controller.ConnectionSuggestionSelection{
		WorkflowID:   v.Get("workflow_id"),
		Pair:         controller.CreationPair{NodeA: v.Get("node_a"), NodeB: v.Get("node_b")},
		Connectivity: v.Get("connectivity"), Mode: v.Get("mode"), Transfer: v.Get("transfer"), ServerSide: v.Get("server_side"),
		UnderlayA: v.Get("underlay_a"), UnderlayB: v.Get("underlay_b"), PrefixA: v.Get("prefix_a"), PrefixB: v.Get("prefix_b"),
		UDPPortA: v.Get("udp_port_a"), UDPPortB: v.Get("udp_port_b"), CarrierPort: v.Get("carrier_port"),
		CarrierForwardUDPPort: v.Get("carrier_forward_udp_port"), ControlPort: v.Get("control_port"),
		ServerHost: v.Get("server_host"), ControlBind: v.Get("control_bind"), ControlDial: v.Get("control_dial"),
	}
}

func applyConnectionSuggestions(v url.Values, s controller.ConnectionSuggestions) {
	for _, key := range []string{"underlay_a", "underlay_b", "prefix_a", "prefix_b", "udp_port_a", "udp_port_b", "carrier_port", "carrier_forward_udp_port", "control_port"} {
		if value := s.Values[key]; value != "" && v.Get(key) == "" {
			v.Set(key, value)
		}
	}
}

// Never refresh an already entered value implicitly, including explicit
// zero and native options. Suggestion acquisition is advisory only.
func (p *panel) fillConnectionSuggestions(ctx context.Context, session panelSession, d *panelConnectionDraft, apply bool) {
	v := connectionSuggestionSelection(d.Values)
	if !protocol.ValidID(v.Pair.NodeA) || !protocol.ValidID(v.Pair.NodeB) || v.Pair.NodeA == v.Pair.NodeB ||
		v.Connectivity != "new" && (v.Transfer == "" || v.Transfer == "none") {
		return
	}
	var x controller.ConnectionSuggestions
	var err error
	if session.Human != nil {
		x, err = p.humanAccess.ConnectionSuggestions(ctx, *session.Human, v)
	} else {
		x, err = p.backup.store.SuggestConnection(ctx, v)
	}
	if err != nil {
		d.AdvisoryIncomplete = true
		return
	}
	d.Suggestions = &x
	if apply {
		applyConnectionSuggestions(d.Values, x)
	}
}

type connectionAddressOption struct{ Address, Label string }

func connectionAddressOptions(x *controller.ConnectionSuggestions, side string) []connectionAddressOption {
	var out []connectionAddressOption
	if x == nil {
		return out
	}
	for i, n := range x.Nodes {
		if side == "a" && i != 0 || side == "b" && i != 1 {
			continue
		}
		for _, a := range n.Addresses {
			prefix, err := netip.ParsePrefix(a.Prefix)
			if err != nil {
				continue
			}
			out = append(out, connectionAddressOption{prefix.Addr().String(), n.Node + " / " + a.Interface + " / " + a.Prefix})
		}
	}
	return out
}
func connectionAddressList(key string) string {
	switch key {
	case "underlay_a":
		return "connection-address-a"
	case "underlay_b":
		return "connection-address-b"
	case "server_host":
		return "connection-address-all"
	}
	return ""
}

func (c *operatorConsole) suggestConnection(v url.Values, linkPhase bool) {
	var s controller.ConnectionSuggestions
	if err := c.connectionRequest("connection-suggest", nil, connectionSuggestionSelection(v), &s); err != nil {
		c.line(panelText("en", "connection_suggestion_unavailable"), panelText("fa", "connection_suggestion_unavailable"))
		return
	}
	// Once the link prompts have completed, never repopulate a blank
	// native option: blank may deliberately select the provider default.
	if !linkPhase && v.Get("connectivity") == "new" {
		s.Values = map[string]string{"control_port": s.Values["control_port"]}
	}
	applyConnectionSuggestions(v, s)
	c.line(panelText("en", "connection_suggestion_help"), panelText("fa", "connection_suggestion_help"))
	for _, n := range s.Nodes {
		fmt.Fprintf(c.out, "  %s: %s\n", strconv.Quote(n.Node), panelText(c.lang, "connection_suggestion_"+n.State))
		for _, a := range n.Addresses {
			fmt.Fprintf(c.out, "    %s (%s)\n", strconv.Quote(a.Prefix), strconv.Quote(a.Interface))
		}
	}
	if v.Get("transfer") != "" && v.Get("transfer") != "none" {
		c.line(panelText("en", "connection_auto_endpoint"), panelText("fa", "connection_auto_endpoint"))
		c.line(panelText("en", "connection_auto_credentials"), panelText("fa", "connection_auto_credentials"))
	}
}
