package controller

import (
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestConnectionRecordModeRole(t *testing.T) {
	cases := []struct {
		name string
		spec protocol.Resource
		mode string
		role string
	}{
		{"stl", protocol.Resource{Link: &protocol.Link{Backend: "gre"}}, "gre", ""},
		{"backhaul", protocol.Resource{Backhaul: &protocol.Backhaul{Transport: "ws", Role: "server"}}, "ws", "server"},
		{"backhaul legacy", protocol.Resource{Backhaul: &protocol.Backhaul{Transport: "tcp", Role: "client"}}, "tcp", "client"},
		{"frp server", protocol.Resource{FRP: &protocol.FRP{Server: &protocol.FRPServer{}}}, "", "server"},
		{"frp client", protocol.Resource{FRP: &protocol.FRP{Client: &protocol.FRPClient{}}}, "", "client"},
		{"unknown", protocol.Resource{}, "", ""},
		{"incomplete frp", protocol.Resource{FRP: &protocol.FRP{}}, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mode, role := connectionRecordModeRole(tc.spec)
			if mode != tc.mode || role != tc.role {
				t.Fatalf("got mode %q role %q, want %q %q", mode, role, tc.mode, tc.role)
			}
		})
	}
}
