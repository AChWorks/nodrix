package main

import (
	"net/url"
	"testing"
)

func TestMonitorReviewBinding(t *testing.T) {
	a := monitorSignature("key", "group", "snapshot", "cmd")
	if a == operationSignature("key", "cmd") || a == monitorSignature("key", "group", "other", "cmd") || a == monitorSignature("key", "workflow", "snapshot", "cmd") {
		t.Fatal("connection review was interchangeable")
	}
	if monitorNext("workflow", "a", "") != connectionURL("workflow", "a") {
		t.Fatal("opt out")
	}
}
func TestMonitorSuggestion(t *testing.T) {
	for _, v := range []struct{ path, transfer, kind, want, layer string }{
		{"new", "none", "", "icmp", "overlay"}, {"new", "backhaul:udp", "", "udp_echo", "application"}, {"direct", "frp", "udp", "udp_echo", "application"}, {"direct", "backhaul:wss", "", "tcp", "endpoint"}, {"existing", "none", "", "auto", ""},
	} {
		f := url.Values{"connectivity": {v.path}, "transfer": {v.transfer}, "proxy_protocol": {v.kind}}
		m := monitorHint(f)
		if m != v.want || v.layer != "" && monitorLayer(m) != v.layer {
			t.Fatal(f, m)
		}
	}
}
