package main

import (
	"net/url"
	"strings"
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

func TestMonitorIntervalSelection(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ choice, custom, want string }{
		{"30s", "3m", "30s"}, {"5m", "2m", "5m"}, {"custom", "2m", "2m"}, {"custom", "", ""}, {"custom", "bad", "bad"}, {"45s", "", "45s"},
	} {
		o := &panelOperations{Form: map[string]string{}}
		// An invalid port stops preview after form state is populated.
		_, _ = parseNativeProbeDefinitionForm(o, url.Values{"probe_interval": {test.choice}, "probe_interval_custom": {test.custom}, "probe_port": {"invalid"}})
		if o.Form["probe_interval"] != test.want {
			t.Fatal(test, o.Form["probe_interval"])
		}
		var out strings.Builder
		if err := tpl.ExecuteTemplate(&out, "monitor_interval_field", panelPage{Lang: "en", Ops: o}); err != nil {
			t.Fatal(err)
		}
		want := test.choice
		if want == "45s" {
			want = "custom"
		}
		if !strings.Contains(out.String(), `value="`+want+`" selected`) || strings.Count(out.String(), " selected") != 1 ||
			(want == "custom" && !strings.Contains(out.String(), `name="probe_interval_custom" value="`+test.want+`"`)) {
			t.Fatal(test, out.String())
		}
	}
}
