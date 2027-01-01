package main

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestMonitorReviewBinding(t *testing.T) {
	a := monitorSignature("key", "group", "snapshot", "cmd")
	if a == operationSignature("key", "cmd") || a == monitorSignature("key", "group", "other", "cmd") || a == monitorSignature("key", "workflow", "snapshot", "cmd") {
		t.Fatal("connection review was interchangeable")
	}
	if monitorNext("workflow", "a", nil) != connectionURL("workflow", "a") {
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

func TestMonitorMembership(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, origin string
		members      []string
		independent  bool
	}{
		{"logical", "a", nil, true},
		{"single", "a", []string{"a"}, true},
		{"same node", "a", []string{"a", "a"}, true},
		{"unbound observer", "observer", []string{"a", "b"}, true},
		{"pair", "b", []string{"a", "b"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &panelMonitorSetup{}
			m.Nodes = []string{"a", "b"}
			if tc.origin == "observer" {
				m.Nodes = append(m.Nodes, tc.origin)
			}
			m.Targets = []controller.ConnectionProbeTarget{{Node: "a", Method: "tcp"}}
			for _, node := range tc.members {
				m.Dependencies = append(m.Dependencies, protocol.ProbeDependency{Node: node})
			}
			o := &panelOperations{Form: map[string]string{"node": tc.origin}, Monitor: m}
			for _, review := range []bool{false, true} {
				if review {
					o.Prepared = &protocol.Command{Node: tc.origin}
				}
				var out strings.Builder
				if err := tpl.ExecuteTemplate(&out, "monitor_setup", panelPage{Lang: "en", Ops: o}); err != nil {
					t.Fatal(err)
				}
				if strings.Contains(out.String(), panelText("en", "monitor_independent")) != tc.independent {
					t.Errorf("wrong disclosure, review=%v", review)
				}
			}
		})
	}
}

func TestMonitorLanguage(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	s := panelSession{CSRF: "csrf", ViewKey: "key", Expires: time.Now().Add(time.Hour)}
	p := &panel{template: tpl, backup: &backupManager{}, sessions: map[[32]byte]panelSession{sha256.Sum256([]byte("owner")): s}}
	post := func(path string, form url.Values) *http.Request {
		form.Set("csrf", s.CSRF)
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: "nodrix-session", Value: "owner"})
		return r
	}
	plan := controller.ConnectionProbePlan{ID: "route", Revision: "1", Kind: "group", Name: "pair", Nodes: []string{"a", "b"}, Targets: []controller.ConnectionProbeTarget{{Node: "a", Method: "tcp"}}}
	spec := protocol.NativeProbeSpec{ID: "check", Kind: "tcp", Layer: "endpoint", Address: "192.0.2.1", Port: 80, PathRef: &protocol.ProbeObjectRef{ID: plan.ID, Revision: plan.Revision}}
	c := protocol.Command{
		Version: protocol.Version, ID: "draft", Node: "a", Action: "ensure", Epoch: "epoch", Actor: "panel-owner:fixture",
		Resource: protocol.Resource{Engine: "probe", Instance: spec.ID, Probe: &protocol.ProbeDefinition{Interval: "30s", Spec: spec}},
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	sig := monitorSignature(s.ViewKey, plan.Kind, "snapshot", string(raw))
	for _, tc := range []struct {
		name   string
		status int
	}{{"review", 200}, {"edit", 200}, {"unconfirmed", 422}, {"stale", 409}} {
		t.Run(tc.name, func(t *testing.T) {
			r := post(probeDefinitionsPath+"/preview", url.Values{})
			v := p.page(r, s, "probe_definition_form")
			m := &panelMonitorSetup{ConnectionProbePlan: plan, Snapshot: "snapshot", Back: connectionURL(plan.Kind, plan.ID)}
			v.Ops = &panelOperations{Monitor: m, Form: map[string]string{}}
			w := httptest.NewRecorder()
			switch tc.name {
			case "review", "unconfirmed":
				setPrepared(v.Ops, c, string(raw), sig)
				if tc.name == "unconfirmed" {
					m.ErrorKey = "confirm_operation"
					v.Error = panelText("en", m.ErrorKey)
				}
			case "edit":
				v.Ops.DraftID = c.ID
				fillProbeDefinitionForm(v.Ops, controller.ProbeDefinitionRow{Node: c.Node, ID: c.Resource.Instance}, *c.Resource.Probe)
			case "stale":
				if !m.current(m.Snapshot) || m.current("old") {
					t.Fatal("snapshot check")
				}
				p.monitorConflict(w, r, v, nil)
			}
			if tc.name != "stale" {
				p.render(w, r, v, tc.status)
			}
			fake := humanCatalogViewValues(t, w.Body.Bytes())
			fake.Set("view_state", fake.Get("view_state")+" ")
			invalid := httptest.NewRecorder()
			p.viewLanguage(invalid, post("/view-language?lang=fa", fake), s)
			if invalid.Code != http.StatusBadRequest {
				t.Fatal("altered view accepted")
			}
			for _, lang := range []string{"fa", "en"} {
				f := humanCatalogViewValues(t, w.Body.Bytes())
				w = httptest.NewRecorder()
				p.viewLanguage(w, post("/view-language?lang="+lang, f), s)
				if w.Code != tc.status {
					t.Fatalf("language status %d, want %d", w.Code, tc.status)
				}
				b := w.Body.Bytes()
				requirePanelText(t, b, "monitor-setup")
				requirePanelText(t, b, m.Back)
				switch tc.name {
				case "review", "unconfirmed":
					requirePanelText(t, b, "data-monitor-confirm")
					requirePanelText(t, b, `name="monitor_action" value="edit"`)
					requirePanelText(t, b, `name="monitor_action" value="save"`)
					if tc.name == "unconfirmed" {
						requirePanelText(t, b, panelText(lang, "confirm_operation"))
					}
					requirePanelText(t, b, panelText(lang, "monitor_independent"))
					for key, want := range map[string]string{"prepared": string(raw), "signature": sig, "monitor_association": plan.Kind, "snapshot": m.Snapshot} {
						if opsValue(t, b, key) != want {
							t.Fatalf("changed %s", key)
						}
					}
				case "edit":
					if opsValue(t, b, "draft_id") != c.ID || opsValue(t, b, "connection") != plan.ID || opsValue(t, b, "snapshot") != m.Snapshot {
						t.Fatal("lost edit context")
					}
					requirePanelText(t, b, c.Resource.Probe.Spec.Address)
				case "stale":
					requirePanelText(t, b, panelText(lang, "monitor_changed"))
					if strings.Contains(string(b), "data-monitor-confirm") || strings.Contains(string(b), "data-monitor-wait") {
						t.Fatal("stale check actionable")
					}
				}
			}
		})
	}
}

func TestMonitorSetupAfterCreation(t *testing.T) {
	plan := controller.ConnectionProbePlan{
		Kind: "workflow", ID: "path-a", Nodes: []string{"a", "b"},
		Targets: []controller.ConnectionProbeTarget{
			{Node: "a", Method: "icmp", Address: "10.0.0.2"},
			{Node: "b", Method: "udp_echo", Address: "192.0.2.5", Port: 53},
			{Node: "b", Method: "tcp", Address: "192.0.2.7", Port: 8105},
		},
	}
	for _, tc := range []struct {
		method             string
		target             int
		kind, port, status string
	}{
		{"auto", 0, "icmp", "", ""},
		{"icmp", 0, "icmp", "", ""},
		{"udp_echo", 1, "udp_echo", "53", ""},
		{"dns", 1, "dns", "53", ""},
		{"tcp", 2, "tcp", "8105", ""},
		{"tls", 2, "tls", "8105", ""},
		{"http", 2, "http", "8105", "204"},
		{"https", 2, "https", "8105", "204"},
	} {
		t.Run(tc.method, func(t *testing.T) {
			post := url.Values{"monitor_method": {tc.method}, "monitor_origin": {"a"}, "monitor_status": {"204"}, "prepared": {"private"}, "probe_http_path": {"/private"}, "target": {"0"}}
			next := monitorNext(plan.Kind, plan.ID, post)
			if strings.Contains(next, "private") {
				t.Fatal("unexpected submission in URL")
			}
			u, err := url.Parse(next)
			if err != nil || u.Path != probeDefinitionsPath+"/new" {
				t.Fatal(next, err)
			}
			q := u.Query()
			m := &panelMonitorSetup{ConnectionProbePlan: plan, Method: q.Get("method")}
			m.selectTarget(q)
			if m.Target != tc.target || m.SetupURL(-1) != next {
				t.Fatal(m.Target, next, m.SetupURL(-1))
			}
			o := &panelOperations{Monitor: m, DraftID: "123456789012", Form: map[string]string{}}
			p := &panel{}
			p.monitorForm(o)
			f := o.Form
			if f["node"] != "a" || f["probe_kind"] != tc.kind || f["probe_port"] != tc.port || f["probe_expected_status"] != tc.status || f["probe_address"] != plan.Targets[tc.target].Address || o.Prepared != nil {
				t.Fatal(f)
			}
			if tc.method == "dns" && f["probe_dns_query"] != "A" {
				t.Fatal(f)
			}
		})
	}
}

func TestMonitorSetupHintsAreOptional(t *testing.T) {
	m := &panelMonitorSetup{Method: "https"}
	m.Nodes = []string{"a", "b"}
	m.Targets = []controller.ConnectionProbeTarget{{Node: "b", Method: "udp_echo", Address: "192.0.2.1", Port: 53}}
	m.selectTarget(url.Values{"monitor_origin": {"gone"}})
	o := &panelOperations{Monitor: m, DraftID: "123456789012", Form: map[string]string{}}
	p := &panel{}
	p.monitorForm(o)
	if m.Target != -1 || o.Form["node"] != "b" || o.Form["probe_address"] != "" || o.Form["probe_port"] != "" {
		t.Fatal(m, o.Form)
	}
	m.selectTarget(url.Values{"target": {"0"}})
	p.monitorForm(o)
	if m.Target != 0 || o.Form["probe_port"] != "53" {
		t.Fatal(m, o.Form)
	}
	o.ProbeEditing = true
	o.Form["probe_address"] = "192.0.2.100"
	p.monitorForm(o)
	if o.Form["probe_address"] != "192.0.2.100" {
		t.Fatal("edit overwritten")
	}
}

func TestMonitorPlannedListener(t *testing.T) {
	pair := &controller.CreationPair{NodeA: "a", NodeB: "b"}
	review := controller.CreationOwnerReview{Plan: controller.CreationPlanRecord{Pair: pair, Stages: []controller.CreationPlannedStage{{Commands: []protocol.Command{
		{Node: "b", Action: "ensure", Resource: protocol.Resource{Backhaul: &protocol.Backhaul{Role: "server", Entry: "127.0.0.1:9300", Transport: "tcp"}}},
	}}}}}
	targets := review.ProbeTargets()
	if len(targets) != 1 || targets[0].Port != 9300 {
		t.Fatal(targets)
	}
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		var b strings.Builder
		if err := tpl.ExecuteTemplate(&b, "monitor_pick", map[string]any{"lang": lang, "pair": pair, "targets": targets, "hint": "tcp"}); err != nil {
			t.Fatal(err)
		}
		for _, expect := range []string{panelText(lang, "monitor_service"), panelText(lang, "monitor_basic"), "monitor_origin", "monitor_status", "127.0.0.1", targets[0].Key()} {
			if !strings.Contains(b.String(), expect) {
				t.Fatal(expect, b.String())
			}
		}
	}
	form := url.Values{"monitor_method": {"http"}, "monitor_origin": {"a"}, "monitor_listener": {targets[0].Key()}, "monitor_status": {"204"}}
	next := monitorNext("workflow", "path", form)
	u, err := url.Parse(next)
	if err != nil || strings.Contains(next, "127.0.0.1") {
		t.Fatal(next, err)
	}
	plan := controller.ConnectionProbePlan{Kind: "workflow", ID: "path", Nodes: []string{"a", "b"}, Pending: true}
	m := &panelMonitorSetup{ConnectionProbePlan: plan, Method: "http"}
	m.selectTarget(u.Query())
	if m.SetupURL(-1) != next || m.current(m.Snapshot) {
		t.Fatal("pending setup changed intent")
	}
	m.Pending = false
	m.Targets = append([]controller.ConnectionProbeTarget{{Node: "a", Method: "tcp", Port: 80}}, targets...)
	m.selectTarget(u.Query())
	o := &panelOperations{Monitor: m, DraftID: "123456789012", Form: map[string]string{}}
	p := &panel{}
	p.monitorForm(o)
	if m.Target != 1 || o.Form["probe_port"] != "9300" || o.Form["probe_address"] != "" {
		t.Fatal("wrong listener or remote loopback suggested", m, o.Form)
	}
	m.Targets = m.Targets[:1]
	m.selectTarget(u.Query())
	if m.Target != -1 {
		t.Fatal("stale listener silently switched")
	}
	var out strings.Builder
	if err := tpl.ExecuteTemplate(&out, "monitor_setup", panelPage{Lang: "fa", Ops: o}); err != nil || !strings.Contains(out.String(), panelText("fa", "monitor_manual")) {
		t.Fatal(err, out.String())
	}
}

func TestMonitorLinkDirection(t *testing.T) {
	a := controller.ConnectionProbeTarget{Node: "a", Method: "icmp", Address: "10.0.0.2"}
	b := controller.ConnectionProbeTarget{Node: "b", Method: "icmp", Address: "10.0.0.1"}
	for _, targets := range [][]controller.ConnectionProbeTarget{{a, b}, {b, a}} {
		for _, method := range []string{"auto", "icmp"} {
			for _, origin := range []string{"a", "b"} {
				for _, explicit := range []string{"", "target", "monitor_listener"} {
					m := &panelMonitorSetup{Method: method, ConnectionProbePlan: controller.ConnectionProbePlan{Nodes: []string{"a", "b"}, Targets: targets}}
					q := url.Values{"monitor_origin": {origin}}
					switch explicit {
					case "target":
						q.Set("target", "0")
					case "monitor_listener":
						q.Set("monitor_listener", targets[0].Key())
					}
					m.selectTarget(q)
					o := &panelOperations{Monitor: m, DraftID: "123456789012", Form: map[string]string{}}
					(&panel{}).monitorForm(o)
					want := a.Address
					if origin == "b" {
						want = b.Address
					}
					if explicit != "" && targets[0].Node != origin {
						want = ""
					}
					if o.Form["node"] != origin || o.Form["probe_kind"] != "icmp" || o.Form["probe_address"] != want {
						t.Fatalf("%s %s %s: %v", method, origin, explicit, o.Form)
					}
				}
			}
		}
	}
}

func TestMonitorRebindReview(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	m := &panelMonitorSetup{}
	m.Changes = []controller.ProbeMemberChange{{Previous: controller.InspectSelection{OperationID: "create-old"}, Current: controller.InspectSelection{Node: "node1", Resource: "frp:server", Source: "central", OperationID: "restart-new", Epoch: "epoch"}}}
	for _, lang := range []string{"en", "fa"} {
		for _, ready := range []bool{false, true} {
			o := &panelOperations{Monitor: m, Form: map[string]string{}, ProbeEditing: true}
			m.Blocked = !ready
			if ready {
				m.Targets = []controller.ConnectionProbeTarget{{Node: "node1"}}
				o.Prepared = &protocol.Command{Node: "node1"}
			}
			var out strings.Builder
			if err = tpl.ExecuteTemplate(&out, "monitor_setup", panelPage{Lang: lang, CSRF: "csrf", Ops: o}); err != nil {
				t.Fatal(err)
			}
			body := out.String()
			for _, want := range []string{"create-old", "restart-new", "node1", "frp:server", panelText(lang, "monitor_rebind")} {
				if !strings.Contains(body, want) {
					t.Fatal(lang, want)
				}
			}
			if strings.Contains(body, "/connectivity/inspect") == ready || strings.Contains(body, panelText(lang, "monitor_rebind_confirm")) != ready {
				t.Fatal(body)
			}
		}
	}
}
