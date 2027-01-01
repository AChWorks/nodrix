package main

import (
	"bytes"
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
)

func TestManagedRelaySelection(t *testing.T) {
	v := &panelRelay{Target: "controller.invalid:7790", Enrollment: "controller.invalid:7788"}
	form := url.Values{"relay_action": {"ensure"}, "management_listen": {"192.0.2.1:17790"}, "enrollment_listen": {"192.0.2.1:17788"}, "enrollment_address": {"public.invalid:443"}, "management_target": {"other.invalid:443"}}
	x, e := relayIntent(v, "edge", form)
	if e != nil || x.Relay.Management.Target != v.Target || x.Relay.Management.Address != form.Get("management_listen") || x.Relay.Enrollment.Target != v.Enrollment {
		t.Fatal(x, e)
	}
	s := controller.ManagedRelayStatus{Node: x.Node, ID: x.ID, Operation: x.Operation, State: "ready", Ready: true, Managed: true, Relay: x.Relay}
	choices := func(online bool, origin string) []relayChoice {
		return relayChoices([]controller.ManagedRelayStatus{s}, "consumer", []string{v.Target}, online, origin)
	}
	c := choices(true, v.Enrollment)
	if len(c) != 1 || c[0].Enrollment != "public.invalid:443" || len(choices(true, "other.invalid:443")) != 0 {
		t.Fatal(c)
	}
	if _, e = selectRelay(c, c[0].Key, "edge", v.Target); e == nil {
		t.Fatal("self relay")
	}
	if _, e = selectRelay(c, c[0].Key, "consumer", "other.invalid:7790"); e == nil {
		t.Fatal("foreign profile")
	}
	s.Operation = "new-operation"
	if _, e = selectRelay(choices(true, v.Enrollment), c[0].Key, "consumer", v.Target); e == nil {
		t.Fatal("stale choice")
	}
	s.Relay.Enrollment = nil
	if len(choices(true, v.Enrollment)) != 0 || len(choices(false, "")) != 1 {
		t.Fatal("offline management only")
	}
	s.Ready = false
	if len(choices(false, "")) != 0 {
		t.Fatal("stale listener")
	}
	s.Dependents = []string{"consumer"}
	v.Statuses = []controller.ManagedRelayStatus{s}
	form = url.Values{"relay_action": {"remove"}, "expected": {s.Operation}}
	if _, e = relayIntent(v, "edge", form); e == nil {
		t.Fatal("removed in-use relay")
	}
	v.Statuses[0].Dependents = nil
	if _, e = relayIntent(v, "edge", form); e != nil {
		t.Fatal(e)
	}
}

func TestManagedRelayReview(t *testing.T) {
	p := &panel{}
	d := &panelManagementPaths{Node: "edge", Relay: &panelRelay{Target: "controller.invalid:7790"}}
	s := panelSession{ViewKey: "fixture"}
	f := url.Values{"action": {"relay_review"}, "relay_action": {"ensure"}, "management_listen": {"192.0.2.1:17790"}}
	if err := p.relayAction(context.Background(), d, f, s); err != nil {
		t.Fatal(err)
	}
	tpl, e := newPanelTemplateWithContact(180 * time.Second)
	if e != nil {
		t.Fatal(e)
	}
	for _, lang := range []string{"en", "fa"} {
		v := operationalTemplateFixture(lang, "node_management")
		v.Ops.ManagementPaths = d
		var b bytes.Buffer
		if e = tpl.ExecuteTemplate(&b, "relay_panel", v); e != nil {
			t.Fatal(e)
		}
		for _, part := range []string{"controller.invalid:7790", "192.0.2.1:17790", "relay_apply", d.Relay.Signature, "3m0s", "poll_interval"} {
			requirePanelText(t, b.Bytes(), part)
		}
	}
	f.Set("action", "relay_apply")
	f.Set("selection", d.Relay.Raw)
	f.Set("signature", d.Relay.Signature)
	if p.relayAction(context.Background(), d, f, s) == nil {
		t.Fatal("missing confirmation")
	}
	f.Set("confirm", "yes")
	if p.relayAction(context.Background(), d, f, panelSession{ViewKey: "other"}) == nil {
		t.Fatal("cross session")
	}
	f.Set("management_listen", "192.0.2.1:17791")
	if p.relayAction(context.Background(), d, f, s) == nil {
		t.Fatal("tampered listener")
	}
}
