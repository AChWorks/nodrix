package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
)

func TestOverviewChecksGroupBySubjectAndKeepOriginalReports(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelPresentationFixture(lang, "overview")
		a := v.Ops.Automatic
		node := a.Targets[0]
		// One address is both a node Ping target and a service ingress.
		// The observed service Ping must never improve the node summary.
		ingress := controller.AutomaticTarget{Address: node.Address, Service: "svc-1", Endpoint: "udp-in", Method: "ping",
			Report: &controller.ExternalReport{CompletedAt: a.AsOf.Add(-time.Second), Freshness: "recent", Iran: "observed", Other: "mixed"}}
		a.Targets = append(a.Targets, ingress)
		groups := v.OverviewChecks()
		if len(groups) != 2 {
			t.Fatal(groups)
		}
		nodes, services := groups[0], groups[1]
		if nodes.Board != "fleet" || nodes.Method != "Ping" || len(nodes.Columns) != 3 || nodes.Columns[1].Index != 2 ||
			nodes.Iran["mixed"] != 1 || nodes.Iran["unmeasured"] != 2 || nodes.Other["unconfirmed"] != 1 || !nodes.Latest.Equal(a.Targets[2].Report.CompletedAt) {
			t.Fatalf("node evidence changed: %+v", nodes)
		}
		if services.Board != "services" || services.Method != "TCP / Ping" || len(services.Columns) != 2 || services.Columns[1].Index != 4 ||
			services.Iran["observed"] != 1 || services.Iran["stale"] != 1 || services.Other["unmeasured"] != 1 || services.Other["mixed"] != 1 ||
			!services.Latest.Equal(ingress.Report.CompletedAt) {
			t.Fatalf("wrong service association: %+v", services)
		}
		if got := v.OverviewIranCounts(); got != (overviewIranCounts{Review: 1, Unknown: 2, Total: 3}) {
			t.Fatal(got)
		}
		var b bytes.Buffer
		if err := tpl.ExecuteTemplate(&b, "automatic_checks", map[string]any{"page": v, "overview": true}); err != nil {
			t.Fatal(err)
		}
		body := b.String()
		_, tail, ok := strings.Cut(body, `data-check-set="fleet"`)
		fleet, service, split := strings.Cut(tail, `data-check-set="services"`)
		if !ok || !split || strings.Contains(fleet, "udp-in") || !strings.Contains(service, `data-target="4" title="svc-1 · udp-in · Ping · `+node.Address) ||
			!strings.Contains(body, `data-check-row="4"`) || !strings.Contains(body, `data-check-report="4"`) {
			t.Fatalf("%s: wrong report or tab", lang)
		}
		v.Human = true
		if len(v.OverviewChecks()) != 0 || v.OverviewIranCounts().Total != 0 || len(v.OverviewCheckPlaces()) != 0 {
			t.Fatal("owner-only targets exposed")
		}
	}
}

func TestOverviewChecksCountAllBandsAndMissingTargets(t *testing.T) {
	v := panelPresentationFixture("en", "overview")
	a := v.Ops.Automatic
	a.Targets = nil
	if groups := v.OverviewChecks(); len(groups) != 2 || groups[0].Method != "" || groups[1].Method != "" || !groups[0].Latest.IsZero() {
		t.Fatal(groups)
	}
	for i := 0; i < 25; i++ {
		a.Targets = append(a.Targets, controller.AutomaticTarget{Node: "a", Method: "ping", Report: &controller.ExternalReport{
			CompletedAt: a.AsOf, Freshness: "recent", Iran: "observed", Other: "issue",
		}})
	}
	a.Targets[12].Report.Freshness = "stale"
	a.Targets[17].Report.Iran = "unconfirmed"
	a.Targets[20].Report.CompletedAt = time.Time{}
	a.Targets[24].Report.Iran = "mixed"
	g := v.OverviewChecks()[0]
	if len(g.Columns) != 25 || g.Iran["observed"] != 21 || g.Iran["stale"] != 1 || g.Iran["mixed"] != 1 || g.Iran["unmeasured"] != 1 || g.Other["issue"] != 23 {
		t.Fatal(g)
	}
	if got := v.OverviewIranCounts(); got != (overviewIranCounts{Observed: 21, Unknown: 3, Review: 1, Total: 25}) {
		t.Fatal(got)
	}
}

func TestOverviewCheckCompletionClock(t *testing.T) {
	v := panelPresentationFixture("en", "overview")
	a := v.Ops.Automatic
	latest := a.AsOf.Add(-time.Minute)
	a.Targets = nil
	for _, report := range []*controller.ExternalReport{
		{Freshness: "recent", CompletedAt: latest},
		{Freshness: "stale", CompletedAt: latest.Add(-time.Hour)},
		nil, {Freshness: "unknown"},
		{Freshness: "unknown", CompletedAt: a.AsOf.Add(time.Hour)},
	} {
		a.Targets = append(a.Targets, controller.AutomaticTarget{Service: "svc-1", Method: "tcp", Report: report})
	}
	if got := v.OverviewChecks()[1].Latest; !got.Equal(latest) {
		t.Fatal("invalid completion replaced latest check", got)
	}
	if got := v.BoardServices(v.OverviewNodeTerms())["svc-1"].Last; !got.Equal(latest) {
		t.Fatal("invalid service check time", got)
	}
	items := v.ServiceSignals()["svc-1"].Iran.Items
	if len(items) != 5 || items[1].CompletedAt.IsZero() || !items[2].CompletedAt.IsZero() || !items[3].CompletedAt.IsZero() || !items[4].CompletedAt.IsZero() {
		t.Fatal("lost stale clock or included unknown clock")
	}
}
