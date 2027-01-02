package main

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

// The shell identifies the stable home of each server-rendered view without
// manufacturing navigation destinations or exposing owner links to humans.
func TestPanelShellNavigation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	groups := map[string][]string{
		"/overview":                        {"overview", "overview_empty"},
		"/nodes":                           {"nodes", "node", "node_management", "register", "node_add", "onboarding_new", "onboarding_create", "onboarding_identity_requested"},
		"/connectivity/connections":        {"connectivity", "connections", "connection_new", "connection_detail", "capabilities", "diagnosis", "frp_registration"},
		"/monitoring":                      {"monitoring", "monitoring_fleet", "monitoring_collection", "reachability", "probe_detail", "probe_definitions", "probe_definition", "probe_definition_form"},
		"/connectivity/services":           {"services", "service_edit"},
		"/connectivity/path-qualification": {"path_runs", "path_new", "path_detail"},
		"/monitoring?view=quality":         {"monitoring_quality"},
		"/operations":                      {"operations", "job", "operation_new"},
		"/backups":                         {"backups", "backup", "schedules", "restore", "import", "plan"},
		"/storage":                         {"storage", "storage_empty", "monitoring_retention"},
		"/settings":                        {"settings", "settings_access", "owner_users"},
		"/human/nodes":                     {"human_nodes", "human_node", "human_node_limited"},
		"/human/connections/new":           {"human_resources"},
		"/human/connections":               {"human_connection_detail"},
		"/human/monitoring":                {"human_monitoring_fleet"},
		"/human/jobs":                      {"human_jobs", "human_job"},
		"/human/settings":                  {"human_settings"},
	}
	for _, lang := range []string{"en", "fa"} {
		for href, pages := range groups {
			for _, name := range pages {
				t.Run(lang+"/"+name, func(t *testing.T) {
					v := panelPresentationFixture(lang, name)
					var b bytes.Buffer
					if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
						t.Fatal(err)
					}
					html := b.String()
					start, end := strings.Index(html, `<aside id="navigation"`), strings.Index(html, `</aside>`)
					if start < 0 || end < start {
						t.Fatal("missing authenticated navigation")
					}
					nav := html[start:end]
					if strings.Count(nav, `aria-current="page"`) != 1 ||
						!regexp.MustCompile(`<a href="`+regexp.QuoteMeta(href)+`"[^>]*aria-current="page"`).MatchString(nav) {
						t.Errorf("expected exactly one current link to %s", href)
					}
					if !strings.Contains(html, `aria-controls="navigation" hidden`) || strings.Contains(nav, `data-nav-enhanced`) {
						t.Error("no-script shell must expose navigation and hide the enhancement toggle")
					}
					if v.Human && (strings.Contains(nav, `href="/overview"`) || strings.Contains(nav, `href="/backups"`)) {
						t.Error("human shell exposed owner navigation")
					}
				})
			}
		}
	}
}

func TestShellDirectoryMatchesSessionGrants(t *testing.T) {
	for _, lang := range []string{"en", "fa"} {
		owner := panelPage{Lang: lang}
		count := 0
		seen := map[string]bool{}
		for _, section := range owner.ShellSections() {
			for _, link := range append([]shellLink{section.shellLink}, section.Children...) {
				if !strings.HasPrefix(link.URL, "/") || seen[link.URL] || link.Title == "" || strings.HasPrefix(link.Title, "nx_") {
					t.Fatalf("invalid %s directory destination %#v", lang, link)
				}
				seen[link.URL] = true
				count++
			}
		}
		// The forty approved authenticated destinations plus sign-in.
		if count != 40 || len(owner.ShellSections()) != 11 {
			t.Fatalf("directory %d, sections %d", count, len(owner.ShellSections()))
		}
		owner.Offline = true
		for _, s := range owner.ShellSections() {
			if s.Searchable || len(s.Children) > 0 || s.URL != "/restore" && s.URL != "/settings" && s.URL != "/storage" {
				t.Fatal(s)
			}
		}
		human := panelPage{Human: true, Lang: lang, HumanView: &panelHumanView{CanMonitoring: true, CanNodes: true, CanServiceSave: true}}
		for _, s := range human.ShellSections() {
			if !strings.HasPrefix(s.URL, "/human/") || len(s.Children) > 0 || s.Searchable != (s.Icon == "nodes") || s.Icon == "chart" || s.Icon == "gauge" {
				t.Fatal(s)
			}
		}
	}
}

func TestOverviewKeepsDestinationsAndObservationsDistinct(t *testing.T) {
	view := panelPresentationFixture("en", "overview")
	groups := view.OverviewChecks()
	nodes, services := groups[0].Columns, groups[1].Columns
	if len(nodes) != 3 || len(services) != 1 || nodes[0].Iran.Class != "mixed" || nodes[0].Other.Class != "unconfirmed" ||
		nodes[1].Index != 2 || services[0].Index != 1 || view.OverviewIranCounts().Observed != 0 {
		t.Fatalf("misattribution: %+v %+v", nodes, services)
	}
	if services[0].Iran.Class != "stale" || services[0].Other.Class != "unmeasured" {
		t.Fatalf("stale and absent evidence conflated: %+v", services[0])
	}
	view.Ops.Automatic.Targets[1].Report.Iran = "observed"
	if view.OverviewChecks()[1].Columns[0].Iran.Class != "stale" {
		t.Fatal("stale result promoted")
	}
	view.Ops.Automatic.Targets[0].Report.Iran = "observed"
	if view.OverviewIranCounts().Observed != 1 {
		t.Fatal("current result lost")
	}
	view.Ops.Automatic.Targets[0].Report.Freshness = "stale"
	if view.OverviewIranCounts().Observed != 0 || view.OverviewChecks()[0].Columns[0].Iran.Class != "stale" {
		t.Fatal("old reply counted as current")
	}
	// Each address must stay with its reported target. Never fold a TCP
	// service observation into a node or infer a single blended response.
	targets := view.Ops.Automatic.Targets
	targets[2].Node = targets[0].Node
	peers := view.NodePings()
	pair := peers[targets[0].Node]
	readings := pair.Iran.Items
	if len(peers) != 2 || len(readings) != 2 || readings[0].Address != targets[0].Address ||
		readings[0].Class != "stale" || readings[1].Address != targets[2].Address ||
		pair.Other.Items[1].Class != view.OverviewChecks()[0].Columns[1].Other.Class {
		t.Fatalf("wrong destination or region: %+v", peers)
	}
	view.Human = true
	if len(view.OverviewChecks()) > 0 || len(view.NodePings()) != 0 {
		t.Fatal("owner-only columns rendered")
	}
}

func TestOverviewFreshCapacityAndOperationCreation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelPresentationFixture(lang, "overview")
		r := v.Ops.MonitoringOverview.Fleet.Resources["fixture-node"]
		for _, state := range []string{"recent", "stale"} {
			r.Source.State = state
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			body := b.String()
			create, _, _ := strings.Cut(body, `<p role="status" data-retry`)
			if strings.Contains(create, `href="/operations/new?node="`) || !strings.Contains(create, `href="/connectivity/path-qualification/new"`) || !strings.Contains(body, `href="/operations/new?node="`) {
				t.Fatalf("%s: Create should offer a new path test and keep the operation picker in details", lang)
			}
			for _, key := range []string{"data-memory", "data-disk"} {
				_, rest, found := strings.Cut(body, "<td "+key+">")
				cell, _, _ := strings.Cut(rest, "</td>")
				if found != (state == "recent") || (found && !strings.Contains(cell, "<meter ")) {
					t.Fatalf("%s: %s has wrong %s state", lang, key, state)
				}
			}
		}
	}
}
