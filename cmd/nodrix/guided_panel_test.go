package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestGuidedUpdateEvidence(t *testing.T) {
	for _, r := range []updateReceipt{
		{State: "rejected", Phase: "backup", Reason: "rejected"},
		{State: "rejected", Phase: "verify", Reason: "verification_failed"},
		{State: "recovery_required", Phase: "backup"},
		{State: "recovery_required"},
		{State: "rolled_back", Phase: "health"},
	} {
		run := controllerResult(r)
		if run.Phase != r.Phase {
			t.Fatal("incorrect failed step", r, run.Phase)
		}
		for _, step := range run.Phases() {
			status := run.StepStatus(step)
			if status == "verified" || status != "" && step != r.Phase {
				t.Fatal("unobserved success", step, r)
			}
		}
	}
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	snapshot := testUpdateSnapshot()
	snapshot.Catalog.Checked = now
	snapshot.Catalog.Failure = "source_unavailable"
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, success := range []time.Time{{}, now.Add(-time.Hour)} {
			snapshot.Catalog.Release.CheckedAt = success
			view := projectUpdates(snapshot, "")
			if !view.Checked.Equal(now) || !view.Successful.Equal(success) {
				t.Fatal("wrong cache freshness")
			}
			page := panelPresentationFixture(lang, "settings_updates")
			page.Ops.Updates.Guided = &guidedPanel{guidedUpdateView: view}
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "panel.html", page); err != nil {
				t.Fatal(err)
			}
			requirePanelText(t, b.Bytes(), "10:00:00 UTC")
			if strings.Contains(b.String(), panelText(lang, "gu_cached")) == success.IsZero() {
				t.Fatal("misreported last success")
			}
			if !success.IsZero() {
				requirePanelText(t, b.Bytes(), "09:00:00 UTC")
			}
		}
	}
}

func TestGuidedUpdateInventorySearch(t *testing.T) {
	n := protocol.NodeInventory{Node: "node-93", Metadata: &protocol.NodeMetadata{Labels: map[string]string{"name": "Branch", "location": "Frankfurt, Germany", "country_code": "DE"}, Groups: []string{"Core", "Round2"}}}
	row := guidedAgentNode(n, updateCatalog{}, time.Now(), time.Minute, []string{"192.0.2.24/24", "2001:db8::1/64"})
	if row.Address != "192.0.2.24" || row.Flag() != "🇩🇪" {
		t.Fatal(row)
	}
	for _, q := range []string{"آلمان", "Germany", "frankfurt", "Branch", "192.0.2.24", "2001:db8::1", "node-93"} {
		if !row.Matches(guidedUpdateRequest{Group: "Round2", Search: q}) {
			t.Fatal("missing search", q, row.SearchText())
		}
	}
	delete(n.Metadata.Labels, "country_code")
	if knownPanelCountry(n.Metadata.Labels).Code != "DE" {
		t.Fatal("explicit country name not recognized")
	}
	n.Metadata.Labels["location"] = "CA"
	if knownPanelCountry(n.Metadata.Labels).Code != "" {
		t.Fatal("inferred a country from ambiguous abbreviation")
	}
	n.Metadata.Labels["country_code"] = "ZZ"
	if knownPanelCountry(n.Metadata.Labels).Code != "" {
		t.Fatal("invented flag for unknown region")
	}
}
