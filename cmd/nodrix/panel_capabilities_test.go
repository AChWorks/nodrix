package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
)

func TestPanelSTLProviderCapabilityPresentation(t *testing.T) {
	tpl, err := newPanelTemplateWithContact(180 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	yes, no := true, false
	provider := &engine.STLProviderCapabilities{
		Schema: 1, IntentSchema: 1, ResponseSchema: 1, ReplacementExpectedPhase: &yes,
		ConditionalOperations: []string{"ensure", "repair"}, Modes: []engine.STLProviderMode{{
			Backend: "masque", Encapsulation: "tls", Implementation: "supported",
			RoleSemantics: "dial_listen", UnderlayFamilies: []string{"ipv4", "ipv6"}, LinkAddressFamilies: []string{"ipv4"},
			LocalActivation: &yes, LocalMTUEdit: &no, LocalPrerequisites: "not_checked",
			CreateCommand: "create-masque", CreateSchemas: []int{1}, PairingFormat: "protected_masque_json", PairingSchemas: []int{1},
		}},
	}
	for _, lang := range []string{"en", "fa"} {
		dir := "ltr"
		if lang == "fa" {
			dir = "rtl"
		}
		for _, observed := range []bool{false, true} {
			report := engine.AdapterCapability{Adapter: "stl", Qualification: "needs_validation", Profiles: []engine.ModeProfile{{Mode: "gre"}}}
			if observed {
				report.STLProvider = provider
			}
			v := panelPage{Page: "capabilities", Lang: lang, Dir: dir, Ops: &panelOperations{Discovery: &controller.NodeDiscovery{Report: &evidence.CapabilityEvidence{State: "complete", Adapters: []engine.AdapterCapability{report}}}, Form: map[string]string{}}}
			var b bytes.Buffer
			if err = tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			raw := b.String()
			for _, value := range []string{"operating.contact_age_seconds", "3m0s", "poll_interval", panelText(lang, "capability_profiles"), "gre", panelText(lang, "cap_state_needs_validation")} {
				if !strings.Contains(raw, value) {
					t.Fatalf("missing %q (%s)", value, lang)
				}
			}
			if observed {
				for _, value := range []string{panelText(lang, "capability_provider_profiles"), "masque / tls", "dial_listen", "create-masque", "protected_masque_json", "not_checked", panelText(lang, "capability_provider_yes"), panelText(lang, "capability_provider_no"), panelText(lang, "unknown")} {
					if !strings.Contains(raw, value) {
						t.Fatalf("missing %q (%s)", value, lang)
					}
				}
			} else if !strings.Contains(raw, panelText(lang, "capability_provider_unknown")) || strings.Contains(raw, "create-masque") {
				t.Fatal("missing contract promoted to provider data")
			}
		}
	}
}
