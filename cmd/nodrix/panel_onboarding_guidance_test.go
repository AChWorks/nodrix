package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestEnrollmentProgress(t *testing.T) {
	profile := independentNodeProfile{Artifact: bundleIdentity([]byte("build"))}
	var n protocol.NodeInventory
	v := panelIndependentView{Mode: "command", State: "pending"}
	if p := v.enrollmentProgress(profile, true, n, ""); !p.Registered || p.Installed || p.Authenticated || p.Ready || p.Next != "onboarding_join_step" {
		t.Fatal("registration implied installation or contact", p)
	}
	v.Mode = "ssh"
	v.SSHResult = &independentSSHReceipt{State: "onboarding_ssh_completed"}
	if p := v.enrollmentProgress(profile, true, n, ""); !p.Installed || p.Ready || p.Authenticated {
		t.Fatal("installer success mistaken for contact", p)
	}
	v.State = "enrolled"
	v.SSHResult = nil
	if p := v.enrollmentProgress(profile, true, n, "recent"); !p.Authenticated || p.Ready || p.Installed {
		t.Fatal("join without runtime", p)
	}
	n.LastRuntime = &protocol.AgentRuntimeObservation{ReceivedAt: time.Now()}
	n.LastRuntime.Identity.Artifact = bundleIdentity([]byte("different"))
	if p := v.enrollmentProgress(profile, true, n, "recent"); p.Ready || p.Installed || p.Next != "onboarding_runtime_differs" {
		t.Fatal("wrong runtime", p)
	}
	n.LastRuntime.Identity.Artifact = profile.Artifact
	for _, state := range []string{"unknown", "stale", "recent"} {
		if p := v.enrollmentProgress(profile, true, n, state); !p.Installed || !p.Authenticated || p.Ready != (state == "recent") || !p.RuntimeAt.Equal(n.LastRuntime.ReceivedAt) {
			t.Fatal(state, p)
		}
	}
	for _, state := range []string{"conflict", "revoked", "onboarding_cancelled", "pending_expired", "absent"} {
		v.State = state
		if p := v.enrollmentProgress(profile, false, n, "recent"); p.Ready || p.Authenticated || p.Installed {
			t.Fatal(state, p)
		}
	}
}

func TestOnboardingLiveStatusPreservesCommand(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		page := onboardingIdentityTemplateFixture(lang, "create")
		page.Page = "onboarding_command"
		page.Onboarding.Independent = &panelIndependentView{
			ID: "operation", Node: "edge", NodeName: "Edge <A>", Mode: "command", State: "pending", Command: "synthetic-invitation", Progress: enrollmentProgress{Registered: true, Next: "onboarding_join_step"},
		}
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "onboarding_independent", page); err != nil {
			t.Fatal(err)
		}
		s := out.String()
		_, status, ok := strings.Cut(s, `data-connection-live="enrollment-command-operation"`)
		if !ok {
			t.Fatal("missing selection-bound live region")
		}
		status, rest, ok := strings.Cut(status, "</section>")
		if !ok || strings.Contains(status, "synthetic-invitation") || !strings.Contains(rest, "synthetic-invitation") ||
			!strings.Contains(s, `data-enrollment-status="/node-onboarding/command/operation?lang=`+lang+`"`) ||
			!strings.Contains(s, `href="/node-onboarding/command/operation" target="_blank"`) {
			t.Fatal("refresh must preserve one-time command")
		}
		for _, want := range []string{"Edge &lt;A&gt;", "edge", panelText(lang, "onboarding_join_step"), panelText(lang, "onboarding_confirmed"), panelText(lang, "onboarding_unconfirmed")} {
			if !strings.Contains(status, want) {
				t.Error(lang, want)
			}
		}
	}
}

func TestPathToolStatusAtContact(t *testing.T) {
	now := time.Now()
	available := false
	n := protocol.NodeInventory{Node: "edge", Enrolled: true, LastSeen: &now, LastRuntime: &protocol.AgentRuntimeObservation{ReceivedAt: now}}
	page := controller.BrowsePage[protocol.NodeInventory]{AsOf: now, Epoch: "ep", ContactAgeSeconds: 180}
	check := func(want string) {
		t.Helper()
		row := pathToolAt(page, n)
		if row.Status != want || row.At.IsZero() != (want == "nt_tool_unknown") {
			t.Fatal(want, row)
		}
	}
	check("nt_tool_unknown")
	n.LastRuntime.IPerf3Available = &available
	check("nt_tool_missing")
	available = true
	page.AsOf = now.Add(180 * time.Second)
	check("nt_tool_present")
	page.AsOf = page.AsOf.Add(time.Nanosecond)
	check("nt_tool_unknown")
	page.AsOf = now.Add(-time.Second)
	check("nt_tool_unknown")
	page.AsOf = now
	n.Revoked = true
	check("nt_tool_unknown")
	n.Revoked = false
	n.WriterGeneration = "old"
	check("nt_tool_unknown")
}

func TestPathToolDraftAndReview(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		page := operationalTemplateFixture(lang, "path_new")
		page.Ops.PathTools = []panelPathTool{{Node: "manual", Name: "Edge <A>", Status: "nt_tool_missing", At: time.Now()}, {Node: "other", Name: "other", Status: "nt_tool_unknown"}}
		for _, review := range []bool{false, true} {
			if review {
				page.Ops.PathPrepared = &controller.PreparedPathRun{}
			}
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "path_new", page); err != nil {
				t.Fatal(err)
			}
			s := b.String()
			for _, want := range []string{"Edge &lt;A&gt;", "manual", "other", panelText(lang, "nt_tool_missing"), panelText(lang, "nt_tool_unknown"), "<details open>", "sudo apt-get install iperf3", "path_workload.iperf3"} {
				if !strings.Contains(s, want) {
					t.Error(lang, want)
				}
			}
			if strings.Contains(s, `name="check_tools" value="yes" formnovalidate`) == review ||
				strings.Contains(s, `action="/connectivity/path-qualification/submit"`) != review ||
				review && strings.Index(s, "data-path-tools") > strings.Index(s, `class="card preview-card"`) {
				t.Error("prerequisite check and signed review must remain independent")
			}
		}
	}
}
