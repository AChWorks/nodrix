package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestConnectionNativeEditRenderedEligibility(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	selection := controller.InspectSelection{Node: "node-a", Resource: "backhaul:one", Source: "central"}
	member := controller.CreationEvidenceMember{
		CreationPairMember: controller.CreationPairMember{Selection: selection, Current: &controller.CreationPairCurrentRecord{Selection: selection}},
		Inspection:         &controller.ConnectionMemberInspection{ID: "inspection-one", State: "verified", ConfigurationAvailable: true},
		RuntimeState:       "unknown", RuntimeReason: "receipt_freshness_unqualified", PeerState: "unmeasured", PayloadState: "unmeasured",
	}
	// The inspection projection is present only after full Job authorization.
	// Exercise the separate presentation grant on that already-scoped input.
	jobGrant := controller.AccessGrant{Operation: "job", Node: selection.Node, Resource: selection.Resource}
	account := &controller.HumanAccount{Grants: []controller.AccessGrant{jobGrant, {Operation: "operation_preview", Node: selection.Node, Resource: selection.Resource, Action: protocol.NativeConfigurationAction}}}
	for _, lang := range []string{"en", "fa"} {
		for _, tc := range []struct {
			name, state                                         string
			available, human, grant, historical, readOnly, want bool
		}{
			{"owner", "verified", true, false, false, false, false, true},
			{"human grant", "verified", true, true, true, false, false, true},
			{"human no grant", "verified", true, true, false, false, false, false},
			{"unsupported", "verified", false, false, false, false, false, false},
			{"pending", "queued", false, false, false, false, false, false},
			{"historical", "verified", true, false, false, true, false, false},
			{"read only", "verified", true, false, false, false, true, false},
		} {
			t.Run(lang+"/"+tc.name, func(t *testing.T) {
				m := member
				m.Inspection = &controller.ConnectionMemberInspection{ID: "inspection-one", State: tc.state, ConfigurationAvailable: tc.available}
				selected := &controller.HumanAccount{Grants: []controller.AccessGrant{jobGrant}}
				if tc.grant {
					selected = account
				}
				page := panelPage{Lang: lang, Human: tc.human, HumanView: &panelHumanView{Selected: selected}}
				var out bytes.Buffer
				err := tpl.ExecuteTemplate(&out, "connection_member_record", map[string]any{"page": page, "member": m, "historicalGroup": tc.historical, "readOnly": tc.readOnly})
				if err != nil {
					t.Fatal(err)
				}
				got := strings.Contains(out.String(), "/inspection-one#native-configuration-edit")
				if got != tc.want {
					t.Fatalf("edit link = %v, want %v", got, tc.want)
				}
			})
		}
	}
}

func TestNativeEditFRPBackProjectionRendersEditedRows(t *testing.T) {
	v := connectionFixtureForm()
	v.Set("connectivity", "direct")
	v.Set("server_host", "192.0.2.11")
	v.Set("transfer", "frp")
	v.Set("proxy_name", "fixture")
	v.Set("proxy_protocol", "tcp")
	v.Set("proxy_backend", "127.0.0.1:9999")
	v.Set("proxy_port", "0")
	draft, err := connectionFormDraft(v)
	if err != nil {
		t.Fatal(err)
	}
	for _, end := range draft.Transfer {
		if end.Resource.FRP.Client == nil {
			continue
		}
		job := controller.Job{State: "verified", Command: protocol.Command{ID: "inspection", Action: "inspect", Resource: end.Resource, InstanceLifecycle: &protocol.InstanceLifecycleSelection{}},
			Receipt: &protocol.Receipt{DesiredLifecycle: protocol.InstanceStopped, LifecycleRevision: "owned", NativeInstanceIdentity: "instance", NativeInstanceRevision: "native"}}
		first := &panelOperations{}
		fillConfigurationForm(first, job)
		fields := editNativeFieldValues(first)
		fields.Set("frp_proxy_backend", "127.0.0.1:9876")
		target, err := readNativeConfigurationTarget(job.Command.Resource, fields)
		if err != nil {
			t.Fatal(err)
		}
		if target.FRP.Credential != job.Command.Resource.FRP.Credential {
			t.Fatal("retained credential reference changed")
		}
		job.Command.Resource = target
		reopened := &panelOperations{}
		fillConfigurationForm(reopened, job)
		tpl, err := newPanelTemplate()
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "native_configuration_edit", map[string]any{"page": panelPage{Lang: "en", Ops: reopened}, "job": job}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), `name="frp_proxy_backend" dir="ltr" value="127.0.0.1:9876"`) {
			t.Fatal("edited FRP proxy row not rendered")
		}
		return
	}
	t.Fatal("missing FRP client fixture")
}
