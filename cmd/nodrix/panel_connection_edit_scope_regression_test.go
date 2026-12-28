package main

import (
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestNativeConfigurationEditRetainsFRPIdentityAndMaterial(t *testing.T) {
	values := connectionFixtureForm()
	values.Set("connectivity", "direct")
	values.Set("server_host", "192.0.2.11")
	values.Set("transfer", "frp")
	values.Set("proxy_name", "fixture")
	values.Set("proxy_protocol", "tcp")
	values.Set("proxy_backend", "127.0.0.1:9999")
	values.Set("proxy_port", "0")
	draft, err := connectionFormDraft(values)
	if err != nil {
		t.Fatal(err)
	}
	if len(draft.Transfer) != 2 {
		t.Fatalf("expected both FRP endpoints, got %d", len(draft.Transfer))
	}
	for _, end := range draft.Transfer {
		source := end.Resource
		job := controller.Job{State: "verified",
			Command: protocol.Command{Resource: source, Action: "inspect", InstanceLifecycle: &protocol.InstanceLifecycleSelection{}},
			Receipt: &protocol.Receipt{DesiredLifecycle: protocol.InstanceStopped, LifecycleRevision: "owned", NativeInstanceIdentity: "instance", NativeInstanceRevision: "native"}}
		ops := &panelOperations{}
		fillConfigurationForm(ops, job)
		fields := editNativeFieldValues(ops)
		fields.Set("credential", "untrusted")
		fields.Set("role", "untrusted")
		fields.Set("frp_certificate", "untrusted")
		fields.Set("frp_key", "untrusted")
		fields.Set("frp_trusted_ca", "untrusted")
		fields.Set("frp_registration_credential", "untrusted")
		if source.FRP.Server != nil {
			fields.Set("frp_control", "192.0.2.12:7001")
		} else {
			fields.Set("frp_server", "192.0.2.12:7001")
		}
		target, err := readNativeConfigurationTarget(source, fields)
		if err != nil {
			t.Fatal(err)
		}
		if target.Key() != source.Key() || target.FRP.Credential != source.FRP.Credential {
			t.Fatal("edit changed retained resource identity or credential")
		}
		if source.FRP.Server != nil {
			if target.FRP.Server == nil || target.FRP.Client != nil ||
				target.FRP.Server.Control != "192.0.2.12:7001" ||
				target.FRP.Server.TLS != source.FRP.Server.TLS {
				t.Fatal("server edit changed role or material, or lost the edited setting")
			}
			if source.FRP.Server.Registration == nil {
				if target.FRP.Server.Registration != nil {
					t.Fatal("untrusted registration credential was accepted")
				}
			} else if target.FRP.Server.Registration.Credential != source.FRP.Server.Registration.Credential {
				t.Fatal("registration credential changed")
			}
		} else if target.FRP.Client == nil || target.FRP.Server != nil ||
			target.FRP.Client.Server != "192.0.2.12:7001" ||
			target.FRP.Client.TLS != source.FRP.Client.TLS {
			t.Fatal("client edit changed role or material, or lost the edited setting")
		}
	}
}
