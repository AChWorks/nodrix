package main

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestNativeConfigurationFormRoundTrip(t *testing.T) {
	for _, transfer := range []string{"backhaul:tcp", "backhaul:wss", "frp"} {
		v := connectionFixtureForm()
		v.Set("connectivity", "direct")
		v.Set("server_host", "192.0.2.11")
		v.Set("transfer", transfer)
		v.Set("certificate", "fixture-cert")
		v.Set("private_key", "fixture-key")
		if transfer == "frp" {
			v.Set("proxy_name", "fixture")
			v.Set("proxy_protocol", "tcp")
			v.Set("proxy_backend", "127.0.0.1:9999")
			v.Set("proxy_port", "0")
		} else {
			v.Set("bh_server_pprof", "false")
			v.Set("bh_client_retry_interval", "0")
		}
		d, e := connectionFormDraft(v)
		if e != nil {
			t.Fatal(transfer, e)
		}
		for _, end := range d.Transfer {
			source := end.Resource
			j := controller.Job{State: "verified", Command: protocol.Command{ID: "inspect", Node: "node", Resource: source, Action: "inspect", InstanceLifecycle: &protocol.InstanceLifecycleSelection{}}, Receipt: &protocol.Receipt{DesiredLifecycle: protocol.InstanceStopped, LifecycleRevision: "owned", NativeInstanceIdentity: "instance", NativeInstanceRevision: "native"}}
			o := &panelOperations{}
			fillConfigurationForm(o, j)
			if o.NativeEdit == nil {
				t.Fatal("missing editor")
			}
			fields := editNativeFieldValues(o)
			target, e := readNativeConfigurationTarget(source, fields)
			if e != nil {
				t.Fatal(transfer, e)
			}
			a, _ := json.Marshal(source)
			b, _ := json.Marshal(target)
			if !bytes.Equal(a, b) {
				t.Fatalf("round trip changed retained settings: %s -> %s", a, b)
			}
			for _, lang := range []string{"en", "fa"} {
				page := panelPage{Lang: lang, Ops: o}
				tmpl, e := newPanelTemplate()
				if e != nil {
					t.Fatal(e)
				}
				var body bytes.Buffer
				if e = tmpl.ExecuteTemplate(&body, "native_configuration_edit", map[string]any{"page": page, "job": j}); e != nil {
					t.Fatal(e)
				}
				if !strings.Contains(body.String(), "configuration-preview") {
					t.Fatal("missing edit review form")
				}
			}
		}
	}
}

func TestNativeConfigurationSubmittedFRPDraft(t *testing.T) {
	source := protocol.Resource{Engine: "frp", Instance: "selected", FRP: &protocol.FRP{
		Credential: "retained-reference",
		Client: &protocol.FRPClient{Server: "127.0.0.1:19001", User: "old-user",
			Proxies: []protocol.FRPProxy{{Name: "app", Protocol: "tcp", Backend: "127.0.0.1:19002"}}},
	}}
	j := controller.Job{State: "verified", Command: protocol.Command{ID: "inspect", Node: "node", Resource: source, Action: "inspect", InstanceLifecycle: &protocol.InstanceLifecycleSelection{}}, Receipt: &protocol.Receipt{DesiredLifecycle: protocol.InstanceActive, LifecycleRevision: "owned", NativeInstanceIdentity: "instance", NativeInstanceRevision: "native"}}
	input := url.Values{
		"id": {"frp-draft"}, "frp_server": {"not-an-address"}, "frp_user": {"edited-user"},
		"frp_proxy_name": {"app"}, "frp_proxy_protocol": {"tcp"},
		"frp_proxy_backend": {"127.0.0.1:19003"}, "frp_proxy_port": {"not-a-port"},
		"frp_key": {"submitted-secret-must-not-render"}, "credential": {"submitted-secret-must-not-render"},
	}
	if _, err := readNativeConfigurationTarget(source, input); err == nil {
		t.Fatal("invalid port accepted")
	}
	o := &panelOperations{}
	fillSubmittedConfiguration(o, j, input)
	if o.Form["frp_user"] != "edited-user" || o.Form["credential"] != "retained-reference" ||
		len(o.FRPProxyRows) != 1 || o.FRPProxyRows[0]["frp_proxy_port"] != "not-a-port" {
		t.Fatal("FRP draft projection lost submitted fields or retained material")
	}
	for _, lang := range []string{"en", "fa"} {
		tmpl, err := newPanelTemplate()
		if err != nil {
			t.Fatal(err)
		}
		var body bytes.Buffer
		err = tmpl.ExecuteTemplate(&body, "native_configuration_edit", map[string]any{"page": panelPage{Lang: lang, Ops: o}, "job": j})
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range []string{"not-an-address", "edited-user", "not-a-port", "127.0.0.1:19003", "frp-draft"} {
			if !strings.Contains(body.String(), value) {
				t.Fatalf("%s draft missing %q", lang, value)
			}
		}
		if strings.Contains(body.String(), "submitted-secret-must-not-render") {
			t.Fatal("submitted secret material rendered")
		}
	}
}
