package main

import (
	"bytes"
	"encoding/json"
	"net/url"
	"reflect"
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

func TestNativeConfigurationSubmittedBackhaulLanguageRows(t *testing.T) {
	no := false
	source := protocol.Resource{Engine: "backhaul", Instance: "selected", Backhaul: &protocol.Backhaul{
		Role: "server", Transport: "tcp", Tunnel: "127.0.0.1:19001", Credential: "retained-reference",
		Native: &protocol.BackhaulNativeConfig{
			Mappings: []protocol.BackhaulMapping{{Bind: "127.0.0.1:19003", EndPort: 19005, Backend: "20000"}, {Bind: "127.0.0.1:19006"}},
			Options:  protocol.BackhaulOptions{PPROF: &no},
		},
	}}
	j := controller.Job{State: "verified", Command: protocol.Command{ID: "inspect", Node: "node", Resource: source, Action: "inspect", InstanceLifecycle: &protocol.InstanceLifecycleSelection{}}, Receipt: &protocol.Receipt{DesiredLifecycle: protocol.InstanceActive, LifecycleRevision: "owned", NativeInstanceIdentity: "instance", NativeInstanceRevision: "native"}}
	values := url.Values{
		"id": {"draft"}, "tunnel": {"not-an-address"},
		"entry": {"127.0.0.1:19003", "127.0.0.1:19006"}, "end_port": {"19005", ""},
		"backend": {"20000", "127.0.0.1:29876"}, "bh_server_pprof": {"false"},
	}
	for i := 0; i < 3; i++ {
		o := &panelOperations{}
		fillSubmittedConfiguration(o, j, values)
		if o.NativeEdit == nil || len(o.NativeEdit.Mappings) != 2 {
			t.Fatalf("projection %d lost mapping rows", i)
		}
		values = configurationLanguageValues(o)
		for key, want := range map[string][]string{
			"entry": {"127.0.0.1:19003", "127.0.0.1:19006"}, "end_port": {"19005", ""},
			"backend": {"20000", "127.0.0.1:29876"}, "bh_server_pprof": {"false"},
		} {
			if !reflect.DeepEqual(values[key], want) {
				t.Fatalf("projection %d: %s = %q, want %q", i, key, values[key], want)
			}
		}
	}
	if _, err := readNativeConfigurationTarget(source, values); err == nil {
		t.Fatal("invalid tunnel accepted")
	}
	values.Set("tunnel", "127.0.0.1:19002")
	target, err := readNativeConfigurationTarget(source, values)
	if err != nil {
		t.Fatal(err)
	}
	if target.Backhaul.Native.Options.PPROF == nil || *target.Backhaul.Native.Options.PPROF ||
		len(target.Backhaul.Native.Mappings) != 2 || target.Backhaul.Native.Mappings[1].Backend != "127.0.0.1:29876" {
		t.Fatal("corrected target lost native settings or mapping")
	}
}

func TestNativeConfigurationSubmittedFRPDraft(t *testing.T) {
	source := protocol.Resource{Engine: "frp", Instance: "selected", FRP: &protocol.FRP{
		Credential: "retained-reference",
		Client: &protocol.FRPClient{Server: "127.0.0.1:19001", User: "old-user", TLS: protocol.FRPMaterial{Certificate: "retained-certificate", Key: "retained-key", TrustedCA: "retained-ca"},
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
	languageValues := configurationLanguageValues(o)
	raw, err := json.Marshal(configurationLanguageDraft{InspectionID: j.Command.ID, Values: languageValues})
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"submitted-secret-must-not-render", "retained-reference", "retained-certificate", "retained-key", "retained-ca", "frp_certificate", "frp_key", "frp_trusted_ca", "frp_registration_credential"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("FRP language projection contains %q", secret)
		}
	}
	if languageValues.Get("id") != "frp-draft" || languageValues.Get("frp_user") != "edited-user" ||
		languageValues.Get("frp_proxy_port") != "not-a-port" {
		t.Fatal("FRP language projection lost editable draft", languageValues)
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

func TestNativeConfigurationEditableFieldScope(t *testing.T) {
	cases := []struct {
		name     string
		resource protocol.Resource
		active   string
		inactive []string
	}{
		{"frp-client", protocol.Resource{FRP: &protocol.FRP{Client: &protocol.FRPClient{}}}, "frp_proxy_port", []string{"frp_control", "frp_port_start", "frp_registration_bind"}},
		{"frp-server", protocol.Resource{FRP: &protocol.FRP{Server: &protocol.FRPServer{}}}, "frp_port_start", []string{"frp_server", "frp_proxy_port", "frp_proxies_empty"}},
		{"backhaul-native-client", protocol.Resource{Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Native: &protocol.BackhaulNativeConfig{}}}, "bh_client_retry_interval", []string{"entry", "backend", "accept_udp", "bh_server_pprof"}},
		{"backhaul-native-server", protocol.Resource{Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Native: &protocol.BackhaulNativeConfig{}}}, "entry", []string{"backend_endpoint", "bh_client_retry_interval", "bh_server_mux_version"}},
		{"backhaul-legacy-server", protocol.Resource{Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp"}}, "entry", []string{"backend", "bh_server_pprof"}},
		{"backhaul-legacy-client", protocol.Resource{Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp"}}, "tunnel", []string{"entry", "backend_endpoint", "accept_udp", "bh_client_retry_interval"}},
		{"backhaul-udp-inapplicable", protocol.Resource{Backhaul: &protocol.Backhaul{Role: "server", Transport: "wss", Native: &protocol.BackhaulNativeConfig{}}}, "entry", []string{"accept_udp", "bh_client_retry_interval"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fields, rows := configurationEditableFields(tc.resource)
			allowed := append(append([]string{}, fields...), rows...)
			has := func(key string) bool {
				for _, item := range allowed {
					if item == key {
						return true
					}
				}
				return false
			}
			if !has(tc.active) {
				t.Fatalf("missing editable field %s", tc.active)
			}
			for _, key := range tc.inactive {
				if has(key) {
					t.Fatalf("inactive field %s allowed", key)
				}
			}
			// Projection must also filter pre-existing values, not just input
			// copied by fillSubmittedConfiguration on an initial failure.
			o := &panelOperations{NativeEdit: &nativeEditDraft{Resource: tc.resource, Values: make(url.Values)}, Form: make(map[string]string)}
			for _, key := range append(append([]string{}, tc.inactive...), tc.active) {
				o.NativeEdit.Values.Set(key, "injected")
				o.Form[key] = "injected"
			}
			got := configurationLanguageValues(o)
			for _, key := range tc.inactive {
				if _, ok := got[key]; ok {
					t.Fatalf("projected inactive %s", key)
				}
			}
			j := controller.Job{
				State:   "verified",
				Command: protocol.Command{Action: "inspect", Resource: tc.resource, InstanceLifecycle: &protocol.InstanceLifecycleSelection{}},
				Receipt: &protocol.Receipt{DesiredLifecycle: protocol.InstanceActive, LifecycleRevision: "owned", NativeInstanceIdentity: "instance", NativeInstanceRevision: "native"},
			}
			submitted := make(url.Values)
			for _, key := range allowed {
				submitted.Set(key, "active-value")
			}
			for _, key := range tc.inactive {
				submitted.Set(key, "inactive-value")
			}
			for i := 0; i < 2; i++ {
				editor := &panelOperations{}
				fillSubmittedConfiguration(editor, j, submitted)
				if editor.NativeEdit == nil {
					t.Fatal("missing editor")
				}
				raw, err := json.Marshal(editNativeFieldValues(editor))
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Contains(raw, []byte("inactive-value")) {
					t.Fatal("inactive value reached editor")
				}
				submitted = configurationLanguageValues(editor)
				if submitted.Get(tc.active) != "active-value" {
					t.Fatalf("lost active %s on projection %d", tc.active, i)
				}
				// Replay must apply the same filter even to an older signed
				// draft that contained a now-inactive field.
				for _, key := range tc.inactive {
					if _, ok := submitted[key]; ok {
						t.Fatalf("signed inactive %s", key)
					}
					submitted.Set(key, "inactive-value")
				}
			}
		})
	}
}
