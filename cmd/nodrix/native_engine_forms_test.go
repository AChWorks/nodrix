package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// A paired endpoint and its independent operation must compile to the
// same typed resource, including omitted and explicit zero/false values.
// Exercise the actual protocol catalogs so new modes cannot be forgotten.
func assertNativeOperationRoundTrip(t *testing.T, node string, resource protocol.Resource) {
	t.Helper()
	o := &panelOperations{Form: map[string]string{}}
	fillOperationForm(o, protocol.Command{ID: "fixture", Node: node, Action: "ensure", Resource: resource})
	v := operationFormValues(o.Form)
	v.Set("engine", o.Engine)
	v.Set("draft_id", "fixture")
	for _, row := range o.BackhaulMappings {
		for _, k := range backhaulMappingFields {
			v.Add(k, row[k])
		}
	}
	for _, rows := range [][]map[string]string{o.FRPPortRows, o.FRPProxyRows} {
		for _, row := range rows {
			for k, value := range row {
				v.Add(k, value)
			}
		}
	}
	command, _, err := parseFixtureOperation(t, v)
	if err != nil || command.Resource.Validate() != nil || !reflect.DeepEqual(command.Resource, resource) {
		before, _ := json.Marshal(resource)
		after, _ := json.Marshal(command.Resource)
		t.Fatalf("resource changed through native form: %s -> %s (%v, %v)", before, after, err, command.Resource.Validate())
	}
}

func TestSharedNativeEngineFormRoundTrip(t *testing.T) {
	for _, mode := range protocol.STLPlainModes() {
		t.Run("stl/"+mode, func(t *testing.T) {
			v := connectionFixtureForm()
			v.Set("mode", mode)
			v.Set("transfer", "none")
			v.Set("mtu_mode", "auto")
			v.Set("mtu_mode_b", "manual")
			v.Set("mtu_bytes_b", "1300")
			v.Set("tx_queue_mode_a", "managed")
			v.Set("tx_queue_packets_a", "0")
			v.Set("tx_queue_mode_b", "unmanaged")
			if stlModeGRE(mode) {
				v.Set("gre_key", "0")
				v.Set("gre_ttl_a", "0")
				v.Set("gre_checksum_a", "no")
				v.Set("gre_sequence_b", "yes")
			}
			if stlModeUDPPorts(mode) {
				if stlModeGRE(mode) {
					v.Set("udp_port_a", "18301")
				}
				v.Set("udp_port_b", "18302")
			}
			d, err := connectionFormDraft(v)
			if err != nil {
				t.Fatal(err)
			}
			for _, end := range d.Connectivity {
				assertNativeOperationRoundTrip(t, end.Node, end.Resource)
			}
		})
	}
	for _, mode := range protocol.NativeBackhaulTransports() {
		t.Run("backhaul/"+mode, func(t *testing.T) {
			v := connectionFixtureForm()
			v.Set("connectivity", "direct")
			v.Set("server_host", "192.0.2.11")
			v.Set("transfer", "backhaul:"+mode)
			v["entry"], v["end_port"], v["backend"] = []string{"192.0.2.11:19942", "19945"}, []string{"", "19947"}, []string{"127.0.0.1:18888", ""}
			profile, _ := protocol.BackhaulProfile(mode)
			if profile.AcceptUDP {
				v.Set("accept_udp", "yes")
			}
			if profile.TLS {
				v.Set("certificate", "fixture-cert")
				v.Set("private_key", "fixture-key")
			}
			for _, role := range []string{protocol.BackhaulServer, protocol.BackhaulClient} {
				for _, field := range (protocol.BackhaulOptions{}).Entries(protocol.Backhaul{Role: role, Transport: mode}) {
					if !field.Applicable {
						continue
					}
					value := "0"
					if field.Type == "boolean" {
						value = "false"
					} else if field.Type == "string" {
						value = "fixture"
					}
					v.Set("bh_"+role+"_"+field.Name, value)
				}
			}
			d, err := connectionFormDraft(v)
			if err != nil {
				t.Fatal(err)
			}
			for _, end := range d.Transfer {
				for _, field := range end.Resource.Backhaul.Native.Options.Entries(*end.Resource.Backhaul) {
					if field.Present != field.Applicable {
						t.Fatal("native option omitted", field.Name)
					}
				}
				assertNativeOperationRoundTrip(t, end.Node, end.Resource)
			}
		})
	}
	server, client := frpFixtureForms()
	for _, v := range []url.Values{server, client} {
		command, _, err := parseFixtureOperation(t, v)
		if err != nil || command.Resource.Validate() != nil {
			t.Fatal("FRP shared form", err)
		}
		assertNativeOperationRoundTrip(t, command.Node, command.Resource)
	}
	for _, r := range []protocol.RouteBinding{
		{LinkID: "lnk_11111111111111111111111111111111", Source: "198.18.0.1", Destination: "198.18.0.2", Metric: opsPtr(uint32(0))},
		{AttachmentRef: &protocol.AttachmentRef{Engine: "stl", Instance: "lnk_11111111111111111111111111111111"}, Source: "198.18.0.1", Destination: "198.18.0.2", Metric: opsPtr(uint32(1))},
	} {
		assertNativeOperationRoundTrip(t, "fixture-node", protocol.Resource{Engine: "route", Instance: "fixture-route", Route: &r})
	}
}

func TestNativeEngineFormCatalogsAndInvalidInput(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, spec := range []struct {
			engine, name string
			modes        []string
		}{
			{"stl", "backend", protocol.STLPlainModes()},
			{"backhaul", "transport", protocol.NativeBackhaulTransports()},
		} {
			p := operationalTemplateFixture(lang, "operation_new")
			p.Ops.Prepared, p.Ops.Engine = nil, spec.engine
			p.Ops.Form = map[string]string{"action": "ensure", "backend": "gre", "role": "server", "transport": "tcp"}
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "panel.html", p); err != nil {
				t.Fatal(err)
			}
			selectBlock := regexp.MustCompile("(?s)<select name=\"" + spec.name + "\"[^>]*>(.*?)</select>").FindStringSubmatch(b.String())
			if len(selectBlock) != 2 {
				t.Fatal("missing selector", spec.name)
			}
			var actual []string
			for _, m := range regexp.MustCompile(`<option value="([^"]*)"`).FindAllStringSubmatch(selectBlock[1], -1) {
				actual = append(actual, m[1])
			}
			if !reflect.DeepEqual(actual, spec.modes) {
				t.Fatal("catalog drift", spec.engine, actual, spec.modes)
			}
		}
	}
	v := url.Values{"engine": {"backhaul"}, "role": {"server"}, "transport": {"wss"}, "entry": {"19942", "19943"}, "end_port": {"invalid"}, "backend": {"", ""}}
	if _, o, err := parseFixtureOperation(t, v); err == nil || len(o.BackhaulMappings) != 2 || o.BackhaulMappings[0]["end_port"] != "invalid" {
		t.Fatal("incomplete mapping lost attempted data")
	}
	v.Del("entry")
	v.Del("end_port")
	v.Del("backend")
	v.Set("transport", "udp")
	v.Set("bh_server_nodelay", "false")
	if _, o, err := parseFixtureOperation(t, v); err == nil || o.Form["bh_server_nodelay"] != "false" {
		t.Fatal("inapplicable native option lost or silently accepted")
	}
	if nativeRecordForm(protocol.Resource{Engine: "stl", Link: &protocol.Link{Backend: protocol.STLModeWireGuard}}) {
		t.Fatal("protected record must not be substituted with a plain link")
	}
}

func TestGuidedNativeResourceProfiles(t *testing.T) {
	type fixture struct {
		name, engine, instance            string
		input                             []string
		linkMode, backhaulRole, transport string
	}
	var cases []fixture
	for _, mode := range protocol.STLPlainModes() {
		f := fixture{name: "stl/" + mode, engine: "stl", instance: "lnk_11111111111111111111111111111111", linkMode: mode,
			input: []string{mode, "192.0.2.11", "192.0.2.12", "198.18.0.1/30", "198.18.0.2/30"}}
		if stlModeGRE(mode) {
			f.input = append(f.input, "0")
		}
		if stlModeUDPPorts(mode) {
			f.input = append(f.input, "18301")
		}
		f.input = append(f.input, "no")
		cases = append(cases, f)
	}
	for _, mode := range protocol.NativeBackhaulTransports() {
		for _, role := range []string{protocol.BackhaulServer, protocol.BackhaulClient} {
			f := fixture{name: "backhaul/" + mode + "/" + role, engine: "backhaul", instance: "fixture", backhaulRole: role, transport: mode,
				input: []string{role, mode, "192.0.2.11:19941", "fixture-token"}}
			if role == protocol.BackhaulServer {
				f.input = append(f.input, "no") // control-only is a native server configuration
				p, _ := protocol.BackhaulProfile(mode)
				if p.AcceptUDP {
					f.input = append(f.input, "yes")
				}
				if p.TLS {
					f.input = append(f.input, "fixture-cert", "fixture-key")
				}
			}
			f.input = append(f.input, "no")
			cases = append(cases, f)
		}
	}
	for _, f := range cases {
		t.Run(f.name, func(t *testing.T) {
			var observed protocol.Command
			sock := operatorTestSocket(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/operations/preview" {
					t.Error("unexpected operation", r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if err := json.NewDecoder(r.Body).Decode(&observed); err != nil || observed.Resource.Validate() != nil {
					t.Error("invalid guided resource", err, observed.Resource.Validate())
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				observed.Epoch, observed.Actor, observed.Version = "fixture-epoch", "local-uid:1000", observed.WireVersion()
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(observed)
			})
			args := append([]string{f.engine, "ensure", "fixture-node", f.instance}, f.input...)
			args = append(args, filepath.Join(t.TempDir(), "prepared"), "no")
			var out bytes.Buffer
			c := operatorConsole{ctx: context.Background(), in: bufio.NewReader(strings.NewReader(strings.Join(args, "\n") + "\n")), out: &out, lang: "en", role: "controller", socket: sock}
			if err := c.guidedResource(); !errors.Is(err, errConsoleBack) {
				t.Fatal(err, out.String())
			}
			if observed.Resource.Engine != f.engine {
				t.Fatal("missing exact reviewed resource")
			}
			if f.engine == "stl" && observed.Resource.Link.Backend != f.linkMode {
				t.Fatal("STL mode substituted")
			}
			if f.engine == "backhaul" && (observed.Resource.Backhaul.Role != f.backhaulRole || observed.Resource.Backhaul.Transport != f.transport) {
				t.Fatal("Backhaul mode substituted")
			}
			assertNativeOperationRoundTrip(t, observed.Node, observed.Resource)
		})
	}
}

// Stale dependent values must not implicitly change an explicitly selected
// policy or interfere with the shared policy inherited by one endpoint.
func TestNativeSTLFormPolicyApplicability(t *testing.T) {
	for _, side := range []string{"", "a", "b"} {
		t.Run("side="+side, func(t *testing.T) {
			v := url.Values{}
			if side != "" {
				v.Set("mtu_mode", "manual")
				v.Set("mtu_bytes", "1350")
			}
			v.Set(stlFieldName("mtu_bytes", side), "stale")
			v.Set(stlFieldName("tx_queue_packets", side), "stale")
			n, err := parsePlainSTLOptions(v, side, "gre")
			if err != nil {
				t.Fatal(err)
			}
			if side == "" && n != nil {
				t.Fatal("native defaults were replaced by inactive values")
			}
			if side != "" && (n == nil || n.MTU == nil || n.MTU.Mode != "manual" || n.MTU.Bytes != 1350 || n.TXQueue != nil) {
				t.Fatal("shared policy not inherited", n)
			}
			for _, mode := range []string{"auto", "unmanaged"} {
				v.Set(stlFieldName("mtu_mode", side), mode)
				v.Set(stlFieldName("tx_queue_mode", side), "unmanaged")
				n, err = parsePlainSTLOptions(v, side, "gre")
				if err != nil || n == nil || n.MTU == nil || n.MTU.Mode != mode || n.MTU.Bytes != 0 || n.TXQueue == nil || n.TXQueue.Managed || n.TXQueue.Packets != 0 {
					t.Fatal("inactive values changed selected policy", n, err)
				}
			}
			v.Set(stlFieldName("mtu_mode", side), "manual")
			v.Set(stlFieldName("tx_queue_mode", side), "managed")
			v.Set(stlFieldName("mtu_bytes", side), "1400")
			v.Set(stlFieldName("tx_queue_packets", side), "0")
			n, err = parsePlainSTLOptions(v, side, "gre")
			if err != nil || n == nil || n.MTU == nil || n.MTU.Bytes != 1400 || n.TXQueue == nil || !n.TXQueue.Managed || n.TXQueue.Packets != 0 {
				t.Fatal("explicit values lost", n, err)
			}
			v.Set(stlFieldName("tx_queue_packets", side), "invalid")
			if _, err = parsePlainSTLOptions(v, side, "gre"); err == nil {
				t.Fatal("active invalid input accepted")
			}
		})
	}
}

func TestBackhaulEntryCorrection(t *testing.T) {
	v := url.Values{"entry": {"", ""}, "end_port": {"", ""}, "backend": {"", "127.0.0.1:18888"}}
	if _, err := parseBackhaulMappings(v); err == nil || !strings.Contains(err.Error(), "row 2") || !strings.Contains(err.Error(), "Entry") {
		t.Fatalf("missing field guidance: %v", err)
	}
	v["entry"][1] = "19942"
	v["backend"][1] = ""
	m, err := parseBackhaulMappings(v)
	if err != nil || len(m) != 1 || m[0].Bind != "19942" || m[0].Backend != "" {
		t.Fatalf("blank row or optional destination changed: %v %v", m, err)
	}
}

func TestBackhaulBlankClientNativeDefaultsAndEdit(t *testing.T) {
	for _, mode := range protocol.NativeBackhaulTransports() {
		b, err := parseBackhaulForm(url.Values{}, mode, protocol.BackhaulClient, "example.org:7000", "local-token")
		if err != nil || b.Native == nil || b.Native.Options != (protocol.BackhaulOptions{}) {
			t.Fatal(mode, b, err)
		}
		from := protocol.Resource{Engine: "backhaul", Instance: "client", Backhaul: b}
		if err := from.Validate(); err != nil {
			t.Fatal(mode, err)
		}
		to, err := readNativeConfigurationTarget(from, url.Values{"tunnel": {b.Tunnel}, "bh_client_skip_optz": {"false"}})
		if err != nil || to.Backhaul.Native.Options.SkipOptz == nil || *to.Backhaul.Native.Options.SkipOptz || from.Backhaul.Native.Options.SkipOptz != nil {
			t.Fatal(mode, err)
		}
	}
}
