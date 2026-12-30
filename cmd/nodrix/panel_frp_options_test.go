package main

import (
	"bufio"
	"bytes"
	"context"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestFRPPairControlSelection(t *testing.T) {
	for _, transport := range append([]string{""}, protocol.NativeFRPTransports()...) {
		t.Run("transport-"+transport, func(t *testing.T) {
			v := connectionFixtureForm()
			v.Set("transfer", "frp")
			v.Set("frp_client_protocol", transport)
			v.Set("proxy_protocol", "udp")
			v.Set("frp_proxy_protocol_version", "v2")
			v.Set("proxy_port", "0")
			v.Set("proxy_name", "dns")
			v.Set("proxy_backend", "127.0.0.1:5353")
			if transport != "kcp" {
				v.Set("frp_server_kcp_bind_port", "28001")
			}
			if transport != "quic" {
				v.Set("frp_server_quic_bind_port", "28002")
			}
			if connectionSuggestionSelection(v).FRPProtocol != transport {
				t.Fatal("transport missing in suggestion")
			}
			check := func(bind, dial string, port uint16) {
				t.Helper()
				d, err := connectionFormDraft(v)
				if err != nil {
					t.Fatal(err)
				}
				server, client := d.Transfer[0].Resource.FRP.Server, d.Transfer[1].Resource.FRP.Client
				e := connectionTransferEndpoints(v)
				if server.Control != bind || server.ControlPort(transport) != port || client.Server != dial || e.Dial != dial || e.Bind != bind || client.Options.Protocol != transport || client.Proxies[0].Protocol != "udp" || client.Proxies[0].Options.ProxyProtocolVersion != "v2" {
					t.Fatalf("server=%+v client=%+v summary=%+v", server, client, e)
				}
				if transport != "quic" && server.Options.QUICBindPort != 0 || transport != "kcp" && server.Options.KCPBindPort != 0 {
					t.Fatal("unrequested UDP listener")
				}
			}
			check("10.211.0.1:19941", "10.211.0.1:19941", 19941)
			if transport == "wss" {
				v.Set("control_dial", "edge.example:443")
				check("10.211.0.1:19941", "edge.example:443", 19941)
			}
			if transport == "kcp" || transport == "quic" {
				v.Set("control_bind", "0.0.0.0:20001")
				check("0.0.0.0:20001", "10.211.0.1:20001", 20001)
				v.Set("frp_server_"+transport+"_bind_port", "20002")
				check("0.0.0.0:20001", "10.211.0.1:20002", 20002)
				v.Set("control_dial", "[2001:db8::44]:32100")
				check("0.0.0.0:20001", "[2001:db8::44]:32100", 20002)
			}
		})
	}
}

func TestFRPAdvancedForms(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	server, client := frpFixtureForms()
	server.Set("frp_server_kcp_bind_port", "7001")
	server.Set("frp_server_quic_bind_port", "7002")
	server.Set("frp_server_tcp_mux", "false")
	server.Set("frp_server_max_ports_per_client", "0")
	client.Set("frp_client_protocol", "quic")
	client.Set("frp_client_wire_protocol", "v2")
	client.Set("frp_client_heartbeat_timeout", "-1")
	client.Set("frp_client_disable_custom_tls_first_byte", "false")
	client["frp_proxy_enabled"] = []string{"false", ""}
	client["frp_proxy_use_encryption"] = []string{"true", "false"}
	client["frp_proxy_bandwidth_limit"] = []string{"1MB", ""}
	client["frp_proxy_bandwidth_limit_mode"] = []string{"server", ""}
	client["frp_proxy_health_check_type"] = []string{"http", "tcp"}
	client["frp_proxy_health_check_path"] = []string{"/ready?x=1&y=2", ""}
	client["frp_proxy_health_check_interval"] = []string{"5", "12"}
	client["frp_proxy_protocol_version"] = []string{"v1", "v2"}
	for _, v := range []url.Values{server, client} {
		cmd, _, err := parseFixtureOperation(t, v)
		if err != nil {
			t.Fatal(err)
		}
		src := cmd.Resource
		if err := src.Validate(); err != nil {
			t.Fatal(err)
		}
		if s := src.FRP.Server; s != nil {
			if s.ControlPort("kcp") != 7001 || s.ControlPort("quic") != 7002 || *s.Options.TCPMux || *s.Options.MaxPortsPerClient != 0 {
				t.Fatalf("server options %+v", s.Options)
			}
		} else {
			c := src.FRP.Client
			if c.Proxies[1].Options.ProxyProtocolVersion != "v2" || c.Options.Protocol != "quic" || c.Options.WireProtocol != "v2" || *c.Options.HeartbeatTimeout != -1 || *c.Options.DisableCustomTLSFirstByte || c.Proxies[0].IsEnabled() || c.Proxies[1].Options.Enabled != nil || *c.Proxies[1].Options.HealthCheckInterval != 12 || *c.Proxies[1].Options.UseEncryption {
				t.Fatalf("client options %+v", c)
			}
		}
		job := controller.Job{State: "verified", Command: protocol.Command{ID: "inspect", Node: "node", Resource: src, Action: "inspect", InstanceLifecycle: &protocol.InstanceLifecycleSelection{}}, Receipt: &protocol.Receipt{DesiredLifecycle: protocol.InstanceActive, LifecycleRevision: "owned", NativeInstanceIdentity: "instance", NativeInstanceRevision: "native"}}
		o := &panelOperations{}
		fillConfigurationForm(o, job)
		fields := editNativeFieldValues(o)
		for _, lang := range []string{"en", "fa"} {
			var body bytes.Buffer
			if err := tpl.ExecuteTemplate(&body, "native_configuration_edit", map[string]any{"page": panelPage{Lang: lang, Ops: o}, "job": job}); err != nil {
				t.Fatal(err)
			}
			for _, key := range slices.Concat(frpServerOptionKeys, frpClientOptionKeys, frpProxyOptionKeys) {
				if panelText(lang, key) == key || !strings.Contains(body.String(), "name=\""+key+"\"") {
					t.Fatal("missing option", lang, key)
				}
			}
			review := connectionReviewMember(lang, cmd)
			if src.FRP.Client != nil && (len(review.Routes) != 1 || !strings.Contains(review.Routes[0].Value, "dns") || !slices.ContainsFunc(review.Fields, func(f connectionReviewField) bool { return f.Value == "/ready?x=1&y=2" })) {
				t.Fatalf("incorrect review %+v", review)
			}
		}
		if src.FRP.Client != nil {
			fields.Del("frp_client_wire_protocol")
			fields.Del("frp_proxy_use_encryption")
		}
		back, err := readNativeConfigurationTarget(src, fields)
		if err != nil || !reflect.DeepEqual(back, src) {
			t.Fatalf("native round trip %v: %+v", err, back)
		}
		if src.FRP.Client != nil {
			fields.Set("frp_client_pool_count", "invalid")
			if _, err := readNativeConfigurationTarget(src, fields); err == nil {
				t.Fatal("invalid integer accepted")
			}
			fillSubmittedConfiguration(o, job, fields)
			draft := configurationLanguageValues(o)
			if draft.Get("frp_client_pool_count") != "invalid" || draft.Get("frp_client_wire_protocol") != "v2" || !slices.Equal(draft["frp_proxy_use_encryption"], []string{"true", "false"}) {
				t.Fatal("correction lost draft", draft)
			}
			draft.Set("frp_client_pool_count", "0")
			draft.Set("frp_client_wire_protocol", "")
			fixed, err := readNativeConfigurationTarget(src, draft)
			if err != nil || *fixed.FRP.Client.Options.PoolCount != 0 || fixed.FRP.Client.Options.WireProtocol != "" || !reflect.DeepEqual(fixed.FRP.Client.Proxies, src.FRP.Client.Proxies) {
				t.Fatal("correction changed other settings", err)
			}
		}
	}
}

func TestFRPOptionColumnsFollowProxy(t *testing.T) {
	v := connectionFixtureForm()
	v.Set("transfer", "frp")
	v["proxy_name"] = []string{"web", "dns"}
	v["proxy_protocol"] = []string{"tcp", "udp"}
	v["proxy_port"] = []string{"0", "0"}
	v["proxy_backend"] = []string{"127.0.0.1:8080", "127.0.0.1:5353"}
	v["frp_proxy_use_compression"] = []string{"true", "false"}
	v["frp_proxy_health_check_type"] = []string{"http", ""}
	v["frp_proxy_health_check_path"] = []string{"/health", ""}
	if err := editConnectionRows(v, "proxy:add"); err != nil {
		t.Fatal(err)
	}
	if err := editConnectionRows(v, "proxy:remove:0"); err != nil {
		t.Fatal(err)
	}
	d, err := connectionFormDraft(v)
	if err != nil {
		t.Fatal(err)
	}
	proxies := d.Transfer[1].Resource.FRP.Client.Proxies
	if len(proxies) != 1 || proxies[0].Name != "dns" || *proxies[0].Options.UseCompression || proxies[0].Options.HealthCheckPath != "" {
		t.Fatalf("columns shifted %+v", proxies)
	}
	v.Set("frp_proxy_use_compression", "false")
	if _, err := connectionFormDraft(v); err == nil {
		t.Fatal("misaligned column accepted")
	}
}

func TestFRPConsoleOptions(t *testing.T) {
	var out bytes.Buffer
	c := operatorConsole{ctx: context.Background(), lang: "fa", in: bufio.NewReader(strings.NewReader("yes\nquic\nv2\n8\n" + strings.Repeat("\n", 11))), out: &out}
	v := url.Values{"frp_client_tcp_mux": {"false"}}
	if err := c.guidedFRPOptions(v, "client", true); err != nil {
		t.Fatal(err)
	}
	if v.Get("frp_client_protocol") != "quic" || v.Get("frp_client_wire_protocol") != "v2" || v.Get("frp_client_quic_keepalive_period") != "8" || v.Get("frp_client_tcp_mux") != "false" || !strings.Contains(out.String(), panelText("fa", "frp_quic_source_hint")) {
		t.Fatal("console lost values", v, out.String())
	}
}

func TestFRPControlCorrection(t *testing.T) {
	_, _, bad, future := correctionFixture(t)
	bad.Resource.FRP.Server.Options.QUICBindPort = 19941
	future.Resource.FRP.Client.Options.Protocol = "quic"
	future.Resource.FRP.Client.Proxies[0].Options.BandwidthLimit = "2MB"
	members := []correctionMember{{Command: bad}, {Command: future}}
	form := url.Values{
		correctionFieldName(bad.ID, "frp_server_quic_bind_port", 0): {"20111"},
		correctionFieldName(future.ID, "frp_server", 0):             {"10.211.0.1:20111"},
	}
	var draft controller.CreationCorrectionDraft
	if err := applyProjectedCorrectionFields(members, &draft, form); err != nil || len(draft.Operations) != 2 {
		t.Fatal("correction failed", err)
	}
	s := draft.Operations[0].Resource.FRP.Server
	c := draft.Operations[1].Resource.FRP.Client
	if s.Control != bad.Resource.FRP.Server.Control || s.Options.QUICBindPort != 20111 || c.Server != "10.211.0.1:20111" || c.Options.Protocol != "quic" || !reflect.DeepEqual(c.Proxies, future.Resource.FRP.Client.Proxies) || bad.Resource.FRP.Server.Options.QUICBindPort != 19941 {
		t.Fatal("correction changed retained options or original intent")
	}
}

func TestFRPConsoleUDPProxyHeader(t *testing.T) {
	for _, pair := range []bool{true, false} {
		var out bytes.Buffer
		c := operatorConsole{ctx: context.Background(), lang: "en", in: bufio.NewReader(strings.NewReader("yes\n" + strings.Repeat("\n", 4) + "v2\n\n")), out: &out}
		row := url.Values{"frp_proxy_protocol": {"udp"}, "proxy_protocol": {"udp"}}
		if err := c.guidedFRPOptions(row, "proxy", pair); err != nil || row.Get("frp_proxy_protocol_version") != "v2" {
			t.Fatal(pair, row, err)
		}
	}
}
