package engine

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func backhaulRuntimeSpec() protocol.Resource {
	return protocol.Resource{Engine: "backhaul", Instance: "runtime", Backhaul: &protocol.Backhaul{
		Role: "server", Transport: "tcp", Tunnel: "127.0.0.1:19000", Entry: "127.0.0.1:19001",
		Backend: "localhost:19002", Credential: "fixture", UDP: true,
	}}
}

func TestBackhaulRuntimeListenerEvidence(t *testing.T) {
	v := backhaulRuntimeSpec()
	control := "tcp LISTEN 0 8 127.0.0.1:19000 0.0.0.0:* users:((\"backhaul\",pid=123,fd=3))\n"
	entry := "tcp LISTEN 0 8 127.0.0.1:19001 0.0.0.0:* users:((\"backhaul\",pid=123,fd=4))\n"
	udp := "udp UNCONN 0 0 127.0.0.1:19001 0.0.0.0:* users:((\"backhaul\",pid=123,fd=5))\n"
	foreign := "tcp LISTEN 0 8 *:19001 *:* users:((\"other\",pid=456,fd=3))\n"
	unverified := "tcp LISTEN 0 8 127.0.0.1:19001 0.0.0.0:*\n"
	for _, tc := range []struct {
		name, raw                   string
		complete, effectExact       bool
		control, entryTCP, entryUDP string
		entryMatch                  bool
		entryReason                 string
	}{
		{"empty inventory", "", true, false, "absent", "absent", "absent", false, ""},
		{"waiting entry", control, true, true, "verified", "absent", "absent", false, ""},
		{"full socket state", control + entry + udp, true, true, "verified", "verified", "verified", true, ""},
		{"missing UDP", control + entry, true, true, "verified", "verified", "absent", true, ""},
		{"foreign alongside owned", control + entry + udp + foreign, true, false, "verified", "conflict", "verified", true, "foreign_or_shared_owner"},
		{"owner unobservable", control + unverified, true, false, "verified", "unknown", "absent", false, "owner_unverified"},
		{"unknown and owned", control + entry + unverified, true, false, "verified", "unknown", "absent", true, "owner_unverified"},
		{"foreign overrides unknown", control + unverified + foreign, true, false, "verified", "conflict", "absent", false, "foreign_or_shared_owner"},
		{"incomplete inventory", control + entry + "malformed\n", false, true, "unknown", "unknown", "unknown", true, "listener_inventory_incomplete"},
		{"incomplete address", control + "tcp LISTEN 0 8 invalid *:*\n", false, true, "unknown", "unknown", "unknown", false, "listener_inventory_incomplete"},
		{"known conflict in incomplete inventory", control + foreign + "malformed\n", false, false, "unknown", "conflict", "unknown", false, "foreign_or_shared_owner"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, exact, _ := readBackhaulListeners(tc.raw, v, 123)
			if exact != tc.effectExact || got.Complete != tc.complete || got.Control.State != tc.control ||
				got.EntryTCP.State != tc.entryTCP || got.EntryUDP.State != tc.entryUDP ||
				got.EntryTCP.OwnedMatch != tc.entryMatch || got.EntryTCP.Reason != tc.entryReason {
				t.Fatalf("readback=%+v exact=%t", got, exact)
			}
		})
	}
	v.Backhaul.UDP = false
	got, exact, _ := readBackhaulListeners(control+entry, v, 123)
	if !exact || !got.Complete || got.EntryUDP.State != "not_applicable" {
		t.Fatalf("unrequested UDP became a requirement: %+v", got)
	}
}

// A discriminating fixture for the actual shared decision path. The
// native ownership/absence/ss functions remain separately exercised.
type runtimeReadbackFixture struct {
	props      map[string]string
	exists     bool
	removing   bool
	faultStage string
	fault      error
	calls      []string
	raw        string
}

func (f *runtimeReadbackFixture) step(stage string) error {
	f.calls = append(f.calls, stage)
	if f.faultStage == stage {
		return f.fault
	}
	return nil
}
func (f *runtimeReadbackFixture) unit(context.Context, string, string) (map[string]string, error) {
	return f.props, f.step("unit")
}
func (f *runtimeReadbackFixture) removal(protocol.Resource, string) (*backhaulRemoval, error) {
	var r *backhaulRemoval
	if f.removing {
		r = &backhaulRemoval{}
	}
	return r, f.step("removal")
}
func (f *runtimeReadbackFixture) files(protocol.Resource, string) (bool, error) {
	return f.exists, f.step("files")
}
func (f *runtimeReadbackFixture) pidOwns(int, string) error { return f.step("pid") }
func (f *runtimeReadbackFixture) listeners(_ context.Context, v protocol.Resource, pid int) (*BackhaulListenerEvidence, bool, string, error) {
	if err := f.step("listeners"); err != nil {
		return nil, false, "", err
	}
	if v.Backhaul.Role == "client" {
		return nil, true, "client process running; peer connection not measured", nil
	}
	r, ok, detail := readBackhaulListeners(f.raw, v, pid)
	return &r, ok, detail, nil
}

func TestBackhaulSharedRuntimeReadback(t *testing.T) {
	ctx := context.Background()
	v := backhaulRuntimeSpec()
	fault := errors.New("fixture failure")
	control := "tcp LISTEN 0 8 127.0.0.1:19000 0.0.0.0:* users:((\"backhaul\",pid=123,fd=3))\n"
	for _, tc := range []struct {
		name, active, enabled, pid        string
		exists, removing, advisory        bool
		faultStage                        string
		wantPresent, wantExact, wantOwned bool
		config, process, reason           string
		listeners                         bool
		calls                             []string
	}{
		{"legacy waiting entry", "active", "enabled", "123", true, false, false, "", true, true, true, "verified", "verified", "", true, []string{"unit", "removal", "files", "pid", "listeners"}},
		{"advisory waiting entry", "active", "enabled", "123", true, false, true, "", true, true, true, "verified", "verified", "", true, []string{"unit", "removal", "files", "pid", "listeners"}},
		{"legacy disabled active", "active", "disabled", "123", true, false, false, "", true, false, true, "verified", "verified", "", false, []string{"unit", "removal", "files", "pid"}},
		{"advisory disabled active", "active", "disabled", "123", true, false, true, "", true, false, true, "verified", "verified", "", true, []string{"unit", "removal", "files", "pid", "listeners"}},
		{"owned stopped", "inactive", "enabled", "0", true, false, true, "", true, false, true, "verified", "no_main_pid", "", false, []string{"unit", "removal", "files"}},
		{"removal pending", "active", "enabled", "123", false, true, true, "", true, false, true, "removing", "verified", "", false, []string{"unit", "removal", "pid"}},
		{"unit without configuration", "active", "enabled", "123", false, false, true, "", true, false, false, "absent", "unknown", "", false, []string{"unit", "removal", "files"}},
		{"legacy durable absence", "inactive", "disabled", "0", false, false, false, "", false, true, false, "absent", "no_main_pid", "", false, []string{"unit", "removal", "files", "absence"}},
		{"advisory visible absence", "inactive", "disabled", "0", false, false, true, "", false, false, false, "absent", "no_main_pid", "", false, []string{"unit", "removal", "files", "absence"}},
		{"failed absence", "inactive", "disabled", "0", false, false, true, "absence", false, false, false, "unknown", "no_main_pid", "configuration_absence_unverified", false, []string{"unit", "removal", "files", "absence"}},
		{"failed unit", "active", "enabled", "123", true, false, true, "unit", false, false, false, "unknown", "unknown", "unit_identity_unverified", false, []string{"unit"}},
		{"failed removal", "active", "enabled", "123", true, false, true, "removal", false, false, false, "unknown", "unknown", "removal_state_unverified", false, []string{"unit", "removal"}},
		{"failed removal and missing PID", "active", "enabled", "", true, false, false, "removal", false, false, false, "unknown", "unknown", "removal_state_unverified", false, []string{"unit", "removal"}},
		{"failed files", "active", "enabled", "123", true, false, true, "files", false, false, false, "unknown", "unknown", "configuration_unverified", false, []string{"unit", "removal", "files"}},
		{"unverified pid", "active", "enabled", "123", true, false, true, "pid", false, false, false, "verified", "unknown", "process_identity_unverified", false, []string{"unit", "removal", "files", "pid"}},
		{"failed socket inventory", "active", "enabled", "123", true, false, true, "listeners", false, false, false, "verified", "verified", "listener_inventory_unavailable", false, []string{"unit", "removal", "files", "pid", "listeners"}},
		{"missing pid", "active", "enabled", "", true, false, true, "", false, false, false, "unknown", "unknown", "main_pid_unavailable", false, []string{"unit", "removal"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &runtimeReadbackFixture{props: map[string]string{"ActiveState": tc.active, "UnitFileState": tc.enabled, "MainPID": tc.pid},
				exists: tc.exists, removing: tc.removing, faultStage: tc.faultStage, fault: fault, raw: control}
			o, r, err := readBackhaulRuntime(ctx, v, "fixture-dir", "fixture-unit", f, tc.advisory, func() error { return f.step("absence") })
			wantErr := tc.reason != ""
			if (err != nil) != wantErr || (tc.faultStage != "" && !errors.Is(err, fault)) ||
				o.Present != tc.wantPresent || o.Exact != tc.wantExact || o.Owned != tc.wantOwned ||
				r.ConfigurationState != tc.config || r.ProcessState != tc.process || r.Reason != tc.reason ||
				(r.Listeners != nil) != tc.listeners || !reflect.DeepEqual(f.calls, tc.calls) {
				t.Fatalf("effect=%+v runtime=%+v calls=%v err=%v", o, r, f.calls, err)
			}
			if tc.faultStage == "removal" {
				if tc.pid == "123" && (r.MainPID == nil || *r.MainPID != 123) || tc.pid == "" && r.MainPID != nil {
					t.Fatalf("independent MainPID lost or fabricated: %+v", r)
				}
			}
			if r.Listeners != nil && (r.Listeners.Control.State != "verified" || r.Listeners.EntryTCP.State != "absent") {
				t.Fatalf("entry absence lost: %+v", r.Listeners)
			}
		})
	}
	// A client has no server listener contract and remains unmeasured.
	client := protocol.Resource{Engine: "backhaul", Instance: "client", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: "127.0.0.1:19000", Credential: "fixture"}}
	f := &runtimeReadbackFixture{props: map[string]string{"ActiveState": "active", "UnitFileState": "enabled", "MainPID": "123"}, exists: true}
	o, r, err := readBackhaulRuntime(ctx, client, "fixture", "fixture", f, true, func() error { t.Fatal("unexpected absence"); return nil })
	if err != nil || !o.Exact || r.Role != "client" || r.ProcessState != "verified" || r.Listeners != nil {
		t.Fatal(o, r, err)
	}
	// Effect callers must not be able to select the advisory absence path.
	if o, err := (Backhaul{}).inspect(ctx, v, nil); err == nil || o.Exact {
		t.Fatal("advisory mode admitted through effect readback")
	}
}

func TestBackhaulUDPTransportSocketProjection(t *testing.T) {
	v := backhaulRuntimeSpec()
	v.Backhaul.Transport, v.Backhaul.UDP = protocol.BackhaulUDP, false
	control := "tcp LISTEN 0 8 127.0.0.1:19000 0.0.0.0:* users:((\"backhaul\",pid=123,fd=3))\n"
	tunnel := "udp UNCONN 0 0 127.0.0.1:19000 0.0.0.0:* users:((\"backhaul\",pid=123,fd=4))\n"
	entry := "udp UNCONN 0 0 127.0.0.1:19001 0.0.0.0:* users:((\"backhaul\",pid=123,fd=5))\n"
	for _, tc := range []struct {
		raw           string
		exact         bool
		tunnel, entry string
	}{
		{control, true, "absent", "absent"},
		{control + tunnel + entry, true, "verified", "verified"},
		{control + tunnel + "udp UNCONN 0 0 127.0.0.1:19001 0.0.0.0:* users:((\"other\",pid=456,fd=4))\n", false, "verified", "conflict"},
	} {
		got, exact, _ := readBackhaulListeners(tc.raw, v, 123)
		if exact != tc.exact || got.TunnelUDP == nil || got.TunnelUDP.State != tc.tunnel || got.EntryTCP.State != "not_applicable" || got.EntryUDP.State != tc.entry {
			t.Fatalf("transport-specific readback: %+v exact=%t", got, exact)
		}
	}
	want := []string{"tcp:127.0.0.1:19000", "udp:127.0.0.1:19000", "udp:127.0.0.1:19001"}
	if got := (Backhaul{}).Claims(v); !reflect.DeepEqual(got, want) {
		t.Fatalf("incorrect native claims %v", got)
	}
}

func TestBackhaulNativeRangeReadback(t *testing.T) {
	v := backhaulRuntimeSpec()
	v.Backhaul.Entry, v.Backhaul.Backend, v.Backhaul.UDP = "", "", false
	v.Backhaul.Native = &protocol.BackhaulNativeConfig{Mappings: []protocol.BackhaulMapping{{Bind: "127.0.0.2:19001", EndPort: 19003, Backend: "localhost:19010"}, {Bind: "127.0.0.1:19005"}}}
	if err := v.Validate(); err != nil {
		t.Fatal(err)
	}
	want := []string{"tcp:127.0.0.1:19000", "tcp-range:127.0.0.2:19001-19003", "tcp:127.0.0.1:19005"}
	if got := (Backhaul{}).Claims(v); !reflect.DeepEqual(got, want) {
		t.Fatal("range expanded or lost", got)
	}
	control := "tcp LISTEN 0 8 127.0.0.1:19000 *:* users:((\"backhaul\",pid=123,fd=3))\n"
	first := "tcp LISTEN 0 8 127.0.0.2:19001 *:* users:((\"backhaul\",pid=123,fd=4))\n"
	second := "tcp LISTEN 0 8 127.0.0.2:19002 *:* users:((\"backhaul\",pid=123,fd=5))\n"
	third := "tcp LISTEN 0 8 127.0.0.2:19003 *:* users:((\"backhaul\",pid=123,fd=6))\n"
	point := "tcp LISTEN 0 8 127.0.0.1:19005 *:* users:((\"backhaul\",pid=123,fd=7))\n"
	r, exact, _ := readBackhaulListeners(control+first+first+point, v, 123)
	if !exact || len(r.Entries) != 2 || r.EntryTCP.State != "partial" || r.Entries[0].Listener.ExpectedPorts != 3 || r.Entries[0].Listener.ObservedPorts != 1 {
		t.Fatalf("partial range incorrectly certified %+v", r)
	}
	r, exact, _ = readBackhaulListeners(control+first+second+third+point, v, 123)
	if !exact || r.EntryTCP.State != "verified" || !r.EntryTCP.OwnedMatch {
		t.Fatalf("full range unverified %+v", r)
	}
	r, exact, _ = readBackhaulListeners(control+first+second+third+point+"tcp LISTEN 0 8 *:19002 *:* users:((\"foreign\",pid=456,fd=8))\n", v, 123)
	if exact || r.EntryTCP.State != "conflict" {
		t.Fatalf("foreign range conflict ignored %+v", r)
	}
}

func TestBackhaulDiagnosticReadbackSeparateFromActivation(t *testing.T) {
	v := backhaulRuntimeSpec()
	v.Backhaul.Entry, v.Backhaul.Backend = "", ""
	v.Backhaul.Native = &protocol.BackhaulNativeConfig{Options: protocol.BackhaulOptions{WebPort: bhFixturePtr(uint16(19007)), PPROF: bhFixturePtr(true)}}
	control := "tcp LISTEN 0 8 127.0.0.1:19000 *:* users:((\"backhaul\",pid=123,fd=3))\n"
	web := "tcp LISTEN 0 8 *:19007 *:* users:((\"backhaul\",pid=123,fd=4))\n"
	pprof := "tcp LISTEN 0 8 0.0.0.0:6060 *:* users:((\"backhaul\",pid=123,fd=5))\n"
	r, ok, _ := readBackhaulListeners(control+web+pprof, v, 123)
	if !ok || len(r.Diagnostics) != 2 || r.Diagnostics[0].Listener.State != "verified" || r.Diagnostics[1].Listener.State != "verified" {
		t.Fatal(r, ok)
	}
	r, ok, _ = readBackhaulListeners(control+"tcp LISTEN 0 8 *:19007 *:* users:((\"foreign\",pid=456,fd=4))\n", v, 123)
	if !ok || r.Diagnostics[0].Listener.State != "conflict" || r.Diagnostics[1].Listener.State != "absent" {
		t.Fatal("diagnostic status mixed with activation", r, ok)
	}
	v.Backhaul.Role, v.Backhaul.UDP = protocol.BackhaulClient, false
	r, ok, _ = readBackhaulListeners(web+"tcp LISTEN 0 8 0.0.0.0:6061 *:* users:((\"backhaul\",pid=123,fd=5))\n", v, 123)
	if !ok || r.Control.State != "not_applicable" || r.Diagnostics[1].Listener.State != "verified" {
		t.Fatal("client diagnostic projection", r, ok)
	}
}

func TestBackhaulActivationDetailTracksListenerEvidence(t *testing.T) {
	const control = "tcp LISTEN 0 8 127.0.0.1:19000 *:* users:((\"backhaul\",pid=123,fd=3))\n"
	const tunnel = "udp UNCONN 0 0 127.0.0.1:19000 *:* users:((\"backhaul\",pid=123,fd=4))\n"
	const first = "tcp LISTEN 0 8 127.0.0.1:19001 *:* users:((\"backhaul\",pid=123,fd=5))\n"
	for _, tc := range []struct {
		name, transport, raw, want string
		mapped, exact              bool
	}{
		{"control only", "tcp", control, "control listener verified; no entry mappings configured", false, true},
		{"tunnel only", "udp", control + tunnel, "control and UDP tunnel listeners verified; no entry mappings configured", false, true},
		{"waiting for tunnel", "udp", control, "UDP tunnel listener absent", false, true},
		{"partial range", "tcp", control + first, "entry listener coverage partial", true, true},
		{"unreliable inventory", "tcp", control + "malformed\n", "listener inventory incomplete", false, true},
		{"missing control unknown", "tcp", "malformed\n", "listener inventory incomplete", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := backhaulRuntimeSpec()
			v.Backhaul.Transport, v.Backhaul.Entry, v.Backhaul.Backend, v.Backhaul.UDP = tc.transport, "", "", false
			v.Backhaul.Native = &protocol.BackhaulNativeConfig{}
			if tc.mapped {
				v.Backhaul.Native.Mappings = []protocol.BackhaulMapping{{Bind: "127.0.0.1:19001", EndPort: 19002}}
			}
			f := &runtimeReadbackFixture{props: map[string]string{"ActiveState": "active", "UnitFileState": "enabled", "MainPID": "123"}, exists: true, raw: tc.raw}
			o, r, err := readBackhaulRuntime(context.Background(), v, "fixture", "fixture", f, false, func() error { return nil })
			if err != nil || o.Exact != tc.exact || !strings.Contains(o.Detail, tc.want) || strings.Contains(o.Detail, "entry listeners verified") || !strings.Contains(o.Detail, "not measured") {
				t.Fatalf("observation=%+v listeners=%+v error=%v", o, r.Listeners, err)
			}
		})
	}
}

func TestBackhaulEffectiveMappingRendering(t *testing.T) {
	v := backhaulRuntimeSpec()
	v.Backhaul.Entry = "127.0.0.1:019001"
	cfg, err := renderBackhaul(v, "fixture", "")
	if err != nil {
		t.Fatal(err)
	}
	// Editing an owned snapshot compares the previous TOML byte for byte.
	const retained = `[server]
transport = "tcp"
token = "fixture"
skip_optz = true
log_level = "info"
bind_addr = "127.0.0.1:19000"
accept_udp = true
ports = ["127.0.0.1:019001=localhost:19002"]
pprof = false
sniffer = false
web_port = 0
`
	if string(cfg) != retained {
		t.Fatal("retained single-mapping rendering changed")
	}
	v.Backhaul.Native = &protocol.BackhaulNativeConfig{Mappings: v.Backhaul.PortMappings(), Options: protocol.BackhaulOptions{SkipOptz: bhFixturePtr(false), WebPort: bhFixturePtr(uint16(0))}}
	v.Backhaul.Entry, v.Backhaul.Backend = "", ""
	for _, tc := range []struct {
		mode     string
		udp      bool
		mappings []protocol.BackhaulMapping
		ports    string
	}{
		{"tcp", true, v.Backhaul.Native.Mappings, "\"127.0.0.1:19001=localhost:19002\""},
		{"tcp", false, nil, ""},
		{"udp", false, []protocol.BackhaulMapping{{Bind: "127.0.0.1:19001", EndPort: 19002}, {Bind: "20000", EndPort: 20002, Backend: "9100"}}, "\"127.0.0.1:19001=19001\", \"127.0.0.1:19002=19002\", \"20000-20002=9100\""},
	} {
		v.Backhaul.Transport, v.Backhaul.UDP, v.Backhaul.Native.Mappings = tc.mode, tc.udp, tc.mappings
		cfg, err = renderBackhaul(v, "fixture", "")
		if err != nil {
			t.Fatal(err)
		}
		text := string(cfg)
		if !strings.Contains(text, "ports = ["+tc.ports+"]\n") {
			t.Fatalf("incorrect native mappings, want %s", tc.ports)
		}
		if !strings.Contains(text, "skip_optz = false\n") || !strings.Contains(text, "web_port = 0\n") || strings.Contains(text, "log_level") {
			t.Fatal("omitted and explicit zero/false options must remain distinct")
		}
		if strings.Contains(text, "accept_udp = ") != (tc.mode == "tcp") || tc.mode == "tcp" && !strings.Contains(text, "accept_udp = "+strconv.FormatBool(tc.udp)+"\n") {
			t.Fatalf("incorrect native mapping or option rendering for %s, UDP forwarding %t", tc.mode, tc.udp)
		}
	}
}
