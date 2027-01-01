package protocol

import (
	"encoding/json"
	"reflect"
	"testing"
)

func backhaulTestPtr[T any](v T) *T { return &v }

func TestBackhaulNativeMappingGrammar(t *testing.T) {
	for _, tc := range []struct {
		m       BackhaulMapping
		specs   []string
		backend string
	}{
		{BackhaulMapping{Bind: "1"}, []string{"1"}, "127.0.0.1:1"},
		{BackhaulMapping{Bind: ":65535", Backend: "8080"}, []string{":65535=8080"}, "127.0.0.1:8080"},
		{BackhaulMapping{Bind: "8000", EndPort: 8002}, []string{"8000-8002"}, "127.0.0.1:8000"},
		{BackhaulMapping{Bind: ":8000", EndPort: 8002, Backend: "localhost:9000"}, []string{"8000-8002=localhost:9000"}, "localhost:9000"},
		{BackhaulMapping{Bind: "127.0.0.2:8000", EndPort: 8001}, []string{"127.0.0.2:8000=8000", "127.0.0.2:8001=8001"}, "127.0.0.1:8000"},
		{BackhaulMapping{Bind: "0.0.0.0:8000", Backend: "9000"}, []string{"0.0.0.0:8000=9000"}, "127.0.0.1:9000"},
	} {
		a, _, err := tc.m.Interval()
		b := Backhaul{Role: BackhaulServer, Native: &BackhaulNativeConfig{Mappings: []BackhaulMapping{tc.m}}}
		if err != nil || tc.m.Validate() != nil || !reflect.DeepEqual(b.NativePortSpecs(), tc.specs) || tc.m.BackendAt(a.Port()) != tc.backend {
			t.Fatalf("unexpected native mapping projection: %+v %v %v", tc, b.NativePortSpecs(), err)
		}
	}
	b := Backhaul{Role: BackhaulServer, Transport: BackhaulTCP, Tunnel: ":9000", Credential: "fixture", Native: &BackhaulNativeConfig{Mappings: []BackhaulMapping{{Bind: "8000", EndPort: 8999}}}}
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	b.Native.Mappings = append(b.Native.Mappings, BackhaulMapping{Bind: "127.0.0.2:8500"})
	if b.Validate() == nil {
		t.Fatal("overlapping wildcard range accepted")
	}
	b.Native.Mappings = []BackhaulMapping{{Bind: ":8999", EndPort: 9001}}
	if b.Validate() == nil {
		t.Fatal("control overlap accepted")
	}
	b.Native.Mappings = nil
	if b.Validate() != nil {
		t.Fatal("native control-only server rejected")
	}
}
func TestBackhaulNativeOptionsAndWireLoss(t *testing.T) {
	b := Backhaul{Role: BackhaulClient, Transport: BackhaulTCP, Tunnel: "localhost:9000", Credential: "fixture",
		Native: &BackhaulNativeConfig{Options: BackhaulOptions{Nodelay: backhaulTestPtr(false), MSS: backhaulTestPtr(0)}}}
	r := Resource{Engine: "backhaul", Instance: "native", Backhaul: &b}
	c := Command{Version: CommandNativeBackhaulVersion, ID: "op", Node: "node", Epoch: "epoch", Actor: "fixture", Resource: r, Action: "ensure"}
	if c.Validate() != nil || !c.ResourceFeatureSupported(ResourceFeatures()) || c.ResourceFeatureSupported(nil) {
		t.Fatal("native command identity")
	}
	encoded, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var round Command
	if err = json.Unmarshal(encoded, &round); err != nil || round.Fingerprint() != c.Fingerprint() {
		t.Fatal("native options not retained", err)
	}
	round.Resource.Backhaul.Native = nil // predecessor dropping optional native shape
	if round.Validate() == nil || round.ResourceFeatureSupported(ResourceFeatures()) {
		t.Fatal("lossy v4 native command admitted")
	}
	c.InstanceLifecycle = &InstanceLifecycleSelection{}
	c.Action = "inspect"
	if c.WireVersion() != CommandNativeBackhaulVersion || c.Validate() != nil || c.ResourceFeatureSupported([]string{ResourceFeatureBackhaulTransports}) {
		t.Fatal("lifecycle native feature lost")
	}
	b.Native.Options.MuxVersion = backhaulTestPtr(2)
	if b.Validate() == nil {
		t.Fatal("non-mux mode accepted ignored mux setting")
	}
	b.Native.Options.MuxVersion = nil
	b.Native.Options.AggressivePool = backhaulTestPtr(false)
	b.Transport = BackhaulUDP
	if b.Validate() == nil {
		t.Fatal("UDP accepted stream-only options")
	}
	b.Native.Options.Nodelay, b.Native.Options.MSS = nil, nil
	if b.Validate() != nil {
		t.Fatal("native UDP aggressive pool unavailable")
	}
}

func TestBackhaulDiagnosticBindings(t *testing.T) {
	for _, role := range []string{BackhaulServer, BackhaulClient} {
		b := Backhaul{Role: role, Transport: BackhaulTCP, Tunnel: "127.0.0.1:9000", Credential: "fixture", Native: &BackhaulNativeConfig{}}
		if b.Validate() != nil || len(b.DiagnosticBindings()) != 0 || b.HasUsageFile() {
			t.Fatal("diagnostics enabled by default")
		}
		b.Native.Options.PPROF = backhaulTestPtr(true)
		b.Native.Options.Sniffer = backhaulTestPtr(true)
		b.Native.Options.WebPort = backhaulTestPtr(uint16(19001))
		want := "0.0.0.0:6060"
		if role == BackhaulClient {
			want = "0.0.0.0:6061"
		}
		if err := b.Validate(); err != nil {
			t.Fatal(err)
		}
		got := b.DiagnosticBindings()
		if len(got) != 2 || got[0].Endpoint != ":19001" || got[1].Endpoint != want || !b.HasUsageFile() {
			t.Fatal("role-specific diagnostics", got)
		}
		b.Native.Options.WebPort = backhaulTestPtr(uint16(6060))
		if role == BackhaulClient {
			b.Native.Options.WebPort = backhaulTestPtr(uint16(6061))
		}
		if b.Validate() == nil {
			t.Fatal("same-role diagnostic port overlap accepted")
		}
		b.Native.Options.PPROF = backhaulTestPtr(false)
		b.Native.Options.WebPort = backhaulTestPtr(uint16(0))
		if b.Validate() != nil || len(b.DiagnosticBindings()) != 0 || b.HasUsageFile() {
			t.Fatal("native disabled monitor semantics changed")
		}
	}
	b := Backhaul{Role: BackhaulServer, Transport: BackhaulTCP, Tunnel: "127.0.0.1:9000", Credential: "fixture",
		Native: &BackhaulNativeConfig{Mappings: []BackhaulMapping{{Bind: "127.0.0.1:9001", EndPort: 9010}}, Options: BackhaulOptions{WebPort: backhaulTestPtr(uint16(9007))}}}
	if b.Validate() == nil {
		t.Fatal("diagnostic wildcard overlaps configured mapping range")
	}
}
