package evidence

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
)

func TestServiceTrafficDelta(t *testing.T) {
	a := engine.ServiceTraffic{InvocationID: "aabbccddeeff00112233445566778899", MonotonicNS: 1, IngressBytes: 10, EgressBytes: 5}
	b := a
	b.MonotonicNS += int64(time.Second)
	b.IngressBytes += 99
	if in, out, d, ok := ServiceTrafficDelta(&a, &b); !ok || in != 99 || out != 0 || d != time.Second {
		t.Fatal(in, out, d, ok)
	}
	for _, change := range []func(*engine.ServiceTraffic){
		func(x *engine.ServiceTraffic) { x.InvocationID = "11223344556677889900112233445566" },
		func(x *engine.ServiceTraffic) { x.IngressBytes = 9 },
		func(x *engine.ServiceTraffic) { x.EgressBytes = 0 },
		func(x *engine.ServiceTraffic) { x.MonotonicNS = 1 },
	} {
		x := b
		change(&x)
		if _, _, _, ok := ServiceTrafficDelta(&a, &x); ok {
			t.Fatal("bridged an invalid interval", x)
		}
	}
	if _, _, _, ok := ServiceTrafficDelta(nil, &b); ok {
		t.Fatal("missing prior measurement")
	}
}
func TestServiceTrafficRetainedIsolation(t *testing.T) {
	c := engine.ServiceTraffic{InvocationID: "aabbccddeeff00112233445566778899", MonotonicNS: 2, IngressBytes: 13}
	bh := ManagedBackhaulEvidence{Reading: &engine.BackhaulRuntimeReading{ServiceTraffic: &c}}
	frp := ManagedFRPEvidence{Reading: &engine.FRPRuntimeReading{ServiceTraffic: &c}}
	cloneFRPSample(frp).Reading.ServiceTraffic.IngressBytes = 999
	cloneBackhaulSample(bh).Reading.ServiceTraffic.IngressBytes = 999
	if c.IngressBytes != 13 {
		t.Fatal("aliased retained sample")
	}
	for _, s := range []TelemetrySample{bh, frp} {
		raw, err := json.Marshal(s)
		var old struct {
			Reading struct {
				Role string `json:"role"`
			} `json:"reading"`
		}
		if err != nil || json.Unmarshal(raw, &old) != nil {
			t.Fatal("additive runtime compatibility")
		}
		var current struct {
			Reading struct {
				Traffic *engine.ServiceTraffic `json:"service_traffic"`
			} `json:"reading"`
		}
		if err = json.Unmarshal(raw, &current); err != nil || current.Reading.Traffic == nil || *current.Reading.Traffic != c {
			t.Fatal("service traffic roundtrip", err)
		}
	}
}
