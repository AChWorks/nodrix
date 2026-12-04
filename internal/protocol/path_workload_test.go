package protocol

import (
	"math"
	"math/big"
	"testing"
	"time"
)

func TestPathOfferedBytes(t *testing.T) {
	zero, one, huge := uint64(0), uint64(1), uint64(math.MaxUint64)
	for _, tc := range []struct {
		rate             *uint64
		streams, seconds uint32
		want             string
	}{
		{nil, 1, 1, ""}, {&zero, 1, 1, ""}, {&one, 1, 1, "1"}, {&one, 3, 3, "2"}, {&huge, math.MaxInt32, math.MaxInt32, "10633823956313793171170658297531334656"},
	} {
		d := PathDirection{Bitrate: tc.rate, Streams: tc.streams, DurationSeconds: tc.seconds}
		got := d.OfferedBytes()
		if tc.want == "" {
			if got != nil {
				t.Fatal("unknown rate", got)
			}
			continue
		}
		// The largest product exceeds uint64; calculate the reference
		// independently with exact quotient/remainder rather than float.
		want := tc.want
		if tc.rate == &huge {
			n := new(big.Int).Mul(new(big.Int).SetUint64(huge), new(big.Int).SetUint64(uint64(tc.streams)*uint64(tc.seconds)))
			q, r := new(big.Int), new(big.Int)
			q.QuoRem(n, big.NewInt(8), r)
			if r.Sign() != 0 {
				q.Add(q, big.NewInt(1))
			}
			want = q.String()
		}
		if got == nil || got.String() != want {
			t.Fatalf("got %v want %s", got, want)
		}
	}
	if got := (PathRun{Directions: []PathDirection{{Bitrate: &one, Streams: 1, DurationSeconds: 1}, {Bitrate: &one, Streams: 1, DurationSeconds: 1}}}).OfferedBytes(); got.String() != "2" {
		t.Fatal("sum per-direction reservation", got)
	}
	if (PathRun{Directions: []PathDirection{{Bitrate: &one}, {Bitrate: nil}}}).OfferedBytes() != nil {
		t.Fatal("unknown direction became zero")
	}
}

func TestPathInterfaceObservation(t *testing.T) {
	now := time.Now()
	e := PathEndpoint{Interface: "eth-fixture"}
	v := PathInterfaceObservation{Name: e.Interface, Index: 5, MTU: 1476, ObservedAt: now}
	after := v
	after.ObservedAt = now.Add(time.Second)
	n := &PathNativeContext{Executor: "iperf3", Before: &v, After: &after}
	if n.InterfaceState(e) != "observed_at_boundaries" {
		t.Fatal("matching boundary observations")
	}
	after.MTU = 1480
	if n.InterfaceState(e) != "changed" {
		t.Fatal("MTU changed")
	}
	after = v
	after.Index++
	if n.InterfaceState(e) != "changed" {
		t.Fatal("interface identity changed")
	}
	after = v
	after.ObservedAt = now.Add(-time.Second)
	if n.InterfaceState(e) != "unknown" {
		t.Fatal("regressed wall clock qualified")
	}
	after = v
	after.Name = "other"
	if n.InterfaceState(e) != "unknown" {
		t.Fatal("foreign attachment qualified")
	}
	n.After = nil
	if n.InterfaceState(e) != "unknown" {
		t.Fatal("missing evidence qualified")
	}
	n = nil
	if n.InterfaceState(e) != "unknown" || n.InterfaceState(PathEndpoint{}) != "not_selected" {
		t.Fatal("legacy/blank selection")
	}
}
