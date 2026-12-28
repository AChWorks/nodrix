package controller

import (
	"github.com/AChWorks/nodrix/internal/evidence"
	"testing"
	"time"
)

func TestOverviewInterfaceRates(t *testing.T) {
	a, b := 0.0, 20.0
	var r evidence.NodeInterfaceRates
	r.Name = "eth0"
	r.Ingress.Bytes = evidence.CounterRate{State: "estimated", PerSecond: &a}
	r.Egress.Bytes = evidence.CounterRate{State: "estimated", PerSecond: &b}
	lo := r
	lo.Name = "lo"
	if x, y, ok := sumInterfaces([]evidence.NodeInterfaceRates{lo, r}); !ok || x != 0 || y != 20 {
		t.Fatal("loopback counted or zero lost")
	}
	if _, _, ok := sumInterfaces([]evidence.NodeInterfaceRates{lo}); ok {
		t.Fatal("loopback alone")
	}
	r.Ingress.Bytes.State = "unknown"
	if _, _, ok := sumInterfaces([]evidence.NodeInterfaceRates{r}); ok {
		t.Fatal("incomplete rates")
	}
	var o MonitoringOverview
	o.AsOf = time.Unix(6000, 0)
	if o.Traffic().Down != nil {
		t.Fatal("invented rate")
	}
	o.NodeRates = map[string]*OverviewNodeRates{"a": {Down: &a, Up: &b, History: map[int64]OverviewMinute{98: {Down: 2}, 100: {Down: 3}}}, "b": {History: map[int64]OverviewMinute{98: {Down: 1}}}}
	v := o.Traffic()
	if v.Count != 1 || *v.Down != 0 || len(v.Points) != 2 || v.Points[0].Count != 2 || v.Points[0].Down != 3 || v.Points[1].Count != 1 {
		t.Fatal(v)
	}
}
