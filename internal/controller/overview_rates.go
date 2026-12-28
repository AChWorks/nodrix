package controller

type OverviewTraffic struct {
	Down, Up *float64
	Count    int
	Points   []OverviewPoint
}
type OverviewPoint struct {
	Minute   int64
	Down, Up float64
	Count    int
}

// Receipt-minute sums use one reading per node. Coverage accompanies
// each point because gaps must not be filled with zero traffic.
func (o MonitoringOverview) Traffic() OverviewTraffic {
	var out OverviewTraffic
	sums := map[int64]OverviewPoint{}
	var down, up float64
	for _, r := range o.NodeRates {
		if r.Down != nil && r.Up != nil {
			out.Count++
			down += *r.Down
			up += *r.Up
		}
		for k, v := range r.History {
			p := sums[k]
			p.Minute = k
			p.Down += v.Down
			p.Up += v.Up
			p.Count++
			sums[k] = p
		}
	}
	if out.Count > 0 {
		out.Down = &down
		out.Up = &up
	}
	for k := o.AsOf.Unix()/60 - 1439; k <= o.AsOf.Unix()/60; k++ {
		if p, ok := sums[k]; ok {
			out.Points = append(out.Points, p)
		}
	}
	return out
}
