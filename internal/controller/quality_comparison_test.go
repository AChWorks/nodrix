package controller

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestQualityComparisonInvalidSelection(t *testing.T) {
	at := time.Now()
	for _, ids := range [][]string{{"r1", "r1"}, {"bad id"}} {
		if err := (QualityQuery{RunIDs: ids, From: at, Until: at.Add(time.Hour)}).Validate(); !errors.Is(err, ErrBrowseQuery) {
			t.Fatal(ids, err)
		}
	}
	if err := (QualityQuery{RunIDs: []string{"run-1"}, From: at, Until: at}).Validate(); !errors.Is(err, ErrBrowseQuery) {
		t.Fatal(err)
	}
}

func TestQualityComparisonDirections(t *testing.T) {
	at := time.Now().UTC()
	reads := map[string]pathRankingRead{"one": rankFixture("one", "baseline", 100, 120, at), "two": rankFixture("two", "other", 200, 120, at)}
	ids := []string{"one", "two", "absent"}
	from := at.Add(-time.Second)
	rows := compareQualityRows(ids, reads, from, at, at, true)
	if len(rows) != 5 || rows[0].BestSpeed || !rows[2].BestSpeed || !rows[1].BestSpeed || !rows[3].BestSpeed || rows[4].State != "not_found" {
		t.Fatal(rows)
	}
	if rows[0].Source == rows[2].Source || rows[0].Group != rows[2].Group || rows[0].Group == rows[1].Group || rows[1].Group != rows[3].Group {
		t.Fatal(rows)
	}
	for _, row := range rows[:4] {
		if row.Group == 0 || row.State != "qualified" || *row.LossPercent != 1 || *row.JitterMS != 2 || row.RTTMS != nil || row.BestLatency || !row.ReceivedAt.Equal(from) {
			t.Fatal(row)
		}
	}
	for _, row := range compareQualityRows(ids[:2], reads, from, at, at, false) {
		if row.Group != 0 || row.BestSpeed || row.GoodputBPS == nil || row.State != "comparison_context_unasserted" {
			t.Fatal(row)
		}
	}
	for _, row := range compareQualityRows(ids[:2], reads, from.Add(-time.Hour), from, at, true) {
		if row.State != "outside_window" || row.GoodputBPS != nil || row.BestSpeed {
			t.Fatal(row)
		}
	}
}

func TestQualityComparisonExclusions(t *testing.T) {
	at := time.Now().UTC()
	one := rankFixture("one", "baseline", 100, 100, at)
	for _, tc := range []struct {
		state  string
		change func(*pathRankingRead)
	}{
		{"single_sample", func(r *pathRankingRead) { r.View.Directions[0].Receiver.Workload.TargetBitrate = rankPtr(uint64(2)) }},
		{"single_sample", func(r *pathRankingRead) { r.View.Directions[0].Receiver.Receiver.Node = "third" }},
		{"single_sample", func(r *pathRankingRead) { r.View.Directions[0].Receiver.Source = "2001:db8::1" }},
		{"outside_window", func(r *pathRankingRead) { r.View.Children[1].FinishedAt = rankPtr(at.Add(-time.Minute)) }},
		{"receipt_time_unknown", func(r *pathRankingRead) { r.View.Children[0].FinishedAt = nil }},
		{"historical_or_unverified_scope", func(r *pathRankingRead) { r.Scope = "dependency_changed_or_unverified" }},
		{"attachment_unknown", func(r *pathRankingRead) { r.View.Children[0].Command.Path.Direction.Receiver.Interface = "tun1" }},
		{"unknown_parameters", func(r *pathRankingRead) { r.View.Directions[0].Receiver.Workload.FQRate = nil }},
		{"duplicate_receiver_capture", func(r *pathRankingRead) {
			r.View.Directions[0].Receiver.ReportSHA256 = one.View.Directions[0].Receiver.ReportSHA256
		}},
		{"receiver_evidence_unqualified", func(r *pathRankingRead) { r.View.Directions[0].Receiver = nil }},
	} {
		t.Run(tc.state, func(t *testing.T) {
			two := rankFixture("two", "other", 200, 200, at)
			tc.change(&two)
			rows := compareQualityRows([]string{"one", "two"}, map[string]pathRankingRead{"one": one, "two": two}, at.Add(-10*time.Second), at, at, true)
			if rows[2].State != tc.state || rows[2].Group != 0 || rows[2].BestSpeed || rows[0].BestSpeed || rows[0].Group != 0 {
				t.Fatal(rows)
			}
			if tc.state != "historical_or_unverified_scope" && !rows[3].BestSpeed {
				t.Fatal("sibling direction lost", rows)
			}
		})
	}
}

func TestQualityComparisonBoundaryChange(t *testing.T) {
	at := time.Now().UTC()
	reads := map[string]pathRankingRead{}
	for i, id := range []string{"one", "two"} {
		r := rankFixture(id, "baseline", 100, 100, at)
		r.View.Intent.Directions[0].Receiver.Interface = "tun1"
		r.View.Children[0].Command.Path.Direction.Receiver.Interface = "tun1"
		obs := &protocol.PathInterfaceObservation{Name: "tun1", Index: i + 1, MTU: 1500, ObservedAt: at}
		r.View.Children[0].Receipt = &protocol.Receipt{PathResult: &protocol.PathAttempt{Native: &protocol.PathNativeContext{Before: obs, After: obs}}}
		reads[id] = r
	}
	rows := compareQualityRows([]string{"one", "two"}, reads, at.Add(-time.Minute), at, at, true)
	if rows[0].AttachmentSHA256 == rows[2].AttachmentSHA256 || rows[0].State != "attachment_changed" || rows[2].State != "attachment_changed" || rows[0].BestSpeed || rows[2].BestSpeed {
		t.Fatal(rows)
	}
}

func TestQualityComparisonSupplementalRTT(t *testing.T) {
	at := time.Now().UTC()
	fixture := func(id string, us, mss uint64) pathRankingRead {
		r := rankFixture(id, id, 100, 120, at)
		d := &r.View.Intent.Directions[0]
		d.Protocol = "tcp"
		m := r.View.Directions[0].Receiver
		m.Workload.Protocol = "TCP"
		m.Workload.TCPMSSDefault = rankPtr(uint64(1448))
		report := []byte(fmt.Sprintf(`{"start":{"version":"iperf 3.18","tcp_mss_default":%d,"sock_bufsize":0,"test_start":{"protocol":"TCP","num_streams":1,"blksize":131072,"omit":0,"duration":2,"bytes":0,"blocks":0,"reverse":0,"bidir":0,"tos":0,"target_bitrate":1000000,"fqrate":0}},"end":{"streams":[{"sender":{"sender":true,"mean_rtt":%d}}]}}`, mss, us))
		r.View.Children[1].Receipt = &protocol.Receipt{PathResult: &protocol.PathAttempt{Report: report}}
		r.View.Directions[0].SenderMeanRTTUS, r.View.Directions[0].RTTGroup = pathSenderRTT(*d, "epoch", report)
		return r
	}
	for _, tc := range []struct {
		us, mss    uint64
		low1, low2 bool
	}{
		{2300, 1448, true, false}, {1200, 1448, true, true}, {1000, 1448, false, true}, {1000, 1300, false, false}, {0, 1448, false, false}, {1000, 0, false, false},
	} {
		reads := map[string]pathRankingRead{"baseline": fixture("baseline", 1200, 1448), "two": fixture("two", tc.us, tc.mss)}
		rows := compareQualityRows([]string{"baseline", "two"}, reads, at.Add(-time.Minute), at, at, true)
		if rows[0].BestLatency != tc.low1 || rows[2].BestLatency != tc.low2 || *rows[0].RTTMS != 1.2 || (rows[2].RTTMS == nil) != (tc.us == 0) || rows[0].LossPercent != nil || rows[2].JitterMS != nil {
			t.Fatal(tc, rows)
		}
	}
	reads := map[string]pathRankingRead{"one": fixture("one", 1000, 1448), "two": fixture("two", 2000, 1448), "missing": fixture("missing", 0, 1448), "other": fixture("other", 2500, 1300)}
	for _, ids := range [][]string{{"missing", "other", "two", "one"}, {"one", "two", "other", "missing"}} {
		r := QualityReport{Measurements: compareQualityRows(ids, reads, at.Add(-time.Minute), at, at, true), Weights: QualityWeights{Latency: 1}}
		r.score()
		for _, m := range r.Measurements {
			if m.Direction != reads["one"].View.Directions[0].Direction {
				continue
			}
			valid := m.RunID == "one" || m.RunID == "two"
			if m.BestLatency != (m.RunID == "one") || (m.Score != nil) != valid || m.BestScore != m.BestLatency {
				t.Fatal(m)
			}
		}
	}
}

func TestQualityComparisonPermissionMatrix(t *testing.T) {
	reads := map[string]pathRankingRead{"run": rankFixture("run", "baseline", 100, 100, time.Now())}
	for _, op := range []string{"path_run", "tunnel_quality"} {
		other := "path_run"
		if op == other {
			other = "tunnel_quality"
		}
		p := accessPrincipal{Grants: []AccessGrant{{op, "node-a", "*", ""}, {other, "*", "*", ""}}}
		for _, id := range []string{"run", "absent"} {
			if err := p.qualityRuns([]string{id}, reads); err == nil {
				t.Fatal("partial grant", op, id)
			}
		}
		p.Grants = append(p.Grants, AccessGrant{op, "node-b", "*", ""})
		if err := p.qualityRuns([]string{"run"}, reads); err != nil {
			t.Fatal(err)
		}
		if err := p.qualityRuns([]string{"run", "absent"}, reads); err == nil {
			t.Fatal("lookup leaked existence", op)
		}
		p.Grants = append(p.Grants, AccessGrant{op, "*", "*", ""})
		if err := p.qualityRuns([]string{"run", "absent"}, reads); err != nil {
			t.Fatal(err)
		}
	}
}

func TestQualityComparisonWorkloadIdentity(t *testing.T) {
	at := time.Now()
	for _, test := range []string{"single_direction", "different_service", "same_service"} {
		t.Run(test, func(t *testing.T) {
			a, b := rankFixture("one", "baseline", 100, 100, at), rankFixture("two", "baseline", 200, 100, at)
			if test == "single_direction" {
				b.View.Intent.Directions = b.View.Intent.Directions[:1]
				b.View.Directions = b.View.Directions[:1]
				b.View.Children = b.View.Children[:2]
			} else {
				for _, v := range []PathRunView{a.View, b.View} {
					d := &v.Intent.Directions[0]
					d.Protocol = "tcp"
					d.Service = &protocol.PathService{Entry: "10.0.0.1:3232", ConnectorRole: "sender"}
					if test == "different_service" && v.Intent.ID == "two" {
						d.Service.Entry = "10.0.0.1:3434"
					}
					m := v.Directions[0].Receiver
					profile := d.ServiceProfile()
					m.Service, m.ServiceProfile, m.ServiceListener = d.Service, &profile, d.ListenerAddress()
					m.Workload.Protocol, m.Workload.Version = "TCP", "paired-tcp/1"
				}
			}
			rows := compareQualityRows([]string{"one", "two"}, map[string]pathRankingRead{"one": a, "two": b}, at.Add(-time.Minute), at, at, true)
			if rows[2].BestSpeed != (test == "same_service") || rows[0].BestSpeed || rows[2].RTTMS != nil {
				t.Fatal(rows)
			}
		})
	}
}

func TestQualityAlternatePorts(t *testing.T) {
	at := time.Now()
	for _, role := range []string{"sender", "receiver"} {
		for _, variant := range []string{"same", "https", "http_with_endpoint", "udp_echo", "dns", "unasserted", "not_selected", "ambiguous", "stale", "other_target", "other_check", "other_backend", "other_host", "other_profile", "fence", "scope", "transport"} {
			t.Run(role+"/"+variant, func(t *testing.T) {
				reads := map[string]pathRankingRead{}
				var connections []QualityStability
				for i, id := range []string{"one", "two"} {
					read := rankFixture(id, "baseline", float64(100+i), 100, at)
					read.Scope = "current_retained_dependencies_match"
					d := &read.View.Intent.Directions[0]
					d.Sender.Dependencies = []protocol.ProbeDependency{{Node: d.Sender.Node, Resource: id, Fence: 1}}
					d.Receiver.Dependencies = []protocol.ProbeDependency{{Node: d.Receiver.Node, Resource: id, Fence: 1}}
					d.Protocol = "tcp"
					d.Service = &protocol.PathService{Entry: "10.0.0.1:3232", ConnectorRole: role}
					if i == 1 {
						d.Service.Entry = "10.0.0.1:3434"
						switch variant {
						case "other_host":
							d.Service.Entry = "10.0.0.3:3434"
						case "other_backend":
							d.Port++
						case "other_profile":
							d.DurationSeconds++
						case "scope":
							read.Scope = "current_nodes_no_managed_dependencies_selected"
						}
					}
					m := read.View.Directions[0].Receiver
					profile := d.ServiceProfile()
					m.Service, m.ServiceProfile, m.ServiceListener = d.Service, &profile, d.ListenerAddress()
					m.Workload.Protocol, m.Workload.Version = "TCP", "paired-tcp/1"
					reads[id] = read
					node := d.Sender.Node
					if role == "receiver" {
						node = d.Receiver.Node
					}
					kind := "http"
					if variant == "udp_echo" || variant == "dns" || variant == "https" {
						kind = variant
					}
					c := QualityCheck{Check: ConnectionCheck{Kind: kind, Node: node, Target: d.Service.Entry, State: "delivery_reply", Layer: "application"}, deps: []protocol.ProbeDependency{d.Sender.Dependencies[0], d.Receiver.Dependencies[0]}, AlternateSHA256: "exact"}
					if i == 1 {
						switch variant {
						case "not_selected":
							continue
						case "stale":
							c.Check.State = "delivery_stale"
						case "other_target":
							c.Check.Target = "10.0.0.1:6666"
						case "other_check":
							c.AlternateSHA256 = "other"
						case "fence":
							c.deps[1].Fence++
						case "transport":
							c.Check.Layer = "transport"
						}
					}
					sel := QualityStability{Kind: "workflow", ID: id, Checks: []QualityCheck{c}}
					if variant == "http_with_endpoint" {
						endpoint := c
						endpoint.Check.Kind, endpoint.Check.Layer = "tcp", "endpoint"
						sel.Checks = []QualityCheck{endpoint, c}
					}
					if variant == "ambiguous" && i == 1 {
						sel.Checks = append(sel.Checks, c)
					}
					connections = append(connections, sel)
				}
				rows := compareQualityRows([]string{"one", "two"}, reads, at.Add(-time.Minute), at, at, variant != "unasserted", connections...)
				if (rows[0].Group != 0 && rows[0].Group == rows[2].Group && rows[2].BestSpeed) != (variant == "same" || variant == "https" || variant == "http_with_endpoint") || rows[0].Service.Entry != "10.0.0.1:3232" {
					t.Fatalf("unexpected grouping or endpoint rewrite %v %v", rows[0], rows[2])
				}
			})
		}
	}
}
