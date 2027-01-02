package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
)

func TestOverviewBoardReadings(t *testing.T) {
	v := panelPresentationFixture("en", "overview")
	at := v.Ops.MonitoringOverview.Fleet.Nodes.AsOf
	for d, want := range map[time.Duration]string{-time.Second: "—", 0: "0 sec ago", 35 * time.Second: "35 sec ago", 8 * time.Minute: "8 min ago", 3 * time.Hour: "3 h ago"} {
		last := at.Add(-d)
		if got := v.BoardContactAge(at, &last); got != want {
			t.Errorf("age %s: %q", d, got)
		}
	}
	if v.BoardContactAge(at, nil) != "—" {
		t.Fatal("assigned age to missing evidence")
	}
	r := v.Ops.MonitoringOverview.Fleet.Resources["fixture-node"]
	r.Capacity.Filesystems = append(r.Capacity.Filesystems, "/data")
	r.Capacity.Capacity.Filesystems = append(r.Capacity.Capacity.Filesystems, evidence.NodeFilesystemUsage{Used: evidence.CapacityUsage{State: "observed", UsedFraction: opsPtr(.93)}})
	n := v.BoardNodes()["fixture-node"]
	if n.Disk == nil || *n.Disk != .3 || !n.HighDisk || n.RAM == nil || *n.RAM != .3 || n.Stale {
		t.Fatal("lost a qualified mount or memory observation")
	}
	r.Capacity.Filesystems[0] = "/not-root"
	if n := v.BoardNodes()["fixture-node"]; n.Disk != nil || !n.HighDisk {
		t.Fatal("non-root filesystem became the comparable disk")
	}
	r.Capacity.Filesystems[0] = "/"
	r.Receipt.State = "stale"
	n = v.BoardNodes()["fixture-node"]
	if n.Disk != nil || n.HighDisk || n.RAM != nil || !n.Stale {
		t.Fatal("stale gauges displayed as current")
	}
	v.Human = true
	if len(v.BoardNodes()) != 0 || len(v.BoardServices(v.OverviewNodeTerms())) != 0 {
		t.Fatal("Owner lookup used in a scoped session")
	}
}

func TestOverviewBoardServiceEvidence(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelPresentationFixture(lang, "overview")
		o := v.Ops.MonitoringOverview
		s := &o.ServicePreview[0]
		s.CanDetail = true
		edge := controller.ServiceEndpoint{ID: "public", Address: "192.0.2.11", Role: "ingress", Protocol: "udp", Port: 53}
		internal := controller.ServiceEndpoint{ID: "backend", Address: "192.0.2.12", Role: "destination", Protocol: "tcp", Port: 8053}
		detail := controller.OverviewService{Endpoints: []controller.ServiceEndpoint{internal, edge}, Tunnels: []controller.OverviewServiceTunnel{{Name: "Linked tunnel", Kind: "group", ID: "linked"}}}
		o.BoardServices = map[string]controller.OverviewService{s.ID: detail}
		target := v.Ops.Automatic.Targets[0]
		target.Node, target.Service, target.Endpoint = "", s.ID, edge.ID
		earlier := *target.Report
		earlier.CompletedAt = earlier.CompletedAt.Add(-time.Hour)
		other := target
		other.Report = &earlier
		v.Ops.Automatic.Targets = append(v.Ops.Automatic.Targets, target, other)
		o.ConnectionPreview = append(o.ConnectionPreview,
			controller.OverviewConnectionTile{Kind: "group", ID: "linked", BoardNodes: []string{"fixture-node"}},
			controller.OverviewConnectionTile{Kind: "workflow", ID: "linked", BoardNodes: []string{"other"}},
		)
		row := v.BoardServices(map[string]string{"fixture-node": "Berlin", "other": "Paris"})[s.ID]
		if strings.Join(row.PathTerms, " ") != "fixture-node Berlin" {
			t.Fatal("service search conflated paths", row.PathTerms)
		}
		if row.Primary == nil || row.Primary.ID != edge.ID || row.Port != "UDP 53" || row.Last != target.Report.CompletedAt {
			t.Fatalf("wrong ingress/time: %#v", row)
		}
		var b bytes.Buffer
		if err := tpl.ExecuteTemplate(&b, "overview_board", v); err != nil {
			t.Fatal(err)
		}
		_, body, _ := strings.Cut(b.String(), `data-board="services"`)
		for _, want := range []string{"Linked tunnel", "UDP 53", "public · Ping", "8053", "192.0.2.12", panelText(lang, "board_host_ping"), `<details class="path-evidence"`} {
			if !strings.Contains(body, want) {
				t.Errorf("%s missing %q", lang, want)
			}
		}
		if strings.Contains(body, "public · TCP") {
			t.Fatal("a host ping became a port check")
		}
		detail.Endpoints[0].Role = "ingress"
		if got := v.BoardServices(v.OverviewNodeTerms())[s.ID]; got.Primary != nil || got.Port != "" {
			t.Fatal("guessed between two declared ingresses")
		}
	}
}

func TestOverviewBoardSpeedAndAttempts(t *testing.T) {
	v := panelPage{}
	now := time.Unix(100, 0)
	earlier := now.Add(-time.Second)
	tile := controller.OverviewConnectionTile{BoardNodes: []string{"a", "b"}, Latest: []controller.QualityComparison{
		{Sender: "b", Receiver: "a", GoodputBPS: opsPtr(0.0), ReceivedAt: &now},
		{Sender: "b", Receiver: "a", GoodputBPS: opsPtr(88.0), ReceivedAt: &earlier},
		{Sender: "a", Receiver: "b", GoodputBPS: opsPtr(11.0), ReceivedAt: &earlier},
		{Sender: "x", Receiver: "y", GoodputBPS: opsPtr(6.0), ReceivedAt: &now},
	}}
	pair := v.BoardSpeed(tile)
	if pair.In == nil || *pair.In.GoodputBPS != 0 || pair.Out == nil || *pair.Out.GoodputBPS != 11 || pair.ReceivedAt() != nil {
		t.Fatal("missing, zero and opposite directions got mixed")
	}
	tile.Latest[0].Protocol, tile.Latest[2].Protocol = "udp", "tcp"
	if got := v.BoardSpeed(tile); got.Out != nil || got.In != nil {
		t.Fatal("compared different protocols as one pair")
	}
	tile.BoardNodes = append(tile.BoardNodes, "c")
	tile.Latest[0].Protocol, tile.Latest[2].Receiver = "tcp", "c"
	if got := v.BoardSpeed(tile); got.Out != nil || got.In != nil {
		t.Fatal("compared different peers as one pair")
	}
	samples := []controller.DeliverySamples{
		{Check: controller.ConnectionCheck{ID: "a", ObservedAt: earlier}, Outcomes: []string{"response_observed"}},
		{Check: controller.ConnectionCheck{ID: "b", ObservedAt: now}, Outcomes: []string{"response_unconfirmed"}},
	}
	if got := v.BoardSample(samples); got == nil || got.Check.ID != "b" {
		t.Fatal("did not retain the latest individual check")
	}
}
