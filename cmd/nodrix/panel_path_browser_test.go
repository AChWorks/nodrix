package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Populate the disposable owner UI fixture from independent native reports,
// not invented throughput. The earlier mTLS acceptance covers Agent
// transport and journals; these logical nodes share one loopback host.
func populateBrowserPath(t *testing.T, ctx context.Context, store *controller.Store, epoch, generation string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	a := protocol.PathEndpoint{Node: "fixture-node-a", Address: "127.0.0.1", Interface: "lo"}
	b := protocol.PathEndpoint{Node: "fixture-node-b", Address: "127.0.0.2", Interface: "lo"}
	port := func(address string) uint16 {
		t.Helper()
		l, err := net.Listen("tcp", net.JoinHostPort(address, "0"))
		must(err)
		p := uint16(l.Addr().(*net.TCPAddr).Port)
		must(l.Close())
		return p
	}
	rate, payload := uint64(1000000), uint32(1000)
	run := protocol.PathRun{ID: "fixture-native-path-browser", PlanID: "panel-native-pair", Revision: 1, WindowSeconds: 30, Directions: []protocol.PathDirection{
		{Direction: "a_to_b", Sender: a, Receiver: b, Port: port(b.Address), Protocol: "udp", DurationSeconds: 1, Streams: 1, Bitrate: &rate, PayloadBytes: &payload},
		{Direction: "b_to_a", Sender: b, Receiver: a, Port: port(a.Address), Protocol: "tcp", DurationSeconds: 1, Streams: 1, Bitrate: &rate},
	}}
	populatePathReports(t, ctx, store, epoch, generation, run)

	// Actual separate entry/backend sockets for the populated service UI.
	// The real Backhaul mTLS fixture separately validates the engine.
	backendPort := port(b.Address)
	relay, err := net.Listen("tcp4", "127.0.0.3:0")
	must(err)
	relayCtx, stopRelay := context.WithCancel(ctx)
	relayDone := make(chan error, 1)
	go func() {
		c, err := relay.Accept()
		if err != nil {
			relayDone <- err
			return
		}
		defer c.Close()
		d, err := (&net.Dialer{}).DialContext(relayCtx, "tcp4", fmt.Sprintf("%s:%d", b.Address, backendPort))
		if err != nil {
			relayDone <- err
			return
		}
		defer d.Close()
		stop := context.AfterFunc(relayCtx, func() { _ = c.Close(); _ = d.Close() })
		defer stop()
		done := make(chan error, 1)
		go func() { _, err := io.Copy(d, c); _ = d.(*net.TCPConn).CloseWrite(); done <- err }()
		_, err = io.Copy(c, d)
		_ = c.(*net.TCPConn).CloseWrite()
		if other := <-done; err == nil {
			err = other
		}
		relayDone <- err
	}()
	defer func() { stopRelay(); _ = relay.Close(); <-relayDone }()
	run = protocol.PathRun{ID: "fixture-service-path-browser", PlanID: "panel-service-pair", Revision: 1, WindowSeconds: 30, Directions: []protocol.PathDirection{
		{Direction: "b_to_a", Sender: b, Receiver: a, Port: backendPort, Protocol: "tcp", DurationSeconds: 1, Streams: 1, Bitrate: &rate, PayloadBytes: &payload, Service: &protocol.PathService{Entry: relay.Addr().String(), ConnectorRole: "receiver"}},
	}}
	populatePathReports(t, ctx, store, epoch, generation, run)
}

func populatePathReports(t *testing.T, ctx context.Context, store *controller.Store, epoch, generation string, run protocol.PathRun) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(store.EnqueuePathRun(ctx, run, "fixture-owner"))
	poll := func(node string, ready ...protocol.PathReady) protocol.PollResult {
		t.Helper()
		v, err := store.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: generation, ConfiguredAdapters: []string{}, PathWorkload: true, PathService: true, PathReady: ready})
		must(err)
		return v
	}
	command := func(p protocol.PollResult, direction, role string) (protocol.Command, protocol.PathDispatch) {
		t.Helper()
		id := protocol.PathOperationID(run.ID, direction, role)
		for _, c := range p.Commands {
			if c.ID == id {
				d := p.PathDispatch[c.ID]
				if !d.StartAllowed {
					t.Fatalf("native browser fixture not admitted: %+v", d)
				}
				return c, d
			}
		}
		t.Fatalf("native browser fixture command missing: %s %s", direction, role)
		return protocol.Command{}, protocol.PathDispatch{}
	}
	for _, d := range run.Directions {
		listenerRole, connectorRole := "receiver", "sender"
		listenerNode, connectorNode := d.Receiver.Node, d.Sender.Node
		if d.Service != nil && d.Service.ConnectorRole == "receiver" {
			listenerRole, connectorRole = "sender", "receiver"
			listenerNode, connectorNode = d.Sender.Node, d.Receiver.Node
		}
		receiver, rd := command(poll(listenerNode), d.Direction, listenerRole)
		op, cancel := context.WithTimeout(ctx, time.Duration(rd.RemainingMS)*time.Millisecond)
		ready := make(chan string, 1)
		done := make(chan struct{})
		var rr protocol.PathAttempt
		go func() {
			defer close(done)
			rr = (engine.PathRunner{}).Run(op, *receiver.Path, "", func(token string) {
				if token != "" {
					ready <- token
				}
			})
		}()
		// Always wait for this owned foreground child, including failure.
		defer func() { cancel(); <-done }()
		var token string
		select {
		case token = <-ready:
		case <-done:
			t.Fatalf("native browser receiver unavailable: %s", rr.Reason)
		case <-op.Done():
			t.Fatal("native browser receiver readiness unavailable")
		}
		deadline, _ := op.Deadline()
		poll(listenerNode, protocol.PathReady{OperationID: receiver.ID, Fingerprint: receiver.Fingerprint(), Process: token, RemainingMS: time.Until(deadline).Milliseconds()})
		sender, sd := command(poll(connectorNode), d.Direction, connectorRole)
		if sd.ReceiverProcess != token {
			t.Fatal("native browser receiver token mismatch")
		}
		senderCtx, stop := context.WithTimeout(op, time.Duration(sd.RemainingMS)*time.Millisecond)
		sr := (engine.PathRunner{}).Run(senderCtx, *sender.Path, token, nil)
		stop()
		<-done
		cancel()
		for _, result := range []struct {
			c protocol.Command
			a protocol.PathAttempt
		}{{receiver, rr}, {sender, sr}} {
			if result.a.Outcome != "completed" {
				t.Fatalf("native browser role %s: %s / %s", result.c.Path.Role, result.a.Outcome, result.a.Reason)
			}
			receipt := protocol.NewReceipt(result.c, "verified", "native browser fixture")
			receipt.PathResult = &result.a
			must(store.AcceptReceipt(ctx, result.c.Node, receipt))
		}
	}
	v, err := store.PathRun(ctx, run.ID)
	must(err)
	if v.State != "complete" || len(v.Directions) != len(run.Directions) || v.CanCancel {
		t.Fatalf("native browser run not complete: %+v", v)
	}
	for _, d := range v.Directions {
		if d.Receiver == nil || d.Receiver.Bytes == 0 {
			t.Fatal("no independently qualified receiver bytes")
		}
		t.Logf("BROWSER_NATIVE_RESULT run=%s direction=%s bytes=%d goodput=%f sha256=%s", run.ID, d.Direction, d.Receiver.Bytes, d.Receiver.GoodputBPS, d.Receiver.ReportSHA256)
	}
}
