package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type optionalTrafficTx struct {
	pgx.Tx
	child                               *optionalTrafficTx
	beginErr, queryErr, rollbackErr     error
	commitErr                           error
	onQuery                             func()
	begins, queries, rollbacks, commits int
}

func (tx *optionalTrafficTx) Begin(context.Context) (pgx.Tx, error) {
	tx.begins++
	if tx.beginErr != nil {
		return nil, tx.beginErr
	}
	return tx.child, nil
}

func (tx *optionalTrafficTx) Query(context.Context, string, ...any) (pgx.Rows, error) {
	tx.queries++
	if tx.onQuery != nil {
		tx.onQuery()
	}
	if tx.queryErr != nil {
		return nil, tx.queryErr
	}
	return &emptyOptionalTrafficRows{}, nil
}

type emptyOptionalTrafficRows struct{ pgx.Rows }

func (*emptyOptionalTrafficRows) Next() bool { return false }
func (*emptyOptionalTrafficRows) Err() error { return nil }
func (*emptyOptionalTrafficRows) Close()     {}

func (tx *optionalTrafficTx) Rollback(context.Context) error {
	tx.rollbacks++
	return tx.rollbackErr
}

func (tx *optionalTrafficTx) Commit(context.Context) error {
	tx.commits++
	return tx.commitErr
}

func TestOptionalConnectionListTrafficFailureBoundaries(t *testing.T) {
	readFailure := errors.New("traffic read failed")
	transactionFailure := errors.New("transaction failed")
	for _, tc := range []struct {
		name                                       string
		begin, read, rollback, commit              error
		denyHistory, canceled, deadline, wantError bool
	}{
		{name: "read failure", read: readFailure},
		{name: "denied history", denyHistory: true},
		{name: "begin failure", begin: transactionFailure, wantError: true},
		{name: "rollback failure", read: readFailure, rollback: transactionFailure, wantError: true},
		{name: "timeout rollback failure", read: &pgconn.PgError{Code: "57014"}, rollback: transactionFailure, wantError: true},
		{name: "release failure", commit: transactionFailure, wantError: true},
		{name: "canceled context with server cancellation", read: &pgconn.PgError{Code: "57014"}, canceled: true, wantError: true},
		{name: "deadline context with server cancellation", read: &pgconn.PgError{Code: "57014"}, deadline: true, wantError: true},
		{name: "server-only cancellation", read: &pgconn.PgError{Code: "57014"}},
		{name: "context canceled error", read: context.Canceled, wantError: true},
		{name: "context deadline error", read: context.DeadlineExceeded, wantError: true},
		{name: "authorization failure", read: ErrDenied, wantError: true},
		{name: "SQL authorization failure", read: &pgconn.PgError{Code: "42501"}, wantError: true},
		{name: "transaction SQL failure", read: &pgconn.PgError{Code: "25P02"}, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var cancelOnQuery context.CancelFunc
			if tc.canceled {
				ctx, cancelOnQuery = context.WithCancel(ctx)
				defer cancelOnQuery()
			}
			if tc.deadline {
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()
			}
			sp := &optionalTrafficTx{queryErr: tc.read, rollbackErr: tc.rollback, commitErr: tc.commit, onQuery: cancelOnQuery}
			tx := &optionalTrafficTx{child: sp, beginErr: tc.begin}
			store := &Store{epoch: "epoch", writerGeneration: "writer"}
			rows := make([]ConnectionSummary, 1)
			members := [][]CreationPairMember{{{Selection: InspectSelection{Node: "node", Resource: "stl:lnk_11111111111111111111111111111111", Epoch: "epoch", WriterGeneration: "writer"}}}}
			var allowed func(InspectSelection) bool
			if tc.denyHistory {
				allowed = func(InspectSelection) bool { return false }
			}
			err := store.fillOptionalConnectionListTraffic(ctx, tx, rows, members, allowed)
			if (err != nil) != tc.wantError {
				t.Fatalf("error = %v, wantError = %t", err, tc.wantError)
			}
			if tc.canceled && !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled context not propagated: %v", err)
			}
			if tc.deadline && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("deadline not propagated: %v", err)
			}
			if (tc.begin != nil || tc.rollback != nil || tc.commit != nil) && !errors.Is(err, transactionFailure) {
				t.Fatalf("transaction failure not propagated: %v", err)
			}
			if (errors.Is(tc.read, context.Canceled) || errors.Is(tc.read, context.DeadlineExceeded)) && !errors.Is(err, tc.read) {
				t.Fatalf("context error not propagated: %v", err)
			}
			if !tc.denyHistory && tx.begins != 1 {
				t.Fatalf("eligible traffic savepoints = %d, want 1", tx.begins)
			}
			if (tc.name == "read failure" || tc.name == "server-only cancellation") && (sp.queries != 1 || sp.rollbacks == 0) {
				t.Fatalf("failed traffic was not isolated: queries=%d rollbacks=%d", sp.queries, sp.rollbacks)
			}
			if !tc.wantError {
				want := "unavailable"
				if tc.denyHistory {
					want = "not_read"
					if tx.begins != 0 || sp.queries != 0 || sp.commits != 0 {
						t.Fatal("unauthorized history opened a savepoint or queried")
					}
				}
				if len(rows[0].Traffic) != 1 || rows[0].Traffic[0].State != want || rows[0].Traffic[0].Ingress != nil || rows[0].Traffic[0].Egress != nil || !rows[0].Traffic[0].ReceivedAt.IsZero() {
					t.Fatalf("unexpected traffic: %+v", rows[0].Traffic)
				}
			}
		})
	}
}

func TestOptionalConnectionListTrafficSkipsUnneededSavepoint(t *testing.T) {
	store := &Store{epoch: "epoch", writerGeneration: "writer"}
	valid := InspectSelection{Node: "node", Resource: "stl:lnk_11111111111111111111111111111111", Epoch: "epoch", WriterGeneration: "writer"}
	stale := valid
	stale.Epoch = "old"
	staleWriter := valid
	staleWriter.WriterGeneration = "old"
	nonSTL := valid
	nonSTL.Resource = "address:fixture"
	for _, tc := range []struct {
		name    string
		members [][]CreationPairMember
		deny    bool
		state   string
	}{
		{name: "empty"},
		{name: "empty group", members: [][]CreationPairMember{{}}},
		{name: "non STL", members: [][]CreationPairMember{{{Selection: nonSTL}}}},
		{name: "stale", members: [][]CreationPairMember{{{Selection: stale}}}, state: "unavailable"},
		{name: "stale writer", members: [][]CreationPairMember{{{Selection: staleWriter}}}, state: "unavailable"},
		{name: "denied", members: [][]CreationPairMember{{{Selection: valid}}}, deny: true, state: "not_read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := &optionalTrafficTx{beginErr: errors.New("unexpected savepoint")}
			rows := make([]ConnectionSummary, len(tc.members))
			var allow func(InspectSelection) bool
			if tc.deny {
				allow = func(InspectSelection) bool { return false }
			}
			if err := store.fillOptionalConnectionListTraffic(context.Background(), tx, rows, tc.members, allow); err != nil {
				t.Fatal(err)
			}
			if tx.begins != 0 || tx.queries != 0 {
				t.Fatalf("unneeded database work: begins=%d queries=%d", tx.begins, tx.queries)
			}
			if tc.state != "" && (len(rows[0].Traffic) != 1 || rows[0].Traffic[0].State != tc.state) {
				t.Fatalf("traffic = %+v, want %s", rows[0].Traffic, tc.state)
			}
			if tc.state == "" && len(rows) > 0 && len(rows[0].Traffic) != 0 {
				t.Fatalf("unexpected traffic = %+v", rows[0].Traffic)
			}
		})
	}
}

type trafficCountingTx struct {
	*instanceGroupCountingTx
	denied accessPair
	leaked bool
}

type trafficHistoryCountingTx struct {
	*instanceGroupCountingTx
	historyRows int
}

// Fail after a complete first resource and the start of the next one, so
// the stream has already projected a rate before the read fails.
type partialTrafficTx struct{ pgx.Tx }
type partialTrafficRows struct {
	pgx.Rows
	count  int
	failed bool
}

func (tx *partialTrafficTx) Begin(ctx context.Context) (pgx.Tx, error) {
	sp, err := tx.Tx.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return &partialTrafficTx{Tx: sp}, nil
}

func (tx *partialTrafficTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	rows, err := tx.Tx.Query(ctx, sql, args...)
	if err == nil && strings.Contains(sql, "jsonb_array_elements($1::jsonb) WITH ORDINALITY") {
		return &partialTrafficRows{Rows: rows}, nil
	}
	return rows, err
}

func (rows *partialTrafficRows) Next() bool {
	if rows.count == 3 {
		rows.failed = true
		return false
	}
	if rows.Rows.Next() {
		rows.count++
		return true
	}
	return false
}

func (rows *partialTrafficRows) Err() error {
	if rows.failed {
		return errors.New("partial traffic stream failure")
	}
	return rows.Rows.Err()
}

func (tx *trafficHistoryCountingTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	rows, err := tx.instanceGroupCountingTx.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	if strings.Contains(sql, "jsonb_array_elements($1::jsonb) WITH ORDINALITY") {
		return &fleetCPUCountingRows{Rows: rows, count: &tx.historyRows}, nil
	}
	return rows, nil
}

func (tx *trafficCountingTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if len(args) > 0 {
		if pairs, ok := args[0].([]accessPair); ok {
			for _, pair := range pairs {
				if pair == tx.denied {
					tx.leaked = true
				}
			}
		}
	}
	return tx.instanceGroupCountingTx.Query(ctx, sql, args...)
}

func TestConnectionListTrafficQualifiedAndRevisionBound(t *testing.T) {
	const resource = "stl:lnk_11111111111111111111111111111111"
	digest := protocol.Digest([]byte("spec"))
	expected := evidence.RuntimeExpectation{Node: "node-a", Epoch: "epoch-a", Resource: resource, Fence: 1, SpecSHA256: digest}
	sample := func(seq uint64, bytes uint64) evidence.ManagedLinkEvidence {
		n := int64(seq) * int64(10*time.Second)
		return evidence.ManagedLinkEvidence{
			Node: "node-a", Epoch: "epoch-a", Resource: resource, CounterSeries: "fixture-link", CounterSequence: seq,
			BootID: "boot", NetworkNamespace: "net:[3]", CounterWindow: &evidence.BootTimeWindow{StartNS: n, EndNS: n + int64(time.Second)},
			StartedAt: time.Unix(100+int64(seq), 0), ObservedAt: time.Unix(100+int64(seq), 1),
			LocalState: "verified", PeerState: "unmeasured", Fence: fleetPtr(int64(1)), SpecSHA256: digest, Backend: "gre", Local: "192.0.2.1/30", Peer: "192.0.2.2/30",
			Reading: &engine.NativeLinkReading{Source: engine.LinuxStats64Source, ArtifactSHA256: protocol.Digest([]byte("artifact")), Interface: "stl-fixture", IfIndex: 4, Ingress: engine.DirectionCounters{Bytes: fleetPtr(bytes)}, Egress: engine.DirectionCounters{Bytes: fleetPtr(uint64(0))}},
		}
	}
	check := func(samples []evidence.ManagedLinkEvidence, received []int, want string) ConnectionListTraffic {
		t.Helper()
		_, src := monitoringTestSource(t, resource, samples, received, nil)
		got, err := connectionListTrafficRate(context.Background(), src, expected)
		if err != nil || got.State != want {
			t.Fatalf("traffic=%+v err=%v, want %s", got, err, want)
		}
		return got
	}
	a, b := sample(1, 100), sample(2, 1100)
	got := check([]evidence.ManagedLinkEvidence{a, b}, []int{1, 2}, "observed")
	if got.Ingress == nil || *got.Ingress != 100 || got.Egress == nil || *got.Egress != 0 || !got.ReceivedAt.Equal(time.Unix(1002, 0)) {
		t.Fatalf("wrong direction, measured zero or receipt: %+v", got)
	}
	old := a
	old.Fence = fleetPtr(int64(0))
	check([]evidence.ManagedLinkEvidence{old, b}, []int{1, 2}, "unavailable")
	old = b
	old.SpecSHA256 = protocol.Digest([]byte("old"))
	check([]evidence.ManagedLinkEvidence{a, old}, []int{1, 2}, "unavailable")
	check([]evidence.ManagedLinkEvidence{a}, []int{1}, "unavailable")
	check([]evidence.ManagedLinkEvidence{a, sample(3, 1100)}, []int{1, 2}, "unavailable")
	check([]evidence.ManagedLinkEvidence{a, sample(2, 1)}, []int{1, 2}, "unavailable")
	// Do not fall back to an older matching interval when the latest receipt
	// belongs to a different revision, or ignore competing acquisitions.
	check([]evidence.ManagedLinkEvidence{a, b, old}, []int{1, 2, 3}, "unavailable")
	conflict := sample(1, 100)
	conflict.CounterSeries = "competing"
	conflict.CounterWindow = &evidence.BootTimeWindow{StartNS: int64(14 * time.Second), EndNS: int64(15 * time.Second)}
	check([]evidence.ManagedLinkEvidence{a, b, conflict}, []int{1, 3, 2}, "unavailable")
	many, received := make([]evidence.ManagedLinkEvidence, 300), make([]int, 300)
	for i := range many {
		many[i], received[i] = sample(uint64(i+1), uint64(i+1)*100), i
	}
	got = check(many, received, "observed")
	if got.Ingress == nil || *got.Ingress != 10 || got.Egress == nil || *got.Egress != 0 ||
		!got.ReceivedAt.Equal(time.Unix(1299, 0)) {
		t.Fatalf("long history rate or latest receipt: %+v", got)
	}
	// A competing acquisition received earlier still invalidates the latest
	// native interval, even when it is beyond the former list cutoff.
	conflict = sample(1, 100)
	conflict.CounterSeries = "competing"
	conflict.CounterWindow = &evidence.BootTimeWindow{StartNS: int64(2995 * time.Second), EndNS: int64(2996 * time.Second)}
	check(append(many, conflict), append(received, -1), "unavailable")
	wrongRevision := many[len(many)-1]
	wrongRevision.SpecSHA256 = protocol.Digest([]byte("different-revision"))
	many[len(many)-1] = wrongRevision
	check(many, received, "unavailable")
}

func TestConnectionListTrafficStreamDistinctNodes(t *testing.T) {
	ctx := context.Background()
	targets := map[accessPair][]connectionListTrafficTarget{}
	entries := make([]ConnectionListTraffic, 3)
	stream := connectionListTrafficStream{ctx: ctx, epoch: "epoch-a", targets: targets}
	digest := protocol.Digest([]byte("spec"))
	for n := range entries {
		key := accessPair{fmt.Sprintf("node-%d", n), fmt.Sprintf("stl:lnk_%032x", n+1)}
		expected := evidence.RuntimeExpectation{Node: key.Node, Epoch: "epoch-a", Resource: key.Resource, Fence: 1, SpecSHA256: digest}
		targets[key] = []connectionListTrafficTarget{{entry: &entries[n], expected: expected}}
		for i := 1; i <= 300; i++ {
			window := int64(i) * int64(10*time.Second)
			sample := evidence.ManagedLinkEvidence{
				Node: key.Node, Epoch: "epoch-a", Resource: key.Resource, CounterSeries: "native", CounterSequence: uint64(i),
				BootID: "boot", NetworkNamespace: "net:[3]", CounterWindow: &evidence.BootTimeWindow{StartNS: window, EndNS: window + int64(time.Second)},
				StartedAt: time.Unix(int64(100+i), 0), ObservedAt: time.Unix(int64(100+i), 1),
				LocalState: "verified", PeerState: "unmeasured", Fence: fleetPtr(int64(1)), SpecSHA256: digest, Backend: "gre", Local: "192.0.2.1/30", Peer: "192.0.2.2/30",
				Reading: &engine.NativeLinkReading{Source: engine.LinuxStats64Source, ArtifactSHA256: protocol.Digest([]byte("artifact")), Interface: "stl-fixture", IfIndex: 4, Ingress: engine.DirectionCounters{Bytes: fleetPtr(uint64(i * (n + 1) * 100))}, Egress: engine.DirectionCounters{Bytes: fleetPtr(uint64(0))}},
			}
			appendSample := func(sample evidence.ManagedLinkEvidence, streamName string, seq int64, received int64) {
				t.Helper()
				raw, err := json.Marshal(sample)
				if err != nil {
					t.Fatal(err)
				}
				ref := CounterObservationRef{Stream: streamName, Sequence: seq, ReceivedAt: time.Unix(received, 0), PayloadSHA256: protocol.Digest(raw)}
				if err := stream.append(key, ref, raw); err != nil {
					t.Fatal(err)
				}
			}
			appendSample(sample, "native", int64(i), int64(1000+i))
			if n == 1 && i == 1 {
				sample.CounterSeries = "old-competitor"
				sample.CounterWindow = &evidence.BootTimeWindow{StartNS: int64(2995 * time.Second), EndNS: int64(2996 * time.Second)}
				appendSample(sample, "old", 1, 999)
			}
		}
	}
	if err := stream.finish(); err != nil {
		t.Fatal(err)
	}
	for n, entry := range entries {
		if n == 1 {
			if entry.State != "unavailable" {
				t.Fatalf("competing node: %+v", entry)
			}
		} else if entry.State != "observed" || entry.Ingress == nil || *entry.Ingress != float64((n+1)*10) {
			t.Fatalf("node %d: %+v", n, entry)
		}
	}
}

// The existing isolated access fixture supplies a verified STL record.
// Test telemetry stays in a rolled-back transaction.
func checkConnectionListTrafficBatch(t *testing.T, ctx context.Context, s *Store, sel InspectSelection, spec protocol.Resource) {
	t.Helper()
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `INSERT INTO telemetry_streams(node,epoch,stream,last_sequence,accepted_sequence) VALUES($1,$2,'list-traffic-fixture',300,300)`, sel.Node, sel.Epoch)
	if err != nil {
		t.Fatal(err)
	}
	rawSpec, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var competing evidence.ManagedLinkEvidence
	for i := 1; i <= 300; i++ {
		sample := evidence.ManagedLinkEvidence{
			Node: sel.Node, Epoch: sel.Epoch, Resource: sel.Resource, CounterSeries: "list-traffic", CounterSequence: uint64(i),
			BootID: "boot", NetworkNamespace: "net:[3]", CounterWindow: &evidence.BootTimeWindow{StartNS: int64(i) * int64(10*time.Second), EndNS: int64(i)*int64(10*time.Second) + int64(time.Second)},
			StartedAt: base.Add(time.Duration(i) * time.Second), ObservedAt: base.Add(time.Duration(i) * time.Second),
			LocalState: "verified", PeerState: "unmeasured", Fence: fleetPtr(sel.Fence), SpecSHA256: protocol.Digest(rawSpec), Backend: "gre", Local: "10.0.0.1/30", Peer: "10.0.0.2/30",
			Reading: &engine.NativeLinkReading{Source: engine.LinuxStats64Source, ArtifactSHA256: protocol.Digest([]byte("artifact")), Interface: "stl-fixture", IfIndex: 4, Ingress: engine.DirectionCounters{Bytes: fleetPtr(uint64(i * 1000))}, Egress: engine.DirectionCounters{Bytes: fleetPtr(uint64(0))}},
		}
		if i == 300 {
			competing = sample
			competing.CounterSeries = "list-traffic-competing"
			competing.CounterSequence = 1
			competing.CounterWindow = &evidence.BootTimeWindow{StartNS: int64(2995 * time.Second), EndNS: int64(2996 * time.Second)}
			competing.StartedAt = base.Add(time.Second)
			competing.ObservedAt = competing.StartedAt
		}
		raw, e := json.Marshal(sample)
		if e != nil {
			t.Fatal(e)
		}
		_, e = tx.Exec(ctx, `INSERT INTO telemetry_observations(node,epoch,stream,sequence,resource,started_at,observed_at,received_at,payload,payload_sha256)
 VALUES($1,$2,'list-traffic-fixture',$3,$4,$5,$5,$5,$6,$7)`, sel.Node, sel.Epoch, i, sel.Resource, sample.ObservedAt, raw, protocol.Digest(raw))
		if e != nil {
			t.Fatal(e)
		}
	}
	counted := &trafficHistoryCountingTx{instanceGroupCountingTx: &instanceGroupCountingTx{Tx: tx}}
	groups := make([][]CreationPairMember, 40)
	for i := range groups {
		groups[i] = []CreationPairMember{{Selection: sel}}
	}
	stale := sel
	stale.Fence--
	groups[1] = append(groups[1], CreationPairMember{Selection: stale})
	rows := make([]ConnectionSummary, len(groups))
	if err = s.fillConnectionListTraffic(ctx, counted, rows, groups, nil); err != nil {
		t.Fatal(err)
	}
	if counted.queries != 2 || counted.historyRows != 300 || rows[0].Traffic[0].State != "observed" || rows[0].Traffic[0].Ingress == nil ||
		*rows[0].Traffic[0].Ingress != 100 || rows[1].Traffic[1].State != "unavailable" {
		t.Fatalf("batch count, rate or stale revision: queries=%d history rows=%d first=%+v stale=%+v", counted.queries, counted.historyRows, rows[0].Traffic, rows[1].Traffic)
	}
	// Clone the verified fixture within this rollback-only transaction to
	// exercise distinct resources, interleaved timestamps and an empty history.
	second, empty := sel, sel
	second.Resource = "stl:lnk_22222222222222222222222222222222"
	empty.Resource = "stl:lnk_33333333333333333333333333333333"
	for _, selection := range []InspectSelection{second, empty} {
		otherSpec := spec
		otherSpec.Instance = selection.Resource[len("stl:"):]
		rawOtherSpec, e := json.Marshal(otherSpec)
		if e != nil {
			t.Fatal(e)
		}
		_, e = tx.Exec(ctx, `INSERT INTO resource_authority(node,resource,fence,local_authority)
 SELECT node,$3,fence,local_authority FROM resource_authority WHERE node=$1 AND resource=$2`, sel.Node, sel.Resource, selection.Resource)
		if e != nil {
			t.Fatal(e)
		}
		_, e = tx.Exec(ctx, `INSERT INTO desired(node,resource,spec,present,verified_fence,operation_id)
 SELECT node,$3,$4,present,verified_fence,operation_id FROM desired WHERE node=$1 AND resource=$2`, sel.Node, sel.Resource, selection.Resource, rawOtherSpec)
		if e != nil {
			t.Fatal(e)
		}
	}
	secondSpec := spec
	secondSpec.Instance = second.Resource[len("stl:"):]
	rawSecondSpec, err := json.Marshal(secondSpec)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO telemetry_streams(node,epoch,stream,last_sequence,accepted_sequence) VALUES($1,$2,'list-traffic-second',2,2)`, sel.Node, sel.Epoch)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 2; i++ {
		sample := evidence.ManagedLinkEvidence{
			Node: second.Node, Epoch: second.Epoch, Resource: second.Resource, CounterSeries: "second", CounterSequence: uint64(i),
			BootID: "boot", NetworkNamespace: "net:[3]", CounterWindow: &evidence.BootTimeWindow{StartNS: int64(i) * int64(10*time.Second), EndNS: int64(i)*int64(10*time.Second) + int64(time.Second)},
			StartedAt: base.Add(time.Duration(i) * time.Second), ObservedAt: base.Add(time.Duration(i) * time.Second),
			LocalState: "verified", PeerState: "unmeasured", Fence: fleetPtr(second.Fence), SpecSHA256: protocol.Digest(rawSecondSpec), Backend: "gre", Local: "10.0.0.1/30", Peer: "10.0.0.2/30",
			Reading: &engine.NativeLinkReading{Source: engine.LinuxStats64Source, ArtifactSHA256: protocol.Digest([]byte("artifact")), Interface: "stl-second", IfIndex: 5, Ingress: engine.DirectionCounters{Bytes: fleetPtr(uint64(i * 2000))}, Egress: engine.DirectionCounters{Bytes: fleetPtr(uint64(0))}},
		}
		raw, e := json.Marshal(sample)
		if e != nil {
			t.Fatal(e)
		}
		_, e = tx.Exec(ctx, `INSERT INTO telemetry_observations(node,epoch,stream,sequence,resource,started_at,observed_at,received_at,payload,payload_sha256)
 VALUES($1,$2,'list-traffic-second',$3,$4,$5,$5,$5,$6,$7)`, second.Node, second.Epoch, i, second.Resource, sample.ObservedAt, raw, protocol.Digest(raw))
		if e != nil {
			t.Fatal(e)
		}
	}
	distinct := [][]CreationPairMember{{{Selection: second}, {Selection: sel}, {Selection: empty}, {Selection: second}}}
	checkDistinct := func(firstState string) {
		t.Helper()
		output := make([]ConnectionSummary, 1)
		counted.queries, counted.historyRows = 0, 0
		if e := s.fillConnectionListTraffic(ctx, counted, output, distinct, nil); e != nil {
			t.Fatal(e)
		}
		traffic := output[0].Traffic
		expectedRows := 302
		if firstState == "unavailable" {
			expectedRows++
		}
		if counted.queries != 2 || counted.historyRows != expectedRows || len(traffic) != 4 || traffic[0].State != "observed" ||
			traffic[0].Ingress == nil || *traffic[0].Ingress != 200 || traffic[1].State != firstState ||
			traffic[2].State != "unavailable" || traffic[3] != traffic[0] {
			t.Fatalf("distinct resource batch: queries=%d history rows=%d traffic=%+v", counted.queries, counted.historyRows, traffic)
		}
	}
	checkDistinct("observed")
	partialRows := make([]ConnectionSummary, 1)
	if err = s.fillOptionalConnectionListTraffic(ctx, &partialTrafficTx{Tx: tx}, partialRows, distinct, func(v InspectSelection) bool {
		return v.Resource != empty.Resource
	}); err != nil {
		t.Fatal(err)
	}
	if len(partialRows[0].Traffic) != 4 {
		t.Fatalf("incomplete traffic projection: %+v", partialRows[0].Traffic)
	}
	for i, entry := range partialRows[0].Traffic {
		want := "unavailable"
		if i == 2 {
			want = "not_read"
		}
		if entry.State != want || entry.Ingress != nil || entry.Egress != nil || !entry.ReceivedAt.IsZero() {
			t.Fatalf("partial traffic survived failure: %+v", partialRows[0].Traffic)
		}
	}
	var snapshotUsable int
	if err = tx.QueryRow(ctx, "SELECT 1").Scan(&snapshotUsable); err != nil || snapshotUsable != 1 {
		t.Fatalf("snapshot unusable after isolated traffic failure: %d %v", snapshotUsable, err)
	}
	denied := sel
	denied.Resource = second.Resource
	mixed := [][]CreationPairMember{{{Selection: sel}, {Selection: denied}}}
	mixedRows := make([]ConnectionSummary, 1)
	scoped := &trafficCountingTx{instanceGroupCountingTx: &instanceGroupCountingTx{Tx: tx}, denied: accessPair{denied.Node, denied.Resource}}
	if err = s.fillConnectionListTraffic(ctx, scoped, mixedRows, mixed, func(v InspectSelection) bool { return v.Resource == sel.Resource }); err != nil ||
		scoped.queries != 2 || scoped.leaked || mixedRows[0].Traffic[0].State != "observed" || mixedRows[0].Traffic[1].State != "not_read" {
		t.Fatalf("partial scope leaked or missing: queries=%d leaked=%v rows=%+v err=%v", scoped.queries, scoped.leaked, mixedRows, err)
	}
	counted.queries = 0
	rows = make([]ConnectionSummary, len(groups))
	if err = s.fillConnectionListTraffic(ctx, counted, rows, groups, func(InspectSelection) bool { return false }); err != nil || counted.queries != 0 || rows[0].Traffic[0].State != "not_read" {
		t.Fatalf("denied history queried: %d %+v %v", counted.queries, rows[0].Traffic, err)
	}
	// The competing sample is early in SQL wall-time order, but lies between
	// the last two native acquisitions. It must not be dropped or selected as
	// the latest receipt.
	_, err = tx.Exec(ctx, `INSERT INTO telemetry_streams(node,epoch,stream,last_sequence,accepted_sequence) VALUES($1,$2,'list-traffic-competing',1,1)`, sel.Node, sel.Epoch)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(competing)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO telemetry_observations(node,epoch,stream,sequence,resource,started_at,observed_at,received_at,payload,payload_sha256)
 VALUES($1,$2,'list-traffic-competing',1,$3,$4,$4,$5,$6,$7)`, sel.Node, sel.Epoch, sel.Resource, competing.ObservedAt, base.Add(299*time.Second), raw, protocol.Digest(raw))
	if err != nil {
		t.Fatal(err)
	}
	counted.queries = 0
	rows = make([]ConnectionSummary, len(groups))
	if err = s.fillConnectionListTraffic(ctx, counted, rows, groups, nil); err != nil || counted.queries != 2 || rows[0].Traffic[0].State != "unavailable" {
		t.Fatalf("competing acquisition: queries=%d traffic=%+v err=%v", counted.queries, rows[0].Traffic, err)
	}
	checkDistinct("unavailable")
}

func TestConnectionListTrafficHistoryGrant(t *testing.T) {
	sel := InspectSelection{Node: "node-a", Resource: "stl:lnk_11111111111111111111111111111111"}
	for _, tc := range []struct {
		grants []AccessGrant
		want   bool
	}{
		{nil, false},
		{[]AccessGrant{{Operation: "connections", Node: sel.Node, Resource: sel.Resource}}, false},
		{[]AccessGrant{{Operation: "diagnosis", Node: sel.Node, Resource: sel.Resource}}, false},
		{[]AccessGrant{{Operation: "history", Node: sel.Node, Resource: "stl:other"}}, false},
		{[]AccessGrant{{Operation: "history", Node: sel.Node, Resource: sel.Resource}}, true},
	} {
		p := accessPrincipal{ID: "fixture", Revision: "revision", Grants: tc.grants}
		if got := p.connectionListHistoryAllowed(sel); got != tc.want {
			t.Fatalf("grants=%v: got %v", tc.grants, got)
		}
	}
	// An unauthorized member must not cause even a record query.
	rows := make([]ConnectionSummary, 1)
	tx := &instanceGroupCountingTx{}
	s := &Store{}
	if err := s.fillConnectionListTraffic(context.Background(), tx, rows, [][]CreationPairMember{{{Selection: sel}}}, func(InspectSelection) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if tx.queries != 0 || len(rows[0].Traffic) != 1 || rows[0].Traffic[0].State != "not_read" {
		t.Fatalf("unauthorized read: %+v queries=%d", rows, tx.queries)
	}
}
