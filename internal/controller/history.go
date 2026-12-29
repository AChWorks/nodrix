package controller

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"strconv"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// The local owner API exposes exact payload bytes, not a floating-point
// re-encoding of uint64 counters. Decode payload_base64 as JSON; its
// SHA256 matches the original bytes. PostgreSQL timestamps have its
// native precision; the raw observation retains original clock windows.
type TelemetryHistoryRow struct {
	Stream        string    `json:"stream"`
	Sequence      int64     `json:"sequence"`
	Resource      string    `json:"resource"`
	StartedAt     time.Time `json:"started_at"`
	ObservedAt    time.Time `json:"observed_at"`
	ReceivedAt    time.Time `json:"received_at"`
	Payload       []byte    `json:"payload_base64"`
	PayloadSHA256 string    `json:"payload_sha256"`
}

type TelemetryHistoryPage struct {
	Node         string                `json:"node"`
	Epoch        string                `json:"epoch"`
	TimeBasis    string                `json:"time_basis"`
	Observations []TelemetryHistoryRow `json:"observations"`
	NextCursor   string                `json:"next_cursor,omitempty"`
}

type TelemetryStreamState struct {
	Stream           string     `json:"stream"`
	LastSequence     int64      `json:"last_sequence"`
	Dropped          int64      `json:"dropped"`
	AcceptedSequence int64      `json:"accepted_sequence"`
	ReportedAt       time.Time  `json:"reported_at"`
	PrunedCount      int64      `json:"pruned_count"`
	LastPrunedAt     *time.Time `json:"last_pruned_at"`
}
type TelemetryStreamPage struct {
	Node       string                 `json:"node"`
	Epoch      string                 `json:"epoch"`
	Streams    []TelemetryStreamState `json:"streams"`
	NextCursor string                 `json:"next_cursor,omitempty"`
}

// Scope is bound to the cursor so an accidental change of query cannot
// skip a different resource/time window. Cursor is a position, not a
// snapshot, secret, or grant. Each page uses current committed history.
type historyScope struct {
	Node, Epoch, Resource, Stream, Basis string
	From, Until                          time.Time
	NewestFirst                          bool `json:",omitempty"`
}
type historyCursor struct {
	Scope      historyScope
	ReceivedAt time.Time
	Stream     string
	Sequence   int64
}
type streamCursor struct {
	Node, Epoch, Stream string
}

var errHistoryQuery = errors.New("invalid history query")

func historyValues(raw string, names ...string) (url.Values, error) {
	v, err := url.ParseQuery(raw)
	if err != nil {
		return nil, errHistoryQuery
	}
	for name, values := range v {
		known := false
		for _, n := range names {
			known = known || name == n
		}
		if !known || len(values) != 1 || values[0] == "" {
			return nil, errHistoryQuery
		}
	}
	return v, nil
}

func historyLimit(v url.Values) (int64, error) {
	// Page size is caller-selected, not a global history/fleet limit.
	// Use one lookahead row to distinguish a complete page. Reserve one
	// representable SQL bigint value for that lookahead.
	n := int64(100)
	if raw := v.Get("limit"); raw != "" {
		var err error
		n, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || n <= 0 || n == math.MaxInt64 {
			return 0, errHistoryQuery
		}
	}
	return n, nil
}
func cursorEncode(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
func cursorDecode(raw string, dest any) error {
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || json.Unmarshal(b, dest) != nil {
		return errHistoryQuery
	}
	return nil
}

func historyTime(v url.Values, name string) (time.Time, error) {
	if value := v.Get(name); value != "" {
		t, err := time.Parse(time.RFC3339Nano, value)
		if err != nil || t.IsZero() {
			return time.Time{}, errHistoryQuery
		}
		return t.UTC(), nil
	}
	return time.Time{}, nil
}

func parseHistory(node, epoch, raw string) (historyScope, historyCursor, int64, error) {
	scope := historyScope{Node: node, Epoch: epoch}
	var after historyCursor
	v, err := historyValues(raw, "resource", "stream", "basis", "from", "until", "limit", "cursor", "order")
	if err != nil || !protocol.ValidID(node) {
		return scope, after, 0, errHistoryQuery
	}
	scope.Resource, scope.Stream, scope.Basis = v.Get("resource"), v.Get("stream"), v.Get("basis")
	if scope.Resource != "" && protocol.TelemetryKind(scope.Resource) == "" ||
		scope.Stream != "" && !protocol.ValidID(scope.Stream) {
		return scope, after, 0, errHistoryQuery
	}
	if scope.Basis == "" {
		scope.Basis = "received"
	}
	if scope.Basis != "received" && scope.Basis != "observed" {
		return scope, after, 0, errHistoryQuery
	}
	switch v.Get("order") {
	case "", "asc":
	case "desc":
		scope.NewestFirst = true
	default:
		return scope, after, 0, errHistoryQuery
	}
	scope.From, err = historyTime(v, "from")
	if err != nil {
		return scope, after, 0, err
	}
	scope.Until, err = historyTime(v, "until")
	if err != nil || !scope.From.IsZero() && !scope.Until.IsZero() && !scope.From.Before(scope.Until) {
		return scope, after, 0, errHistoryQuery
	}
	limit, err := historyLimit(v)
	if err != nil {
		return scope, after, 0, err
	}
	if raw := v.Get("cursor"); raw != "" {
		if cursorDecode(raw, &after) != nil || after.Scope != scope || after.ReceivedAt.IsZero() ||
			!protocol.ValidID(after.Stream) || after.Sequence <= 0 || after.ReceivedAt.Nanosecond()%1000 != 0 ||
			scope.Stream != "" && after.Stream != scope.Stream {
			return scope, after, 0, errHistoryQuery
		}
	}
	return scope, after, limit, nil
}

// PostgreSQL stores timestamps at microsecond precision. Ceiling either
// half-open bound preserves exact comparisons against those stored keys
// even when the caller supplied a finer RFC3339 timestamp.
func historySQLTime(t time.Time) time.Time {
	base := t.Truncate(time.Microsecond)
	if base.Before(t) {
		return base.Add(time.Microsecond)
	}
	return base
}

func (s *Store) historyNode(ctx context.Context, node string) error {
	var id string
	return s.db.QueryRow(ctx, "SELECT id FROM nodes WHERE id=$1", node).Scan(&id)
}

type historyReader interface {
	rowReader
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func (s *Store) historyPage(ctx context.Context, node, raw string) (TelemetryHistoryPage, error) {
	return s.historyPageFrom(ctx, s.db, node, raw)
}

func (s *Store) historyPageFrom(ctx context.Context, reader historyReader, node, raw string) (TelemetryHistoryPage, error) {
	scope, after, limit, err := parseHistory(node, s.epoch, raw)
	page := TelemetryHistoryPage{Node: node, Epoch: s.epoch, TimeBasis: scope.Basis, Observations: []TelemetryHistoryRow{}}
	if err != nil {
		return page, diagnostic.Wrap("history.validate_query", err)
	}
	var id string
	if err = reader.QueryRow(ctx, "SELECT id FROM nodes WHERE id=$1", node).Scan(&id); err != nil {
		return page, diagnostic.Wrap("history.read_node", err)
	}
	// Only trusted field names and generated parameter positions enter
	// the SQL text; all filter values remain parameters.
	query := `SELECT stream,sequence,resource,started_at,observed_at,received_at,payload,payload_sha256
FROM telemetry_observations WHERE node=$1 AND epoch=$2`
	args := []any{node, s.epoch}
	param := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	if scope.Resource != "" {
		query += " AND resource=" + param(scope.Resource)
	}
	if scope.Stream != "" {
		query += " AND stream=" + param(scope.Stream)
	}
	basis := "received_at"
	if scope.Basis == "observed" {
		basis = "observed_at"
	}
	if !scope.From.IsZero() {
		query += " AND " + basis + ">=" + param(historySQLTime(scope.From))
	}
	if !scope.Until.IsZero() {
		query += " AND " + basis + "<" + param(historySQLTime(scope.Until))
	}
	// Use a strict continuation on the entire sort key in both directions,
	// including batches with identical receipt timestamps.
	cmp, order := ">", "received_at,stream,sequence"
	if scope.NewestFirst {
		cmp, order = "<", "received_at DESC,stream DESC,sequence DESC"
	}
	if after.Sequence > 0 {
		query += " AND (received_at,stream,sequence)" + cmp + " (" + param(after.ReceivedAt) + "," + param(after.Stream) + "," + param(after.Sequence) + ")"
	}
	query += " ORDER BY " + order + " LIMIT " + param(limit+1)
	rows, err := reader.Query(ctx, query, args...)
	if err != nil {
		return page, diagnostic.Wrap("history.query_rows", err)
	}
	defer rows.Close()
	for rows.Next() {
		if int64(len(page.Observations)) == limit {
			last := page.Observations[len(page.Observations)-1]
			page.NextCursor, err = cursorEncode(historyCursor{Scope: scope, ReceivedAt: last.ReceivedAt.UTC(), Stream: last.Stream, Sequence: last.Sequence})
			break
		}
		var row TelemetryHistoryRow
		if err = rows.Scan(&row.Stream, &row.Sequence, &row.Resource, &row.StartedAt, &row.ObservedAt, &row.ReceivedAt, &row.Payload, &row.PayloadSHA256); err != nil {
			return page, diagnostic.Wrap("history.scan_row", err)
		}
		page.Observations = append(page.Observations, row)
	}
	if err != nil {
		return page, diagnostic.Wrap("history.encode_cursor", err)
	}
	// Collect terminal query errors even when we stopped at lookahead.
	rows.Close()
	return page, diagnostic.Wrap("history.iterate_rows", rows.Err())
}

func (s *Store) streamPage(ctx context.Context, node, raw string) (TelemetryStreamPage, error) {
	page := TelemetryStreamPage{Node: node, Epoch: s.epoch, Streams: []TelemetryStreamState{}}
	v, err := historyValues(raw, "limit", "cursor")
	if err != nil || !protocol.ValidID(node) {
		return page, errHistoryQuery
	}
	limit, err := historyLimit(v)
	if err != nil {
		return page, diagnostic.Wrap("streams.validate_limit", err)
	}
	var after streamCursor
	if raw := v.Get("cursor"); raw != "" {
		if cursorDecode(raw, &after) != nil || after.Node != node || after.Epoch != s.epoch || !protocol.ValidID(after.Stream) {
			return page, errHistoryQuery
		}
	}
	if err = s.historyNode(ctx, node); err != nil {
		return page, diagnostic.Wrap("streams.read_node", err)
	}
	rows, err := s.db.Query(ctx, `SELECT stream,last_sequence,dropped,accepted_sequence,reported_at,pruned_count,last_pruned_at
FROM telemetry_streams WHERE node=$1 AND epoch=$2 AND stream>$3 ORDER BY stream LIMIT $4`, node, s.epoch, after.Stream, limit+1)
	if err != nil {
		return page, diagnostic.Wrap("streams.query_rows", err)
	}
	defer rows.Close()
	for rows.Next() {
		if int64(len(page.Streams)) == limit {
			last := page.Streams[len(page.Streams)-1]
			page.NextCursor, err = cursorEncode(streamCursor{Node: node, Epoch: s.epoch, Stream: last.Stream})
			break
		}
		var state TelemetryStreamState
		if err = rows.Scan(&state.Stream, &state.LastSequence, &state.Dropped, &state.AcceptedSequence, &state.ReportedAt, &state.PrunedCount, &state.LastPrunedAt); err != nil {
			return page, diagnostic.Wrap("streams.scan_row", err)
		}
		page.Streams = append(page.Streams, state)
	}
	if err != nil {
		return page, diagnostic.Wrap("streams.encode_cursor", err)
	}
	// Collect terminal query errors even when we stopped at lookahead.
	rows.Close()
	return page, diagnostic.Wrap("streams.iterate_rows", rows.Err())
}
