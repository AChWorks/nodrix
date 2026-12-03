package controller

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
)

// A result can report its terminal error only on Close, even after
// delivering the lookahead row. This fake isolates that exact boundary.
type terminalJobRows struct {
	pgx.Rows
	n       int
	closed  bool
	failure error
}

func (r *terminalJobRows) Next() bool             { r.n++; return r.n <= 2 }
func (r *terminalJobRows) Scan(dest ...any) error { *dest[0].(*int64) = int64(3 - r.n); return nil }
func (r *terminalJobRows) Close()                 { r.closed = true }
func (r *terminalJobRows) Err() error {
	if r.closed {
		return r.failure
	}
	return nil
}
func TestOperationalLookaheadTerminalError(t *testing.T) {
	e := errors.New("terminal fixture")
	r := &terminalJobRows{failure: e}
	items, cursor, err := readOperationalJobRows(r, 1)
	if !r.closed || !errors.Is(err, e) || cursor != 0 || len(items) != 0 {
		t.Fatalf("incomplete observation: %v %d %v", len(items), cursor, err)
	}
	r = &terminalJobRows{}
	items, cursor, err = readOperationalJobRows(r, 1)
	if !r.closed || err != nil || cursor != 2 || len(items) != 1 {
		t.Fatal("valid lookahead not retained")
	}
}
