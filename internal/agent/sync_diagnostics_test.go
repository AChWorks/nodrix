package agent

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"modernc.org/sqlite"
)

func TestControllerHTTPDiagnosticCorrelation(t *testing.T) {
	const secret = "fixture-private-response-body"
	a, b := diagnostic.NewRequestID(), diagnostic.NewRequestID()
	ids := []string{a, b, "unsafe " + secret}
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(diagnostic.RequestIDHeader, ids[calls])
		calls++
		http.Error(w, secret, http.StatusConflict)
	}))
	defer server.Close()
	s := &Syncer{c: SyncConfig{URL: server.URL}, client: server.Client()}
	var keys []string
	for i := range ids {
		err := s.request(context.Background(), http.MethodPost, "/v1/telemetry", nil, nil)
		var h *controllerHTTPError
		if !errors.Is(err, httpStatus(409)) || !errors.As(err, &h) || h.Status != 409 || h.Path != "/v1/telemetry" {
			t.Fatal(err)
		}
		if i < 2 && h.RequestID != ids[i] || i == 2 && h.RequestID != "" {
			t.Fatal("incorrect request correlation", h)
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(fmt.Sprint(syncFailureAttrs(err)), secret) {
			t.Fatal("raw response leaked")
		}
		if i < 2 && (!strings.Contains(err.Error(), ids[i]) || !strings.Contains(fmt.Sprint(syncFailureAttrs(err)), ids[i])) {
			t.Fatal("missing correlation", err)
		}
		keys = append(keys, syncFailureKey(errors.Join(ErrTelemetryReconciliation, err)))
	}
	if keys[0] != keys[1] || keys[1] != keys[2] {
		t.Fatal("random correlation ID defeats deduplication", keys)
	}
}

func TestSQLiteDiagnosticCause(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("CREATE TABLE test_private (value TEXT CHECK(value != 'private-fixture-value'))"); err != nil {
		t.Fatal(err)
	}
	_, raw := db.Exec("INSERT INTO test_private VALUES (?)", "private-fixture-value")
	if raw == nil {
		t.Fatal("expected constraint error")
	}
	err = sqliteFailure("sync.test_constraint", raw)
	var typed *sqlite.Error
	if !errors.As(err, &typed) || !errors.Is(err, raw) {
		t.Fatal("lost causal error")
	}
	d := diagnostic.Describe(err)
	if d.Stage != "sync.test_constraint" || d.Class != "sqlite" || !strings.Contains(d.Cause, fmt.Sprint(typed.Code())) || strings.Contains(err.Error(), "private-fixture-value") {
		t.Fatal(d)
	}
}
