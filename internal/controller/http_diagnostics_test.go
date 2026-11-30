package controller

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestControllerFailureDiagnostics(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	s := &Store{epoch: "epoch-a"}
	const secret = "fixture-private-value"
	r := httptest.NewRequest(http.MethodPost, "/v1/telemetry?raw="+secret, nil)
	r.Pattern = "POST /v1/telemetry"
	r.Header.Set(diagnostic.RequestIDHeader, secret)
	w := httptest.NewRecorder()
	err := diagnostic.Wrap("telemetry.insert_observation", &pgconn.PgError{Code: "23514", Message: secret, Detail: secret, Hint: secret, TableName: "telemetry_observations", ConstraintName: "fixture_constraint"})
	s.sendError(w, r, err, identityAttrs("node-a", "stl:fixture", "operation-a")...)
	id := w.Header().Get(diagnostic.RequestIDHeader)
	if !diagnostic.ValidRequestID(id) || id == secret || w.Code != http.StatusUnprocessableEntity || w.Body.String() != "{\"error\":\"request not admitted; inspect operation identity and controller state\"}\n" {
		t.Fatal(w.Code, w.Header(), w.Body.String())
	}
	var got map[string]any
	if e := json.Unmarshal(logs.Bytes(), &got); e != nil {
		t.Fatal(e)
	}
	for k, v := range map[string]any{"request_id": id, "route": r.Pattern, "stage": "telemetry.insert_observation", "class": "database_constraint", "sqlstate": "23514", "cause": "check constraint violated", "constraint": "fixture_constraint", "node": "node-a", "resource": "stl:fixture", "operation": "operation-a", "epoch": "epoch-a", "status": float64(422)} {
		if got[k] != v {
			t.Fatalf("missing %s=%v in %v", k, v, got)
		}
	}
	if strings.Contains(logs.String(), secret) || strings.Contains(w.Body.String(), secret) {
		t.Fatal("request/driver data leaked")
	}
	for _, tc := range []struct {
		err     error
		status  int
		message string
		stage   string
	}{
		{diagnostic.Known("poll.admit", "denied", ErrDenied), 403, ErrDenied.Error(), "poll.admit"},
		{diagnostic.Known("enqueue.verify_authority", "conflict", ErrConflict), 409, ErrConflict.Error(), "enqueue.verify_authority"},
	} {
		logs.Reset()
		w = httptest.NewRecorder()
		s.sendError(w, r, tc.err)
		var body map[string]string
		if e := json.Unmarshal(w.Body.Bytes(), &body); e != nil || body["error"] != tc.message || w.Code != tc.status || !strings.Contains(logs.String(), tc.stage) {
			t.Fatal(w.Code, body, e, logs.String())
		}
	}
	// Real registered handler, invalid JSON field containing arbitrary
	// input. Keep useful validation category/route, not the field text.
	logs.Reset()
	w = httptest.NewRecorder()
	s.Local(time.Second).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/jobs?raw="+secret, strings.NewReader("{\""+secret+"\":1}")))
	if w.Code != 400 || !diagnostic.ValidRequestID(w.Header().Get(diagnostic.RequestIDHeader)) || strings.Contains(logs.String(), secret) ||
		!strings.Contains(logs.String(), "enqueue.decode") || !strings.Contains(logs.String(), "invalid_json") {
		t.Fatal(w.Code, logs.String())
	}
	if !errors.Is(diagnostic.Known("a", "denied", ErrDenied), ErrDenied) {
		t.Fatal("lost denial identity")
	}
}
