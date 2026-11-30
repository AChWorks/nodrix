package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

type diagnosticReadFailure struct{ err error }

func (r diagnosticReadFailure) Read([]byte) (int, error) { return 0, r.err }

func TestBoundRequestFailureDiagnostics(t *testing.T) {
	const secret = "private_fixture_value"
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(old)
	s := &controller.Store{}
	for _, tc := range []struct {
		name, class string
		body        io.Reader
		limit       int64
		wantLimit   bool
		cause       string
	}{
		{"initial_envelope", "request_envelope", strings.NewReader("{\"actor\":\"" + secret + "\"}"), 8, true, "request_bytes"},
		{"trailing_envelope", "request_envelope", io.MultiReader(strings.NewReader("{} "), strings.NewReader("          ")), 8, true, "request_bytes"},
		{"trailing_read", "request_read", io.MultiReader(strings.NewReader("{} "), diagnosticReadFailure{errors.New(secret)}), 128, false, "request body read failed"},
		{"trailing_canceled", "canceled", io.MultiReader(strings.NewReader("{} "), diagnosticReadFailure{context.Canceled}), 128, false, "operation canceled"},
		{"trailing_timeout", "timeout", io.MultiReader(strings.NewReader("{} "), diagnosticReadFailure{context.DeadlineExceeded}), 128, false, "operation deadline exceeded"},
		{"malformed", "invalid_json", strings.NewReader("{!}"), 128, false, "invalid JSON"},
		{"unknown", "invalid_json", strings.NewReader("{\"" + secret + "\":1}"), 128, false, "declared fields"},
		{"multiple", "invalid_json", strings.NewReader("{} {}"), 128, false, "expected one JSON document"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs.Reset()
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/v1/jobs", tc.body)
			r.Header.Set(diagnostic.RequestIDHeader, secret)
			bound(s.Local(time.Second), tc.limit).ServeHTTP(w, r)
			id := w.Header().Get(diagnostic.RequestIDHeader)
			if w.Code != 400 || w.Body.String() != "{\"error\":\"invalid operation JSON\"}\n" || !diagnostic.ValidRequestID(id) {
				t.Fatal("wire contract changed", w.Code, w.Body.String(), id)
			}
			var entry map[string]any
			if err := json.Unmarshal(logs.Bytes(), &entry); err != nil {
				t.Fatal(err)
			}
			if entry["request_id"] != id || entry["route"] != "POST /v1/jobs" || entry["class"] != tc.class || !strings.Contains(fmtString(entry["cause"]), tc.cause) || strings.Contains(logs.String(), secret) || strings.Contains(w.Body.String(), secret) {
				t.Fatal("incorrect diagnostic", entry)
			}
			if tc.wantLimit && entry["request_bytes_limit"] != float64(tc.limit) {
				t.Fatal("missing actual configured limit", entry)
			}
			if !tc.wantLimit && entry["request_bytes_limit"] != nil {
				t.Fatal("invented request limit", entry)
			}
		})
	}
}
func fmtString(v any) string { s, _ := v.(string); return s }
