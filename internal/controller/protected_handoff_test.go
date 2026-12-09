package controller

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

func TestHandoffRemoteDecodeDiagnostics(t *testing.T) {
	// No database/effects should be reached by malformed or over-envelope
	// input. The existing configured request envelope remains the boundary.
	s := &Store{epoch: "fixture"}
	m := http.NewServeMux()
	s.registerHandoffRemote(m, time.Second, func(http.ResponseWriter, *http.Request) (string, bool) { return "node-a", true })
	for _, path := range []string{"poll", "publish", "ack"} {
		for _, tc := range []struct {
			name, body string
			limit      int64
			status     int
		}{
			{"invalid", `{"secret_fixture":true}`, 1024, 400},
			{"trailing", `{} {}`, 1024, 400},
			{"envelope", `{"secret_fixture":true}`, 4, 413},
		} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, "/v1/protected-handoffs/"+path, strings.NewReader(tc.body))
				w := httptest.NewRecorder()
				req.Body = http.MaxBytesReader(w, req.Body, tc.limit)
				m.ServeHTTP(w, req)
				if w.Code != tc.status || !diagnostic.ValidRequestID(w.Header().Get(diagnostic.RequestIDHeader)) || strings.Contains(w.Body.String(), "secret_fixture") {
					t.Fatal("unexpected decode diagnostic", w.Code, w.Body.String())
				}
			})
		}
	}
}
