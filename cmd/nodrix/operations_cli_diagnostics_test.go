package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// Readers may return the final bytes and a non-EOF error in the same
// call. A complete JSON value does not make the failed input reliable.
type opsFinalReadFailure struct {
	data *strings.Reader
	err  error
}

func (r opsFinalReadFailure) Read(p []byte) (int, error) {
	n, err := r.data.Read(p)
	if n > 0 && r.data.Len() == 0 {
		return n, r.err
	}
	return n, err
}

func TestOpsInputReadFailureDoesNotSubmit(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	var submitted atomic.Int64
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		submitted.Add(1)
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusAccepted)
		io.WriteString(w, "{}")
	})}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})
	cause := errors.New("private_fixture_read_cause")
	for _, tc := range []struct {
		name  string
		input io.Reader
	}{
		{"document", opsFinalReadFailure{strings.NewReader("{}"), cause}},
		{"trailing_whitespace", io.MultiReader(strings.NewReader("{} "), opsFinalReadFailure{strings.NewReader(" "), cause})},
		{"trailing_error", io.MultiReader(strings.NewReader("{} "), diagnosticReadFailure{cause})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			err := runOpsCommand(context.Background(), []string{"-socket", socket, "submit"}, tc.input, &out, &stderr)
			if !errors.Is(err, cause) || strings.Contains(diagnostic.Describe(err).String(), cause.Error()) || submitted.Load() != 0 {
				t.Errorf("failed input was not safely rejected before submission: err=%v retained=%t submissions=%d", err, errors.Is(err, cause), submitted.Load())
			}
		})
	}
	var out, stderr bytes.Buffer
	if err := runOpsCommand(context.Background(), []string{"-socket", socket, "submit"}, strings.NewReader("{} "), &out, &stderr); err != nil || submitted.Load() != 1 || out.String() != "{}" {
		t.Fatalf("valid input did not reach existing transport once: err=%v submissions=%d output=%q", err, submitted.Load(), out.String())
	}
}

func TestOpsReadOnlyRankingFailureOutcome(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "missing.sock")
	for _, tc := range []struct{ action, outcome string }{
		{"path-rank", "read_failed"},
		{"creation-preview", "read_failed"},
		{"creation-pair-preview", "read_failed"},
		{"creation-correction-preview", "read_failed"},
		{"creation-evidence", "read_failed"},
		{"connection-detail", "read_failed"},
		{"connection-suggest", "read_failed"},
		{"instance-lifecycle-preview", "read_failed"},
		{"connection-save", "submission_unknown"},
		{"creation-confirm", "submission_unknown"},
		{"submit", "submission_unknown"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			var out, stderr bytes.Buffer
			err := runOpsCommand(context.Background(), []string{"-socket", socket, tc.action}, strings.NewReader("{}"), &out, &stderr)
			var failure *opsFailure
			if !errors.As(err, &failure) || failure.outcome != tc.outcome {
				t.Errorf("unexpected outcome: %v (%+v); want %s", err, failure, tc.outcome)
			}
		})
	}
}

func TestConfigPreservesFinalInputReadFailure(t *testing.T) {
	cause := errors.New("private_fixture_config_read")
	for _, input := range []io.Reader{
		opsFinalReadFailure{strings.NewReader("{}"), cause},
		io.MultiReader(strings.NewReader("{} "), opsFinalReadFailure{strings.NewReader(" "), cause}),
	} {
		var config controllerConfig
		if err := decodeConfig(input, &config); !errors.Is(err, cause) {
			t.Errorf("config accepted incomplete input or lost cause: %v", err)
		}
	}
}

func TestOpsFailurePreservesFinalResponseReadFailure(t *testing.T) {
	cause := errors.New("private_fixture_response_read")
	for _, input := range []io.Reader{
		opsFinalReadFailure{strings.NewReader(`{"error":"not authorized"}`), cause},
		io.MultiReader(strings.NewReader(`{"error":"not authorized"} `), opsFinalReadFailure{strings.NewReader(" "), cause}),
	} {
		var out bytes.Buffer
		id := diagnostic.NewRequestID()
		response := &http.Response{StatusCode: http.StatusServiceUnavailable, Header: make(http.Header), Body: io.NopCloser(input)}
		err := readOpsFailure(response, &out, id, true, "submit")
		var failure *opsFailure
		if !errors.Is(err, cause) || !errors.As(err, &failure) || failure.outcome != "submission_unknown" ||
			failure.requestID != id || diagnostic.Describe(err).Stage != "ops.response_read" ||
			strings.Contains(out.String()+diagnostic.Describe(err).String(), cause.Error()) ||
			strings.Contains(out.String(), "not authorized") {
			t.Errorf("lost incomplete-response evidence or projected unverified message: err=%v out=%q", err, out.String())
		}
	}
}

func TestCreationBindFailurePreservesOnlyTypedSelectionDiagnostic(t *testing.T) {
	const message = "node node-a: tcp:127.0.0.1:21001 (transfer, frp:second) overlaps tcp:[::]:21001 (connectivity, backhaul:first); select a different local bind address or port"
	for _, tc := range []struct {
		action, message, class string
		visible                bool
	}{
		{"creation-pair-preview", message, "validation", true},
		{"creation-confirm", message, "validation", true},
		{"submit", message, "validation", false},
		{"creation-pair-preview", message + " fixture-secret", "validation", false},
		{"creation-pair-preview", message, "database", false},
	} {
		var out bytes.Buffer
		raw, err := json.Marshal(map[string]string{"error": tc.message})
		if err != nil {
			t.Fatal(err)
		}
		response := &http.Response{StatusCode: http.StatusUnprocessableEntity, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(raw))}
		response.Header.Set(diagnostic.FailureClassHeader, tc.class)
		err = readOpsFailure(response, &out, diagnostic.NewRequestID(), tc.action == "creation-confirm", tc.action)
		if err == nil || strings.Contains(out.String(), message) != tc.visible || strings.Contains(err.Error(), message) != tc.visible || strings.Contains(out.String()+err.Error(), "fixture-secret") {
			t.Fatalf("unexpected diagnostic projection: action=%s, visible=%v, out=%q, err=%v", tc.action, tc.visible, out.String(), err)
		}
	}
}

func TestOpsLostResponse(t *testing.T) {
	for _, tc := range []struct{ action, path, input, outcome string }{
		{"handoff-cancel", "/v1/protected-handoffs/a%2Fb/cancel", "", "submission_unknown"},
		{"external-check", "/v1/connections/external-check", "{}", "submission_unknown"},
		{"connection-delete-preview", "/v1/connections/delete-preview", "{}", "read_failed"},
		{"connection-retirement-preview", "/v1/connections/retirement-preview", "{}", "read_failed"},
		{"connection-delete-confirm", "/v1/connections/delete-confirm", "{}", "submission_unknown"},
		{"connection-retirement-confirm", "/v1/connections/retirement-confirm", "{}", "submission_unknown"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			var calls atomic.Int64
			socket := operatorTestSocket(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				data, err := io.ReadAll(r.Body)
				if err != nil || r.Method != http.MethodPost || r.RequestURI != tc.path || string(data) != tc.input {
					t.Errorf("unexpected request %s %s %q: %v", r.Method, r.RequestURI, data, err)
				}
				if got := r.Header.Get("Content-Type"); (tc.input == "" && got != "") || (tc.input != "" && got != "application/json") {
					t.Errorf("unexpected Content-Type %q", got)
				}
				panic(http.ErrAbortHandler) // Request arrived, but no reply reached the client.
			})
			err := runOpsCommand(t.Context(), []string{"-socket", socket, "-id", "a/b", tc.action}, strings.NewReader(tc.input), io.Discard, io.Discard)
			var failure *opsFailure
			if !errors.As(err, &failure) || failure.outcome != tc.outcome || calls.Load() != 1 {
				t.Fatalf("got %v (%+v), calls=%d, want one request and %s", err, failure, calls.Load(), tc.outcome)
			}
		})
	}
}
