package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/localapi"
)

// HTTP and request correlation stay separate from safe causal diagnostics.
// Outcome describes this attempt, not the absence of any earlier exact job.
type opsFailure struct {
	cause              error
	status             int
	requestID, outcome string
}

func (e *opsFailure) Error() string { return diagnostic.Describe(e.cause).String() }
func (e *opsFailure) Unwrap() error { return e.cause }
func opsFailureAttrs(err error) []any {
	a := diagnostic.Describe(err).Attrs()
	var e *opsFailure
	if errors.As(err, &e) {
		a = append(a, "outcome", e.outcome)
		if e.status != 0 {
			a = append(a, "http_status", e.status)
		}
		if e.requestID != "" {
			a = append(a, "request_id", e.requestID)
		}
	}
	return a
}
func newOpsFailure(stage string, err error, status int, id string, mutating bool, outcome string) *opsFailure {
	if outcome == "" {
		outcome = "read_failed"
		if mutating {
			outcome = "submission_unknown"
		}
	}
	return &opsFailure{cause: diagnostic.Wrap(stage, err), status: status, requestID: id, outcome: outcome}
}

// Only the native, input-independent response vocabulary is echoed. A
// misconfigured socket or arbitrary upstream response is not a diagnostic
// source for secrets, raw parser errors or driver text.
func safeOpsMessage(message string) string {
	switch message {
	case controller.ErrDenied.Error(), controller.ErrConflict.Error(), controller.ErrBrowseQuery.Error(), agent.ErrLocalDenied.Error(),
		"local peer not granted", "invalid operation JSON", "invalid registration", "invalid inspection selection", "unknown node",
		"invalid history query", "invalid telemetry history query", "resource key required", "unknown resource or journal unavailable",
		"operation not admitted; inspect journal identity/claims", "request not admitted; inspect operation identity and controller state":
		return message
	}
	return ""
}

func readOpsFailure(resp *http.Response, out io.Writer, id string, mutating bool, action string) error {
	status := resp.StatusCode
	class := "api_failure"
	detail := "local API rejected or could not complete the request; inspect the request reference"
	definite := false
	switch status {
	case 400:
		class, detail, definite = "validation", "invalid request or query; correct its declared fields", true
	case 401, 403:
		class, detail, definite = "denied", "local peer or selected operation is not authorized", true
	case 409:
		class, detail, definite = "conflict", "operation identity or resource authority conflict; inspect the exact identity", action != "local-operation" && action != "local-operation-selected"
	case 404:
		class, detail, definite = "not_found", "requested route or record was not found", true
	case 405:
		class, detail, definite = "validation", "request method is not supported by this local API", true
	case 422:
		// Existing Controller 422 also covers uncertain storage/commit
		// outcomes; only its known validation/authorization class is definite.
		switch resp.Header.Get(diagnostic.FailureClassHeader) {
		case "validation", "invalid_json":
			class, detail, definite = "validation", "operation specification or query failed validation", true
		case "denied", "conflict":
			class, detail, definite = resp.Header.Get(diagnostic.FailureClassHeader), "selected identity or authority rejected; inspect the request reference", true
		case "database_connection", "database_authorization", "database_transaction", "database_capacity", "database_schema", "database", "timeout", "canceled", "incomplete_io", "network", "system", "not_found":
			class = resp.Header.Get(diagnostic.FailureClassHeader)
		}
	}
	outcome := "request_failed"
	if mutating {
		outcome = "submission_unknown"
		if definite {
			outcome = "request_rejected"
		}
	} else if definite {
		outcome = "request_rejected"
	}
	var envelope struct {
		Error string `json:"error"`
	}
	decodeErr := localapi.DecodeDocument(resp.Body, &envelope, false)
	message := safeOpsMessage(envelope.Error)
	if decodeErr == nil && status == 422 && class == "validation" &&
		(action == "creation-pair-preview" || action == "creation-preview" || action == "creation-correction-preview" || action == "creation-confirm") &&
		controller.IsCreationBindConflictDiagnostic(envelope.Error) {
		message, detail = envelope.Error, envelope.Error
	}
	if decodeErr == nil && status == 409 && class == "conflict" && (controller.IsCreationCleanupConflictDiagnostic(envelope.Error) || controller.IsCreationRetainedMemberConflictDiagnostic(envelope.Error)) {
		message, detail = envelope.Error, envelope.Error
	}
	if decodeErr != nil || message == "" {
		message = detail
	}
	// Preserve the native JSON error shape for structured stdout consumers,
	// including the safe actionable fallback when the response is malformed.
	if err := json.NewEncoder(out).Encode(map[string]string{"error": message}); err != nil {
		return newOpsFailure("ops.response_write", err, status, id, mutating, outcome)
	}
	if decodeErr != nil {
		return &opsFailure{cause: diagnostic.WithDetail("ops.response_read", class, detail, decodeErr), status: status, requestID: id, outcome: outcome}
	}
	return &opsFailure{cause: diagnostic.WithDetail("ops.api", class, detail, errors.New("local API non-success response")), status: status, requestID: id, outcome: outcome}
}
