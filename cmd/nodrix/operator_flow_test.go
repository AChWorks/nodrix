package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

func TestOperatorInputKeepsContext(t *testing.T) {
	for _, tc := range []struct{ keys, repeat, once string }{
		{"1\n1\ncontroller\n\n\n\nmaybe\n/back\n0\n0\n", "Adopt an existing", "Version store"},
		{"1\n21\nwrong\n0\n0\n0\n", "Select: ", "Recover existing Agent"},
		{"1\n14\ncontroller\n\n\n\n\nbadport\n/back\n0\n0\n", "Management TLS listen", "Request bytes"},
		{"1\n2\n/nonexistent-operator-test-plan\n/back\n0\n0\n", "Protected installation plan", "Installation & setup\n"},
		{"4\nbad*\n/back\n0\n", "Exact installed systemd", "Native service logs\n"},
		{"5\n2\n\n/back\n0\n0\n", "archive: ", "Apply\n"},
		{"3\n1\n5\nnot valid\n/back\n0\n0\n0\n", "Node ID: ", "Guided node registration"},
		{"3\n3\n1\n\n\nunknown\n/back\n0\n0\n0\n", "Job state (optional)", "Search (optional)"},
	} {
		t.Run(tc.repeat, func(t *testing.T) {
			var out bytes.Buffer
			err := runOperatorConsole(context.Background(), []string{"-role", "controller", "-plain"}, strings.NewReader(tc.keys), &out, false, false)
			if err != nil || strings.Count(out.String(), tc.repeat) != 2 || strings.Contains(out.String(), "Operation did not complete") {
				t.Fatal(err, out.String())
			}
			prefix, _, _ := strings.Cut(out.String(), tc.repeat)
			if !strings.Contains(prefix, tc.once) || strings.Contains(strings.Split(out.String(), tc.repeat)[1], tc.once) {
				t.Fatal(out.String())
			}
		})
	}
}

func TestOperatorSummarySingleRequest(t *testing.T) {
	var calls atomic.Int32
	sock := operatorTestSocket(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.URL.Path != "/v1/nodes" || r.URL.Query().Get("q") != "selected" || r.URL.Query().Get("limit") != "3" {
			t.Errorf("wrong request %s", r.URL)
		}
		io.WriteString(w, `{"items":[{"node":"node-one","enrolled":true}],"next_cursor":"test-cursor"}`)
	})
	var out bytes.Buffer
	input := "3\n1\n2\nselected\n\n\nabc\n-1\n3\n/json\n\n0\n0\n0\n"
	t.Setenv("TERM", "xterm")
	err := runOperatorConsole(context.Background(), []string{"-socket", sock, "-role", "controller", "-no-color"}, strings.NewReader(input), &out, true, false)
	text := out.String()
	if err != nil || calls.Load() != 1 || strings.Count(text, "nonnegative integer") != 2 || strings.Count(text, "test-cursor") != 1 || !strings.Contains(text, "On this page 1") || !strings.Contains(text, "last request succeeded") {
		t.Fatal(err, calls.Load(), text)
	}
}

func TestOperatorDoesNotReplayUnknown(t *testing.T) {
	var calls atomic.Int32
	sock := operatorTestSocket(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(503)
		io.WriteString(w, `{"error":"untrusted-response-body"}`)
	})
	var out bytes.Buffer
	err := runOperatorConsole(context.Background(), []string{"-role", "controller", "-socket", sock, "-plain"}, strings.NewReader("3\n1\n7\nfixture\nbad\nyes\n\n0\n0\n0\n"), &out, false, false)
	if err != nil || calls.Load() != 1 || strings.Contains(out.String(), "untrusted-response-body") || !strings.Contains(out.String(), "submission_unknown") || !strings.Contains(out.String(), "submission unknown") {
		t.Fatal(err, calls.Load(), out.String())
	}
}

func TestOperatorLastRequestEvidence(t *testing.T) {
	c := operatorConsole{ctx: context.Background(), out: io.Discard, in: bufio.NewReader(strings.NewReader(""))}
	c.noteLocalResponse(nil)
	c.noteLocalResponse(errors.New("input"))
	if c.lastLocalResponse != "received" {
		t.Fatal(c.lastLocalResponse)
	}
	c.noteLocalResponse(&opsFailure{outcome: "request_rejected"})
	if c.lastLocalResponse != "rejected" {
		t.Fatal(c.lastLocalResponse)
	}
}

func TestOpsSafeArgumentDiagnostics(t *testing.T) {
	for _, tc := range []struct{ arg, want string }{
		{"-limit bad-private-value nodes", "integer for -limit"},
		{"-timeout bad-private-value nodes", "duration for -timeout"},
		{"-limit -1 nodes", "nonnegative -limit"},
		{"node", "-node"},
		{"job", "-id"},
		{"local-resource", "-resource"},
		{"nonsense", "unknown operation"},
	} {
		var out, logs bytes.Buffer
		err := runOpsCommand(context.Background(), append([]string{"-socket", "/missing"}, strings.Fields(tc.arg)...), nil, &out, &logs)
		if err == nil || out.Len() != 0 || logs.Len() != 0 || !strings.Contains(diagnostic.Describe(err).Cause, tc.want) || strings.Contains(diagnostic.Describe(err).Cause, "bad-private-value") {
			t.Fatal(tc.arg, err, out.String(), logs.String())
		}
	}
}
