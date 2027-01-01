package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestOperatorMenusCoverOnlyExistingRoutes(t *testing.T) {
	for _, role := range []string{"controller", "agent"} {
		seen := map[string]bool{}
		actions := map[string]bool{"guided-resource": true, "guided-instance": true}
		if role == "controller" {
			actions["guided-connection"] = true
			actions["guided-connection-detail"] = true
			actions["guided-connection-correction"] = true
			actions["guided-registration"] = true
			actions["guided-access"] = true
			actions["guided-path"] = true
			actions["guided-probe"] = true
		} else {
			actions["guided-wireguard"] = true
		}
		for _, a := range consoleActions(role) {
			actions[a.action] = true
			if a.en == "" || a.fa == "" {
				t.Fatal("missing localization", a.action)
			}
			o := opsOptions{node: "fixture", id: "fixture", filters: url.Values{"node": {"fixture"}, "resource": {"address:fixture"}, "key": {"address:fixture"}, "address": {"192.0.2.1"}}}
			for _, field := range a.fields {
				if strings.Contains(opsCommands[a.action].path, "{"+field.key+"}") {
					continue
				}
				if !slices.ContainsFunc(opsQueryFields(a.action), func(k string) bool { return opsFilterFlag(a.action, k) == field.key }) {
					t.Errorf("%s: unused terminal flag %s", a.action, field.key)
				}
			}
			if _, _, err := o.request(a.action); err != nil {
				t.Fatal(a.action, err)
			}
		}
		for _, g := range consoleGroups(role) {
			if g.en == "" || g.fa == "" {
				t.Fatal("missing group localization")
			}
			for _, a := range g.actions {
				if seen[a] || !actions[a] {
					t.Fatal("duplicate or unimplemented menu action", role, a)
				}
				seen[a] = true
			}
		}
		for a := range actions {
			if !seen[a] {
				t.Fatal("missing menu action", role, a)
			}
		}
	}
}

func TestOperatorRoleLanguagePlainMenu(t *testing.T) {
	var out bytes.Buffer
	input := "invalid\n3\n1\n0\n0\n6\nfa\n3\n2\n0\n0\n0\n"
	err := runOperatorConsole(context.Background(), []string{"-role", "agent", "-socket", "/fixture/agent.sock", "-plain"}, strings.NewReader(input), &out, true, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Unknown selection", "Local status and resources", "Local capabilities / status", "عملیات و مانیتورینگ", "عملیات راهنمای منابع"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q: %s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "\x1b") || strings.Contains(out.String(), "Register prepared node identity") {
		t.Fatal("wrong role or ANSI in plain mode")
	}
}

func TestOperatorInvalidLanguageFeedbackFullScreen(t *testing.T) {
	t.Setenv("TERM", "xterm")
	var out bytes.Buffer
	if err := runOperatorConsole(context.Background(), []string{"-role", "agent"}, strings.NewReader("6\ninvalid\nfa\n0\n"), &out, true, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Unknown language. Choose en or fa.") || strings.Count(out.String(), "Language: en / fa") != 2 || !strings.Contains(out.String(), "زبان") {
		t.Fatalf("invalid language feedback was not retained: %s", out.String())
	}
}

func operatorTestSocket(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "api.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	t.Cleanup(func() {
		srv.Close()
		if e := <-done; !errors.Is(e, http.ErrServerClosed) {
			t.Error(e)
		}
	})
	return sock
}

func TestOperatorGuidedResourcePreviewExactSubmission(t *testing.T) {
	ctx := context.Background()
	var previews, submissions atomic.Int64
	var prepared []byte
	sock := operatorTestSocket(t, func(w http.ResponseWriter, r *http.Request) {
		raw, e := io.ReadAll(r.Body)
		if e != nil {
			t.Error(e)
			w.WriteHeader(500)
			return
		}
		switch r.URL.Path {
		case "/v1/operations/preview":
			previews.Add(1)
			var c protocol.Command
			if e = json.Unmarshal(raw, &c); e != nil || c.Node != "fixture-node" || c.Resource.Address == nil || c.Resource.Address.IP != "192.0.2.9" || c.Resource.Instance != "selected-address" {
				t.Errorf("unexpected guided draft %+v %v", c, e)
				w.WriteHeader(400)
				return
			}
			c.Epoch, c.Actor, c.Version = "fixture-epoch", "local-uid:1000", c.WireVersion()
			prepared, e = json.Marshal(c)
			if e != nil {
				t.Error(e)
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write(prepared)
		case "/v1/operations/submit":
			submissions.Add(1)
			if !bytes.Equal(raw, prepared) {
				t.Errorf("submission differs from exact prepared response")
			}
			w.WriteHeader(202)
			w.Write([]byte(`{"id":"fixture-admission"}`))
		default:
			t.Error("unexpected endpoint", r.URL.Path)
			w.WriteHeader(404)
		}
	})
	for _, confirm := range []string{"no", "yes"} {
		dir := filepath.Join(t.TempDir(), "prepared")
		var out bytes.Buffer
		c := operatorConsole{ctx: ctx, in: bufio.NewReader(strings.NewReader("address\nensure\nfixture-node\nselected-address\n192.0.2.9\n" + dir + "\n" + confirm + "\n")), out: &out, lang: "fa", role: "controller", socket: sock}
		err := c.guidedResource()
		if confirm == "no" && !errors.Is(err, errConsoleBack) || confirm == "yes" && err != nil {
			t.Fatal(confirm, err, out.String())
		}
		saved, e := os.ReadFile(filepath.Join(dir, "command.json"))
		if e != nil || !bytes.Equal(saved, prepared) {
			t.Fatal("exact private prepared command lost", e)
		}
		info, e := os.Stat(filepath.Join(dir, "command.json"))
		if e != nil || info.Mode().Perm() != 0600 {
			t.Fatal("wrong saved permissions", e)
		}
	}
	if previews.Load() != 2 || submissions.Load() != 1 {
		t.Fatal("preview/confirm counts", previews.Load(), submissions.Load())
	}
}

func TestOperatorGuidedInstanceExactWriterSelection(t *testing.T) {
	writer := protocol.Digest([]byte("selected-writer"))
	v := protocol.Resource{Engine: "backhaul", Instance: "fixture", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: "127.0.0.1:19001", Credential: "fixture"}}
	inspection := protocol.Command{Version: protocol.CommandInstanceLifecycleVersion, ID: "fixture-read", Node: "fixture-node", Epoch: "fixture-epoch", WriterGeneration: writer, Fence: 2, Actor: "fixture-owner", Resource: v, Action: "inspect", InstanceLifecycle: &protocol.InstanceLifecycleSelection{}}
	r := protocol.NewReceipt(inspection, "verified", "synthetic exact native instance")
	r.Observed = "present"
	r.DesiredLifecycle = protocol.InstanceActive
	r.NativeLifecycle = protocol.InstanceActive
	r.LifecycleRevision = protocol.Digest([]byte("owned"))
	r.NativeInstanceIdentity = protocol.Digest([]byte("identity"))
	r.NativeInstanceRevision = protocol.Digest([]byte("revision"))
	var selected, previews, submissions atomic.Int64
	var prepared []byte
	sock := operatorTestSocket(t, func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/v1/authority":
			json.NewEncoder(w).Encode(map[string]any{"node": inspection.Node, "resource": v.Key(), "fence": inspection.Fence, "epoch": inspection.Epoch, "writer_generation": writer, "central_desired": map[string]any{"spec": v, "operation_id": "fixture-create"}})
		case "/v1/resources/inspect":
			var sel controller.InspectSelection
			if err := json.NewDecoder(req.Body).Decode(&sel); err != nil || !sel.Lifecycle || sel.Node != inspection.Node || sel.Resource != v.Key() || sel.Epoch != inspection.Epoch || sel.WriterGeneration != writer || sel.Fence != inspection.Fence || sel.OperationID != "fixture-create" {
				t.Error("incorrect exact inspection selection", sel, err)
				w.WriteHeader(400)
				return
			}
			selected.Add(1)
			w.WriteHeader(202)
			json.NewEncoder(w).Encode(map[string]string{"id": sel.ID})
		case "/v1/jobs/fixture-read":
			json.NewEncoder(w).Encode(controller.Job{Command: inspection, State: "verified", Receipt: &r})
		case "/v1/operations/preview":
			var c protocol.Command
			if err := json.NewDecoder(req.Body).Decode(&c); err != nil || c.Action != "stop" || c.WriterGeneration != writer || c.Fence != 2 || c.InstanceLifecycle == nil || c.InstanceLifecycle.NativeRevision != r.NativeInstanceRevision {
				t.Error("incorrect lifecycle preview", c, err)
				w.WriteHeader(400)
				return
			}
			n := previews.Add(1)
			c.Actor = "local-uid:1000"
			if n == 3 {
				c.WriterGeneration = protocol.Digest([]byte("changed-writer"))
			}
			prepared, _ = json.Marshal(c)
			w.Write(prepared)
		case "/v1/operations/submit":
			raw, err := io.ReadAll(req.Body)
			if err != nil || !bytes.Equal(raw, prepared) {
				t.Error("not exact prepared bytes", err)
				w.WriteHeader(400)
				return
			}
			submissions.Add(1)
			w.WriteHeader(202)
			w.Write([]byte("{\"id\":\"admitted\"}"))
		default:
			t.Error("unexpected route", req.URL.Path)
			w.WriteHeader(404)
		}
	})
	run := func(lang, input string) error {
		var out bytes.Buffer
		c := operatorConsole{ctx: context.Background(), in: bufio.NewReader(strings.NewReader(input)), out: &out, lang: lang, role: "controller", socket: sock}
		return c.guidedInstance()
	}
	if err := run("en", "inspect\nfixture-node\nbackhaul:fixture\ncentral\nyes\n"); err != nil || selected.Load() != 1 {
		t.Fatal("guided inspect", err, selected.Load())
	}
	if err := run("fa", "action\nfixture-read\nstop\n\nno\n"); !errors.Is(err, errConsoleBack) {
		t.Fatal("guided cancel", err)
	}
	if err := run("en", "action\nfixture-read\nstop\n\nyes\n"); err != nil {
		t.Fatal("guided submit", err)
	}
	if err := run("en", "action\nfixture-read\nstop\n"); err == nil {
		t.Fatal("changed writer preview accepted")
	}
	if previews.Load() != 3 || submissions.Load() != 1 {
		t.Fatal("unexpected preview/submit count", previews.Load(), submissions.Load())
	}
}

func TestOperatorInstallRetainsWorkerWithoutScheduling(t *testing.T) {
	f := newInstallFixture(t)
	plan := filepath.Join(f.dir, "operator-plan.json")
	p := f.input
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	f.write(plan, raw, 0600)
	for _, confirm := range []string{"no", "yes"} {
		var out bytes.Buffer
		c := operatorConsole{ctx: context.Background(), in: bufio.NewReader(strings.NewReader(plan + "\n" + confirm + "\n")), out: &out, lang: "en"}
		err = c.installPlan()
		if confirm == "no" {
			if !errors.Is(err, errConsoleBack) {
				t.Fatal(err, out.String())
			}
			f.absent(p.Store, f.fragment, f.reloadLog)
			continue
		}
		if err != nil || !strings.Contains(out.String(), "not_submitted") || !strings.Contains(out.String(), "Prepared, not activated") {
			t.Fatal(err, out.String())
		}
	}
	// The native fixture rejects all service effects. Read the actual
	// retained worker intent and prove cancellation does not schedule.
	var out bytes.Buffer
	c := operatorConsole{ctx: context.Background(), in: bufio.NewReader(strings.NewReader(p.Store + "\n" + p.Activation.Operation + "\nno\n")), out: &out, lang: "en"}
	if err = c.worker("schedule"); !errors.Is(err, errConsoleBack) || !strings.Contains(out.String(), "plan_retained") {
		t.Fatal(err, out.String())
	}
	f.absent(filepath.Join(f.dir, "journal"), filepath.Join(f.dir, "agent.sock"))
}

func TestOperatorNativePlanReadOnceAndCanceledMutation(t *testing.T) {
	var out bytes.Buffer
	path := filepath.Join(t.TempDir(), "missing")
	c := operatorConsole{ctx: context.Background(), in: bufio.NewReader(strings.NewReader(path + "\n")), out: &out, lang: "en"}
	if err := c.nativeLifecycle(installMenuAction{action: "unit-remove", effect: true}); err == nil {
		t.Fatal("accepted missing plan")
	}
}

func TestOperatorSelectedAgentIdentity(t *testing.T) {
	var submissions atomic.Int64
	sock := operatorTestSocket(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/operations/selected" || r.Method != http.MethodPost {
			t.Error("unexpected route", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		var cmd protocol.Command
		if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil || cmd.Node != "fixture-node" || cmd.Epoch != "fixture-epoch" || cmd.Resource.Instance != "address-1" || cmd.Resource.Address == nil || cmd.Resource.Address.IP != "192.0.2.10" {
			t.Errorf("wrong exact selection: %+v %v", cmd, err)
			w.WriteHeader(400)
			return
		}
		submissions.Add(1)
		w.WriteHeader(200)
		w.Write([]byte(`{"id":"fixture-receipt"}`))
	})
	for _, confirmation := range []string{"خیر", "بله"} {
		var out bytes.Buffer
		c := operatorConsole{ctx: context.Background(), in: bufio.NewReader(strings.NewReader("address\nensure\naddress-1\n192.0.2.10\nfixture-node\nfixture-epoch\n" + confirmation + "\n")), out: &out, lang: "fa", role: "agent", socket: sock}
		err := c.guidedResource()
		if confirmation == "خیر" && !errors.Is(err, errConsoleBack) || confirmation == "بله" && err != nil {
			t.Fatal(confirmation, err, out.String())
		}
	}
	if submissions.Load() != 1 {
		t.Fatal("expected one confirmed submission", submissions.Load())
	}
}

func TestOperatorBlockedPromptCancellation(t *testing.T) {
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runOperatorConsole(ctx, []string{"-plain"}, r, io.Discard, false, false) }()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("console did not exit canceled prompt")
	}
}

func TestOperatorConsentRequiresCompleteLine(t *testing.T) {
	for _, input := range []string{"yes", "بله", "YES", "yes\r", "invalid\nyes"} {
		c := operatorConsole{ctx: t.Context(), in: bufio.NewReader(strings.NewReader(input)), out: io.Discard}
		if err := c.confirm("apply", "اجرا"); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("incomplete confirmation %q: %v", input, err)
		}
	}
	for _, input := range []string{"yes\n", "بله\r\n", "invalid\nyes\n"} {
		c := operatorConsole{ctx: t.Context(), in: bufio.NewReader(strings.NewReader(input)), out: io.Discard}
		if err := c.confirm("apply", "اجرا"); err != nil {
			t.Errorf("complete %q: %v", input, err)
		}
	}
	for _, input := range []string{"2\n/archive\n/controller\n/plan\nyes", "6\n/plan\n/controller\nyes\nبله"} {
		var out bytes.Buffer
		c := operatorConsole{ctx: t.Context(), in: bufio.NewReader(strings.NewReader(input)), out: &out}
		err := c.recoveryMenu()
		if strings.Contains(out.String(), "read_config") || !strings.Contains(out.String(), "incomplete_io") && !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("incomplete recovery %v %s", err, out.String())
		}
	}
}
