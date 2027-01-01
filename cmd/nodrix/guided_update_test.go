package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

func testUpdateSnapshot() updateSnapshot {
	return updateSnapshot{Version: "v1.0.0-dev.1", Current: artifact.Identity{Bytes: 8, SHA256: strings.Repeat("1", 64)}, Catalog: updateCatalog{
		updatePreference: updatePreference{"github", "preview", true}, Checked: time.Now().UTC(),
		Release: deployment.UpdateRelease{Channel: "preview", Compatible: true, Generation: deployment.UpdateGeneration(), Release: deployment.ReleaseExecutable{Component: "nodrix", Version: "v1.0.0-dev.2", OS: "linux", Arch: "amd64", Identity: artifact.Identity{Bytes: 10, SHA256: strings.Repeat("a", 64)}}}}}
}

func TestGuidedUpdateCLIConfirmation(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		input string
		apply int
	}{
		{[]string{"-check"}, "yes\n", 0}, {nil, "\n", 0}, {nil, "yes", 0}, {nil, "y\n", 1}, {[]string{"-lang", "fa"}, "بله\n", 1},
	} {
		s := testUpdateSnapshot()
		applied := 0
		var out bytes.Buffer
		err := guidedCLI(t.Context(), tc.args, strings.NewReader(tc.input), &out, func(_ context.Context, q updateCall) (updateSnapshot, error) {
			switch q.Action {
			case "apply":
				if !strings.Contains(out.String(), q.Choice.Operation) || !strings.Contains(out.String(), guidedControllerBackupDir) || !s.Catalog.matches(q.Choice) {
					t.Fatal("missing review or stale selection")
				}
				applied++
				s.History = []updateReceipt{{updateChoice: q.Choice, State: "verified"}}
			case "check", "status":
			default:
				t.Fatal(q.Action)
			}
			return s, nil
		})
		if err != nil || applied != tc.apply {
			t.Fatalf("%v %v %d %s", tc, err, applied, out.String())
		}
	}
}

func TestGuidedUpdateDurableReconciliation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates")
	d, e := openUpdateDirectory(path)
	if e != nil {
		t.Fatal(e)
	}
	s := testUpdateSnapshot()
	q := s.Catalog.choice(s.Current)
	if e = d.write("catalog.json", s.Catalog); e != nil {
		t.Fatal(e)
	}
	if e = d.write("controller.json", []updateReceipt{{updateChoice: q, State: "reconnecting"}}); e != nil {
		t.Fatal(e)
	}
	run := func(c updateCall) updateSnapshot {
		var got updateSnapshot
		if e := d.handle(t.Context(), c, func(v updateSnapshot) { got = v }); e != nil {
			t.Fatal(e)
		}
		return got
	}
	lock, e := d.lock()
	if e != nil {
		t.Fatal(e)
	}
	if got := run(updateCall{Action: "status"}); got.History[0].State != "reconnecting" || got.Catalog.Source != "github" {
		t.Fatal(got)
	}
	if got := run(updateCall{Action: "apply", Choice: q}); got.Error != "busy" {
		t.Fatal(got)
	}
	lock.Close()
	if got := run(updateCall{Action: "status"}); got.History[0].State != "recovery_required" {
		t.Fatal(got)
	}
	if got := run(updateCall{Action: "apply", Choice: q}); got.Error != "" || len(got.History) != 1 {
		t.Fatal(got)
	}
	q.Target.Version = "v1.0.0-dev.9"
	if got := run(updateCall{Action: "apply", Choice: q}); got.Error != "stale_selection" {
		t.Fatal(got)
	}
	q.Operation = "controller-" + diagnostic.NewRequestID()
	if got := run(updateCall{Action: "apply", Choice: q}); got.Error != "busy" {
		t.Fatal(got)
	}
	// An offline profile checks metadata without installing or accepting a
	// request for a client-chosen path. A failed check cannot admit a target.
	if e = d.write("sources.json", updateProfiles{"private": {Kind: deployment.LocalSource, Locator: path}}); e != nil {
		t.Fatal(e)
	}
	got := run(updateCall{Action: "preferences", Preference: updatePreference{"private", "preview", true}})
	if got.Catalog.Auto || got.Catalog.Failure != "source_unavailable" || got.Catalog.matches(q) {
		t.Fatal(got)
	}
	raw, _ := json.Marshal(got)
	if bytes.Contains(raw, []byte(path)) {
		t.Fatal("exposed local source")
	}
	if got := run(updateCall{Action: "preferences", Preference: updatePreference{path, "preview", true}}); got.Error != "source_profile" {
		t.Fatal(got)
	}
	if auto := run(updateCall{Action: "auto"}); !auto.Catalog.Checked.Equal(got.Catalog.Checked) {
		t.Fatal(auto)
	}
	if _, err := os.Stat(filepath.Join(path, "versions")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a check installed files")
	}
}
func TestGuidedUpdateUnitNoReplacement(t *testing.T) {
	dir := t.TempDir()
	for range 2 {
		if err := ensureUpdateUnit(dir, "test.socket", updateSocketUnit); err != nil {
			t.Fatal(err)
		}
	}
	if err := ensureUpdateUnit(dir, "test.socket", "unexpected"); err == nil {
		t.Fatal("replaced a different unit")
	}
	if err := os.Symlink(filepath.Join(dir, "test.socket"), filepath.Join(dir, "foreign")); err != nil {
		t.Fatal(err)
	}
	if err := ensureUpdateUnit(dir, "foreign", updateSocketUnit); err == nil {
		t.Fatal("adopted foreign link")
	}
}
