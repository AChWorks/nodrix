package engine_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Run one role on an explicitly selected private lab node. The test
// owns only its foreground workload and its new local evidence files.
// Use the same immutable PathRun and epoch for each endpoint.
func TestNativePathLabRole(t *testing.T) {
	dir := os.Getenv("NODRIX_TEST_PATH_ROLE_DIR")
	if dir == "" {
		t.Skip("select explicit native path lab role")
	}
	var c struct {
		Command         protocol.Command
		ReceiverProcess string
	}
	raw, err := os.ReadFile(filepath.Join(dir, "command.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if c.Command.Validate() != nil || c.Command.Path == nil {
		t.Fatal("invalid exact role command")
	}
	write := func(name string, b []byte) {
		t.Helper()
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.Write(b)
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(c.Command.Path.WindowSeconds)*time.Second)
	defer cancel()
	a := (engine.PathRunner{}).Run(ctx, *c.Command.Path, c.ReceiverProcess, func(token string) {
		if token != "" {
			write("ready", []byte(token))
		}
	})
	raw, err = json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	write("attempt.json", raw)
	if _, err = evidence.DecodePathReport(*c.Command.Path, c.Command.Epoch, a); err != nil {
		t.Fatalf("%s / %s: %v", a.Outcome, a.Reason, err)
	}
	t.Logf("NATIVE_PATH_LAB_ROLE_PASS role=%s direction=%s process=%s report=%s cleanup=%s", c.Command.Path.Role, c.Command.Path.Direction.Direction, a.Process, a.ReportSHA256, a.Cleanup)
}

// The collector must copy the exact files independently from each
// verified lab node. This test validates correlation; it does not
// authenticate the collection route or prove the installed Controller.
func TestNativePathLabCorrelation(t *testing.T) {
	dir := os.Getenv("NODRIX_TEST_PATH_CORRELATION_DIR")
	if dir == "" {
		t.Skip("select explicit paired native lab reports")
	}
	read := func(role string) (protocol.Command, protocol.PathAttempt) {
		t.Helper()
		var c struct{ Command protocol.Command }
		var a protocol.PathAttempt
		for name, dst := range map[string]any{"command.json": &c, "attempt.json": &a} {
			raw, err := os.ReadFile(filepath.Join(dir, role, name))
			if err != nil {
				t.Fatal(err)
			}
			if err = json.Unmarshal(raw, dst); err != nil {
				t.Fatal(err)
			}
		}
		return c.Command, a
	}
	s, sa := read("sender")
	r, ra := read("receiver")
	m, err := evidence.CorrelatePathReports(s, r, sa, ra)
	if err != nil {
		t.Fatal(err)
	}
	if m.Bytes == 0 {
		t.Fatal("no actual receiver bytes")
	}
	t.Logf("NATIVE_PATH_LAB_CORRELATION_PASS direction=%s bytes=%d goodput=%f digest=%s", m.Direction, m.Bytes, m.GoodputBPS, m.ReportSHA256)
}
