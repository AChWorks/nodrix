package engine

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// A crash of the process that owns a foreground receiver must release its
// listener without requiring an Agent with a new PID to kill arbitrary
// processes. Use only a private loopback fixture and an opt-in native tool.
func TestNativePathReceiverParentDeath(t *testing.T) {
	if os.Getenv("NODRIX_TEST_NATIVE_PATH") != "1" {
		t.Skip("native iperf3 fixture not selected")
	}
	if port := os.Getenv("NODRIX_PATH_CRASH_PORT"); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			t.Fatal(err)
		}
		d := protocol.PathDirection{Direction: "a_to_b", Sender: protocol.PathEndpoint{Node: "sender", Address: "127.0.0.2"}, Receiver: protocol.PathEndpoint{Node: "receiver", Address: "127.0.0.1"}, Port: uint16(n), Protocol: "tcp", DurationSeconds: 1, Streams: 1}
		run := protocol.PathRun{ID: "crash-run", PlanID: "fixture", Revision: 1, WindowSeconds: 30, Directions: []protocol.PathDirection{d}}
		task := protocol.PathTask{RunID: run.ID, RunSHA256: run.Fingerprint(), PlanID: run.PlanID, Revision: run.Revision, WindowSeconds: run.WindowSeconds, Direction: d, Role: "receiver"}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		a := (PathRunner{}).Run(ctx, task, "", func(process string) {
			if !protocol.ValidDigest(process) {
				t.Fatal("invalid ready process")
			}
			if err := os.WriteFile(os.Getenv("NODRIX_PATH_CRASH_READY"), []byte(process), 0600); err != nil {
				t.Fatal(err)
			}
		})
		t.Fatalf("receiver fixture ended before parent crash: %s / %s", a.Outcome, a.Reason)
	}
	if _, err := exec.LookPath("iperf3"); err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath("ss"); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	ready := filepath.Join(t.TempDir(), "ready")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNativePathReceiverParentDeath$")
	child.Env = append(os.Environ(), "NODRIX_PATH_CRASH_PORT="+strconv.Itoa(port), "NODRIX_PATH_CRASH_READY="+ready)
	child.Stderr = os.Stderr
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			child.Process.Kill()
			child.Wait()
		}
	}()
	for {
		if b, e := os.ReadFile(ready); e == nil && protocol.ValidDigest(string(b)) {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("owned listener readiness not observed")
		case <-time.After(20 * time.Millisecond):
		}
	}
	if err = child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err = child.Wait(); err == nil {
		t.Fatal("fixture process was not interrupted")
	}
	waited = true
	deadline := time.Now().Add(4 * time.Second)
	for {
		l, err = net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			l.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("receiver listener survived parent death", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Log("NATIVE_PATH_PARENT_DEATH_PASS exact owned one-off receiver listener released after parent SIGKILL")
}
