package deployment

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type countedStageChannel struct {
	ssh.Channel
	written *atomic.Int64
}

func (c countedStageChannel) Write(p []byte) (int, error) {
	n, err := c.Channel.Write(p)
	c.written.Add(int64(n))
	return n, err
}

func TestSSHStageTargetDigestAndSFTPFallback(t *testing.T) {
	if _, err := exec.LookPath("sha256sum"); err != nil {
		t.Skip("target shell checksum fixture requires sha256sum")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	root := t.TempDir()
	local := filepath.Join(root, "local")
	remoteParent := filepath.Join(root, "remote parent's space")
	if err := os.Mkdir(remoteParent, 0700); err != nil {
		t.Fatal(err)
	}
	remote := filepath.Join(remoteParent, "stage")
	payload := bytes.Repeat([]byte("selected release bytes"), 64000)
	source := filepath.Join(root, "source")
	plan := filepath.Join(root, "plan")
	file(t, source, payload)
	file(t, plan, []byte("{}"))
	sel := Selection{Component: "nodrix-agent", Version: "fixture", Members: []Member{
		member("nodrix", payload, true), member("plan's name.json", []byte("{}"), false),
	}}
	if _, err := Stage(ctx, local, sel, map[string]string{"nodrix": source, "plan's name.json": plan}); err != nil {
		t.Fatal(err)
	}
	selected := SSHStageSelection{Directory: remote, Selection: sel}
	commands := make(map[string]bool)
	for _, m := range sel.Members {
		commands["LC_ALL=C sha256sum < "+shellLiteral(filepath.Join(remote, m.Name))] = true
	}
	var sftpBytes, digestCalls atomic.Int64
	var behavior atomic.Int32
	f := startSSHFixtureWithSession(t, "fixture-password", nil, "", func(ch ssh.Channel, reqs <-chan *ssh.Request) {
		for req := range reqs {
			switch req.Type {
			case "subsystem":
				var data struct{ Name string }
				if ssh.Unmarshal(req.Payload, &data) != nil || data.Name != "sftp" {
					req.Reply(false, nil)
					continue
				}
				req.Reply(true, nil)
				server, err := sftp.NewServer(countedStageChannel{Channel: ch, written: &sftpBytes})
				if err == nil {
					defer server.Close()
					_ = server.Serve()
				}
				return
			case "exec":
				var data struct{ Command string }
				if ssh.Unmarshal(req.Payload, &data) != nil || !commands[data.Command] {
					req.Reply(false, nil)
					return
				}
				digestCalls.Add(1)
				if behavior.Load() == 1 {
					req.Reply(false, nil)
					return
				}
				req.Reply(true, nil)
				var status uint32
				switch behavior.Load() {
				case 2:
					_, _ = io.WriteString(ch, strings.Repeat("a", 1024)+"\n")
				case 3:
					status = 127
				default:
					// Real target-side shell and hash on the exact fixture
					// member, never run a staged executable.
					cmd := exec.CommandContext(ctx, "sh", "-c", data.Command)
					cmd.Stdout, cmd.Stderr = ch, io.Discard
					if err := cmd.Run(); err != nil {
						status = 1
					}
				}
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
				return
			default:
				req.Reply(false, nil)
			}
		}
	})
	auth, _ := SSHPassword("fixture-password")
	login, err := NewSSHLogin(f.peer, auth)
	if err != nil {
		t.Fatal(err)
	}
	access := SSHAccess{Target: login}
	if out, err := StageSSH(ctx, access, local, selected); err != nil || !out.Verified || out.Reused {
		t.Fatal(out, err)
	}
	checkReadback := func(label string, fallback bool, inspect func() error) {
		t.Helper()
		before, calls := sftpBytes.Load(), digestCalls.Load()
		if err := inspect(); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		read := sftpBytes.Load() - before
		if digestCalls.Load() <= calls {
			t.Fatal("did not attempt target-local digest")
		}
		if fallback && read < int64(len(payload)) || !fallback && read >= int64(len(payload))/10 {
			t.Fatalf("%s: unexpected SFTP server output %d bytes, artifact %d", label, read, len(payload))
		}
		t.Logf("%s: SFTP output %d bytes; artifact %d bytes", label, read, len(payload))
	}
	checkReadback("target digest", false, func() error {
		return InspectSSHStage(ctx, access, selected)
	})
	checkReadback("existing stage reuse", false, func() error {
		out, err := StageSSH(ctx, access, local, selected)
		if err == nil && (!out.Verified || !out.Reused) {
			t.Fatal("matching stage not reused", out)
		}
		return err
	})
	for i, label := range []string{"exec denied", "unsupported stdout", "checksum unavailable"} {
		behavior.Store(int32(i + 1))
		checkReadback(label, true, func() error { return InspectSSHStage(ctx, access, selected) })
	}
	behavior.Store(0)
	// Same-length tampering must be rejected by the digest path without
	// a full-byte retry, and by the compatibility path independently.
	target := filepath.Join(remote, "nodrix")
	if err := os.WriteFile(target, bytes.Repeat([]byte("x"), len(payload)), 0700); err != nil {
		t.Fatal(err)
	}
	before := sftpBytes.Load()
	if err := InspectSSHStage(ctx, access, selected); err == nil {
		t.Fatal("different digest accepted")
	}
	if sftpBytes.Load()-before >= int64(len(payload))/10 {
		t.Fatal("digest mismatch retried through full readback")
	}
	behavior.Store(1)
	if err := InspectSSHStage(ctx, access, selected); err == nil {
		t.Fatal("SFTP fallback accepted tampered artifact")
	}
	// Ownership/mode and inventory verification must not depend on
	// the checksum command being supported.
	if err := os.Chmod(target, 0755); err != nil {
		t.Fatal(err)
	}
	calls := digestCalls.Load()
	if err := InspectSSHStage(ctx, access, selected); err == nil || digestCalls.Load() != calls {
		t.Fatal("invalid member mode allowed target digest")
	}
}
