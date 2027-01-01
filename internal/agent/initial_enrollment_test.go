package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestInitialWriterEnrollment(t *testing.T) {
	const secret = "synthetic-enrollment-secret-test-only"
	ctx := context.Background()
	for _, tc := range []string{"fresh", "interrupted", "ordinary", "unmarked", "changed", "local-work", "prior-work", "wrong-key", "wrong-node", "denied", "bound"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "agent.db")
			file := filepath.Join(dir, "join")
			must := func(e error) {
				t.Helper()
				if e != nil {
					t.Fatal(e)
				}
			}
			must(os.WriteFile(file, []byte(secret), 0600))
			if tc == "unmarked" || tc == "bound" {
				old, e := Open(ctx, path, "node-a", "epoch-a", nil)
				must(e)
				old.Close()
				if tc == "bound" {
					_, e = BindWriterGeneration(ctx, path, "node-a", "epoch-a", "", protocol.Digest([]byte("other")))
					must(e)
				}
			}
			reopen := func() *Journal {
				j, e := OpenForEnrollment(ctx, path, "node-a", "epoch-a", nil, file)
				must(e)
				return j
			}
			j := reopen()
			if tc == "interrupted" {
				j.Close()
				j = reopen()
			}
			defer func() { j.Close() }()
			if tc == "changed" {
				must(os.WriteFile(file, []byte(secret+"-changed"), 0600))
			}
			var commits atomic.Int32
			var key string
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/join" || tc == "denied" {
					w.WriteHeader(403)
					return
				}
				var q protocol.Join
				if json.NewDecoder(r.Body).Decode(&q) != nil {
					w.WriteHeader(400)
					return
				}
				v := protocol.JoinResult{Node: q.Node, Epoch: q.Epoch, Version: protocol.Version}
				// Reply with the server leaf key, not a client identity.
				if tc == "ordinary" || q.WriterGeneration == key {
					commits.Add(1)
					v.WriterGeneration = q.WriterGeneration
				} else {
					v.InitialWriter = key
					if tc == "wrong-key" {
						v.InitialWriter = protocol.Digest([]byte("wrong"))
					}
					if tc == "wrong-node" {
						v.Node = "other"
					}
				}
				json.NewEncoder(w).Encode(v)
			}))
			defer server.Close()
			key = protocol.WriterKey(server.Certificate())
			pool := x509.NewCertPool()
			pool.AddCert(server.Certificate())
			drained := false
			connect := func() *Syncer {
				s, e := NewSyncer(j, SyncConfig{URL: server.URL, JoinFile: file, DrainForInitialWriter: func() { drained = true }, TLS: &tls.Config{RootCAs: pool}, RequestTimeout: time.Second, PollInterval: time.Second, EffectTimeout: time.Second, Parallelism: 1})
				must(e)
				t.Cleanup(s.closeManagementClients)
				return s
			}
			s := connect()
			if tc == "prior-work" {
				_, e := j.db.Exec("INSERT INTO resources(key) VALUES('earlier')")
				must(e)
			}
			_, err := s.managementSession(ctx)
			switch tc {
			case "prior-work":
				if drained || !errors.Is(err, ErrInitialWork) {
					t.Fatal("local work interrupted", err)
				}
				must(j.db.Ping())
			case "ordinary":
				must(err)
				j.Close()
				j = reopen()
				if j.initialJoin != "" || drained || j.writerGeneration != "" || commits.Load() != 1 {
					t.Fatal("ordinary enrollment changed")
				}
			case "fresh", "interrupted", "local-work":
				if !drained || !errors.Is(err, context.Canceled) || commits.Load() != 0 {
					t.Fatal("selection consumed registration or skipped drain", err)
				}
				if tc == "local-work" {
					_, e := j.db.Exec("INSERT INTO resources(key) VALUES('example')")
					must(e)
					if selected, e := s.CompleteInitialWriter(ctx); !errors.Is(e, ErrInitialWork) || selected {
						t.Fatal("bound after local work")
					}
					j.Close()
					j = reopen()
					if j.initialJoin != "" || j.writerGeneration != "" {
						t.Fatal("existing work lost on reopen")
					}
					var key string
					must(j.db.QueryRow("SELECT key FROM resources").Scan(&key))
					if key != "example" {
						t.Fatal("local state changed")
					}
					return
				}
				selected, e := s.CompleteInitialWriter(ctx)
				must(e)
				if !selected {
					t.Fatal("no binding")
				}
				j.Close()
				j = reopen()
				if j.initialJoin != "" || j.writerGeneration != protocol.WriterKey(server.Certificate()) {
					t.Fatal("selection did not survive restart")
				}
				_, e = connect().managementSession(ctx)
				must(e)
				if commits.Load() != 1 {
					t.Fatal("missing pinned join")
				}
			default:
				if err == nil || drained || commits.Load() != 0 {
					t.Fatal("unauthorized writer selection", err)
				}
			}
		})
	}
}
