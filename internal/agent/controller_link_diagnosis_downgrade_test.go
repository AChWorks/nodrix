package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type fixtureControllerOptions struct {
	RequestBytes  int
	PathSchedules any
}

// Run the real selected Controller executable on the same isolated
// PostgreSQL fixture. Current Store reads observe the retained jobs; no
// current remote handler is used while the selected process is serving this
// node. All certificates and sockets belong exclusively to the test.
func startFixtureController(t *testing.T, ctx context.Context, dsn, binary, digest string, serverCert tls.Certificate, caDER []byte, options ...fixtureControllerOptions) (string, func()) {
	t.Helper()
	if !filepath.IsAbs(binary) || !protocol.ValidDigest(digest) {
		t.Fatal("explicit absolute legacy fixture executable and digest required")
	}
	raw, err := os.ReadFile(binary)
	if err != nil || protocol.Digest(raw) != digest {
		t.Fatal("legacy fixture artifact mismatch", err)
	}
	dir, err := os.MkdirTemp("", "nodrix-legacy-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	write := func(name string, b []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key, err := x509.MarshalPKCS8PrivateKey(serverCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath := write("server.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCert.Certificate[0]}))
	keyPath := write("server.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	caPath := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err = listener.Close(); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "controller.sock")
	configFields := map[string]any{"dsn": dsn, "epoch": "epoch-a", "socket": socket, "listen": address, "tls": map[string]string{"cert": certPath, "key": keyPath, "ca": caPath}, "local_owners": []int{os.Getuid()}, "request_bytes": 1048576, "request_timeout": "5s"}
	if len(options) != 0 {
		if options[0].RequestBytes > 0 {
			configFields["request_bytes"] = options[0].RequestBytes
		}
		if options[0].PathSchedules != nil {
			configFields["path_schedules"] = options[0].PathSchedules
		}
	}
	config, err := json.Marshal(configFields)
	if err != nil {
		t.Fatal(err)
	}
	path := write("controller.json", config)
	log, err := os.OpenFile(filepath.Join(dir, "controller.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	process := exec.Command(binary, "controller", "-config", path)
	process.Stdout, process.Stderr = log, log
	if err = process.Start(); err != nil {
		log.Close()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- process.Wait() }()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		_ = process.Process.Signal(os.Interrupt)
		select {
		case err := <-done:
			if err != nil {
				t.Error("legacy Controller exit", err)
			}
		case <-time.After(10 * time.Second):
			_ = process.Process.Kill()
			<-done
			t.Error("legacy Controller graceful stop timed out")
		}
		if err := log.Close(); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(stop)
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for {
		conn, err := net.DialTimeout("unix", socket, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		select {
		case <-deadline.C:
			t.Fatal("legacy Controller socket unavailable")
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Log("actual fixture Controller executable SHA256", digest)
	return "https://" + address, stop
}

func testNativeDiagnosisDowngrade(t *testing.T, ctx context.Context, s *controller.Store, currentURL, dsn, binary, digest string, pool *x509.CertPool, cert, serverCert tls.Certificate, caDER []byte) {
	t.Helper()
	a := &diagnosisEngine{fakeEngine: &fakeEngine{state: map[string]bool{}}}
	dir := t.TempDir()
	node := "diagnosis-downgrade"
	j, err := Open(ctx, filepath.Join(dir, "journal.db"), node, "epoch-a", engine.Registry{"stl": a})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	join := "fixture-only-diagnosis-downgrade"
	reg := protocol.NodeRegistration{Node: node, CertificateSHA256: protocol.Digest(cert.Certificate[0]), JoinSHA256: protocol.Digest([]byte(join)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	if err = s.Register(ctx, reg); err != nil {
		t.Fatal(err)
	}
	joinFile := filepath.Join(dir, "join")
	if err = os.WriteFile(joinFile, []byte(join), 0600); err != nil {
		t.Fatal(err)
	}
	syncer, err := NewSyncer(j, SyncConfig{URL: currentURL, JoinFile: joinFile, RequestTimeout: 5 * time.Second, PollInterval: time.Millisecond, EffectTimeout: 5 * time.Second, Parallelism: 2, TLS: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, Certificates: []tls.Certificate{cert}}})
	if err != nil {
		t.Fatal(err)
	}
	defer syncer.client.CloseIdleConnections()
	defer syncer.stopMeasurements()
	base := syncer.client.Transport.(*http.Transport)
	fault := &fixtureFaultTransport{base: base}
	syncer.client.Transport = fault
	cycle := func() {
		t.Helper()
		if err := syncer.scheduledCycle(ctx); err != nil {
			t.Fatal(err)
		}
	}
	job := func(id, state string) controller.Job {
		t.Helper()
		got, err := s.Job(ctx, id)
		if err != nil || got.State != state {
			t.Fatalf("job %s wanted %s: %+v %v", id, state, got, err)
		}
		return got
	}
	enqueue := func(id, action string, v protocol.Resource) protocol.Command {
		t.Helper()
		c := cmd(id, action, v, 0)
		c.Node = node
		if err := s.Enqueue(ctx, c, "fixture-owner"); err != nil {
			t.Fatal(err)
		}
		return job(id, "queued").Command
	}
	outbox := func() []Evidence {
		t.Helper()
		out, err := j.Outbox(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	authority := func(v protocol.Resource) map[string]any {
		t.Helper()
		out, err := s.Authority(ctx, node, v.Key())
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	v1 := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	v2 := link("22222222222222222222222222222222", "10.0.1.1/30", "10.0.1.2/30")
	v3 := link("33333333333333333333333333333333", "10.0.2.1/30", "10.0.2.2/30")
	if err = syncer.session(ctx); err != nil || !syncer.peerLinkDiagnosis {
		t.Fatal("current capability", err)
	}
	for k, v := range []protocol.Resource{v1, v2, v3} {
		id := []string{"rollback-setup-a", "rollback-setup-b", "rollback-setup-c"}[k]
		enqueue(id, "ensure", v)
		cycle()
		job(id, "verified")
	}
	before1, before2, before3 := authority(v1), authority(v2), authority(v3)
	// Complete the first acquisition after the dispatch cycle has flushed.
	// Its exact typed receipt is durable but not yet uploaded.
	a.started, a.resume = make(chan struct{}), make(chan struct{})
	first := enqueue("rollback-completed", "measure", v1)
	cycle()
	select {
	case <-a.started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	close(a.resume)
	syncer.measureWG.Wait()
	a.started = nil
	pending := outbox()
	if len(pending) != 1 || !pending[0].Receipt.Match(first) || pending[0].Receipt.LinkDiagnosis == nil || a.calls != 1 {
		t.Fatal("expected retained completed diagnosis", pending)
	}
	saved := pending[0]
	job(first.ID, "dispatched")
	second := enqueue("rollback-not-admitted", "measure", v2)
	inspect1 := enqueue("rollback-inspect-a", "inspect", v1)
	inspect2 := enqueue("rollback-inspect-b", "inspect", v2)
	unrelated := enqueue("rollback-independent", "inspect", v3)
	legacyURL, stopLegacy := startFixtureController(t, ctx, dsn, binary, digest, serverCert, caDER)
	defer stopLegacy()
	syncer.client.CloseIdleConnections()
	syncer.c.URL = legacyURL
	cycle()
	if syncer.peerLinkDiagnosis || !syncer.nativeDiagnosisCommandDeferred || !syncer.measurementReceiptDeferred {
		t.Fatal("actual legacy capability not recognized")
	}
	job(first.ID, "dispatched")
	job(second.ID, "dispatched")
	job(inspect1.ID, "queued")
	job(inspect2.ID, "queued")
	job(unrelated.ID, "verified")
	// Legacy selected the queued native commands ahead of same-resource
	// inspect, but other management succeeded. No new acquisition or false
	// acknowledgement; even a further poll preserves the exact bytes.
	cycle()
	syncer.measureWG.Wait()
	during := outbox()
	if len(during) != 1 || !bytes.Equal(during[0].raw, saved.raw) || during[0].Command.Fingerprint() != first.Fingerprint() || !during[0].Receipt.Equal(saved.Receipt) || a.calls != 1 {
		t.Fatal("legacy changed retained measurement", during, a.calls)
	}
	var n int
	if err = j.db.QueryRowContext(ctx, "SELECT count(*) FROM operations WHERE id=?", operationKey("remote", second.ID)).Scan(&n); err != nil || n != 0 {
		t.Fatal("unsupported command admitted", n, err)
	}
	if !reflect.DeepEqual(before1, authority(v1)) || !reflect.DeepEqual(before2, authority(v2)) || !reflect.DeepEqual(before3, authority(v3)) {
		t.Fatal("legacy altered authority/desired state")
	}
	// Local diagnostics remain independent of the Controller's advertised
	// wire capability. Preserve their typed evidence until recovery too.
	local := cmd("rollback-local-diagnosis", "measure", v3, 0)
	local.Node = node
	localReceipt, err := j.Execute(ctx, local, "local", nil)
	if err != nil || localReceipt.LinkDiagnosis == nil || localReceipt.State != "verified" || a.calls != 2 {
		t.Fatal("independent local diagnosis failed", localReceipt, err)
	}
	cycle()
	if retained := outbox(); len(retained) != 2 || !bytes.Equal(retained[0].raw, saved.raw) || !retained[1].Receipt.Equal(localReceipt) {
		t.Fatal("local/remote evidence not retained", retained)
	}
	syncer.client.CloseIdleConnections()
	stopLegacy()
	syncer.c.URL = currentURL
	// Compatible Controller commits the original receipt; inject a lost
	// reply only after actual mTLS success, then verify idempotent retry.
	fault.loseReceipt = true
	if err = syncer.scheduledCycle(ctx); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("expected lost compatible receipt ACK", err)
	}
	completed := job(first.ID, "verified")
	if completed.Receipt == nil || !completed.Receipt.Equal(saved.Receipt) {
		t.Fatal("first result altered", completed)
	}
	if retained := outbox(); len(retained) != 2 || !bytes.Equal(retained[0].raw, saved.raw) {
		t.Fatal("lost ACK erased result", retained)
	}
	cycle()
	syncer.measureWG.Wait()
	cycle()
	syncer.measureWG.Wait()
	cycle()
	job(inspect1.ID, "verified")
	job(inspect2.ID, "verified")
	later := job(second.ID, "verified")
	if later.Receipt == nil || later.Receipt.LinkDiagnosis == nil || !later.Receipt.Match(second) || a.calls != 3 {
		t.Fatal("new acquisition or repeated completed acquisition", later, a.calls)
	}
	if !job(first.ID, "verified").Receipt.Equal(saved.Receipt) || len(outbox()) != 0 || !syncer.peerLinkDiagnosis || syncer.nativeDiagnosisCommandDeferred || syncer.measurementReceiptDeferred {
		t.Fatal("compatible recovery not reconciled")
	}
	if !reflect.DeepEqual(before1, authority(v1)) || !reflect.DeepEqual(before2, authority(v2)) || !reflect.DeepEqual(before3, authority(v3)) {
		t.Fatal("recovery altered authority/desired state")
	}
	t.Log("NATIVE_DIAGNOSIS_ACTUAL_LEGACY_ROLLBACK_PASS pending and dispatched exact operation retention, legacy same-resource queue boundary, independent local/remote progress, compatible recovery and lost ACK replay without repeated acquisition")
}
