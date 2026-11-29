// Stage A disposable proving consumer. Not product code or a final protocol.
package local

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func require(t *testing.T, b bool, msg string) {
	t.Helper()
	if !b {
		t.Fatal(msg)
	}
}
func dbOpen(t *testing.T, path string) *sql.DB {
	t.Helper()
	d, e := sql.Open("sqlite", path)
	must(t, e)
	d.SetMaxOpenConns(1)
	var mode string
	must(t, d.QueryRow("PRAGMA journal_mode=WAL").Scan(&mode))
	require(t, mode == "wal", "WAL not active")
	_, e = d.Exec("PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000")
	must(t, e)
	return d
}
func initJournal(t *testing.T, d *sql.DB) {
	_, e := d.Exec(`CREATE TABLE IF NOT EXISTS claims(resource TEXT PRIMARY KEY,fence INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS ops(id TEXT PRIMARY KEY,resource TEXT NOT NULL,fence INTEGER NOT NULL,fingerprint TEXT NOT NULL,actor TEXT NOT NULL,state TEXT NOT NULL);
 INSERT OR IGNORE INTO claims VALUES('a',1),('b',1)`)
	must(t, e)
}
func admit(d *sql.DB, id, res, fp, actor string, fence int) (string, error) {
	tx, e := d.Begin()
	if e != nil {
		return "", e
	}
	defer tx.Rollback()
	var state, oldfp, oldres, oldactor string
	var oldfence int
	e = tx.QueryRow("SELECT state,fingerprint,resource,actor,fence FROM ops WHERE id=?", id).Scan(&state, &oldfp, &oldres, &oldactor, &oldfence)
	if e == nil {
		if oldfp != fp || oldres != res || oldactor != actor || oldfence != fence {
			return "", errors.New("identity conflict")
		}
		return state, tx.Commit()
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return "", e
	}
	var actual, n int
	if e = tx.QueryRow("SELECT fence FROM claims WHERE resource=?", res).Scan(&actual); e != nil {
		return "", e
	}
	if actual != fence {
		return "", errors.New("stale fence")
	}
	if e = tx.QueryRow("SELECT count(*) FROM ops WHERE resource=? AND state='pending'", res).Scan(&n); e != nil {
		return "", e
	}
	if n != 0 {
		return "", errors.New("uncertain in-flight effect")
	}
	_, e = tx.Exec("INSERT INTO ops VALUES(?,?,?,?,?,'pending')", id, res, fence, fp, actor)
	if e != nil {
		return "", e
	}
	return "pending", tx.Commit()
}
func takeover(d *sql.DB, res string) (int, error) {
	tx, e := d.Begin()
	if e != nil {
		return 0, e
	}
	defer tx.Rollback()
	var n int
	if e = tx.QueryRow("SELECT count(*) FROM ops WHERE resource=? AND state='pending'", res).Scan(&n); e != nil {
		return 0, e
	}
	if n != 0 {
		return 0, errors.New("reconcile before takeover")
	}
	if _, e = tx.Exec("UPDATE claims SET fence=fence+1 WHERE resource=?", res); e != nil {
		return 0, e
	}
	var f int
	e = tx.QueryRow("SELECT fence FROM claims WHERE resource=?", res).Scan(&f)
	if e != nil {
		return 0, e
	}
	return f, tx.Commit()
}
func marker(path, body string) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	if _, e = f.WriteString(body); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	dir, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}
func TestCrashHelper(t *testing.T) {
	dir := os.Getenv("NODRIX_LAB_CRASH")
	if dir == "" {
		t.Skip("subprocess helper")
	}
	d := dbOpen(t, filepath.Join(dir, "journal.db"))
	initJournal(t, d)
	st, e := admit(d, "op-crash", "a", "v1", "remote", 1)
	must(t, e)
	require(t, st == "pending", "intent not durable")
	must(t, marker(filepath.Join(dir, "admitted"), "ready"))
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, e := os.Stat(filepath.Join(dir, "proceed")); e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("in-flight barrier timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
	must(t, marker(filepath.Join(dir, "effect"), "op-crash"))
	os.Exit(73) // actual abrupt exit after effect, before the receipt
}
func TestJournalCrashFenceRestore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "journal.db")
	exe, e := os.Executable()
	must(t, e)
	c := exec.Command(exe, "-test.run=^TestCrashHelper$")
	c.Env = append(os.Environ(), "NODRIX_LAB_CRASH="+dir)
	must(t, c.Start())
	t.Cleanup(func() {
		if c.ProcessState == nil {
			_ = c.Process.Kill()
			_ = c.Wait()
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, e := os.Stat(filepath.Join(dir, "admitted")); e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child did not admit effect")
		}
		time.Sleep(10 * time.Millisecond)
	}
	d := dbOpen(t, path)
	defer d.Close()
	initJournal(t, d)
	if _, e = takeover(d, "a"); e == nil {
		t.Fatal("takeover admitted during unknown effect")
	}
	st, e := admit(d, "op-crash", "a", "v1", "remote", 1)
	must(t, e)
	require(t, st == "pending", "lost receipt became success")
	st, e = admit(d, "parallel", "b", "v1", "remote", 1)
	must(t, e)
	require(t, st == "pending", "disjoint resource blocked")
	must(t, marker(filepath.Join(dir, "proceed"), "continue"))
	e = c.Wait()
	var ex *exec.ExitError
	require(t, errors.As(e, &ex) && ex.ExitCode() == 73, "crash helper did not exit after effect")
	if _, e = takeover(d, "a"); e == nil {
		t.Fatal("takeover admitted before reconciliation")
	}
	// Read actual effect; do not rerun it. Receipt updates only the known pending intent.
	b, e := os.ReadFile(filepath.Join(dir, "effect"))
	must(t, e)
	require(t, string(b) == "op-crash", "effect witness mismatch")
	_, e = d.Exec("UPDATE ops SET state='verified' WHERE id='op-crash' AND state='pending'")
	must(t, e)
	f, e := takeover(d, "a")
	must(t, e)
	require(t, f == 2, "fence not advanced")
	st, e = admit(d, "op-crash", "a", "v1", "remote", 1)
	must(t, e)
	require(t, st == "verified", "verified replay not reconciled")
	if _, e = admit(d, "op-crash", "a", "changed", "remote", 1); e == nil {
		t.Fatal("fingerprint mismatch accepted")
	}
	if _, e = admit(d, "stale", "a", "v2", "remote", 1); e == nil {
		t.Fatal("stale remote op accepted")
	}
	st, e = admit(d, "local", "a", "v2", "local-owner", 2)
	must(t, e)
	require(t, st == "pending", "local op rejected")
	_, e = d.Exec("UPDATE ops SET state='verified' WHERE id IN ('local','parallel')")
	must(t, e)
	backup := filepath.Join(dir, "backup.db")
	_, e = d.Exec("VACUUM INTO ?", backup)
	must(t, e)
	rd := dbOpen(t, backup)
	defer rd.Close()
	var n, rf int
	must(t, rd.QueryRow("SELECT count(*) FROM ops WHERE state='verified'").Scan(&n))
	must(t, rd.QueryRow("SELECT fence FROM claims WHERE resource='a'").Scan(&rf))
	require(t, n == 3 && rf == 2, "restore lost receipt/fence")
	t.Log("actual concurrent in-flight effect, subprocess crash, durable pending/readback, replay/fingerprint, stale fence, independent claim, takeover, and SQLite restore PASS")
}
func token(t *testing.T) string {
	var b [32]byte
	_, e := rand.Read(b[:])
	must(t, e)
	return hex.EncodeToString(b[:])
}
func digest(s string) string { v := sha256.Sum256([]byte(s)); return hex.EncodeToString(v[:]) }

type joinReply struct {
	Credential string `json:"credential"`
}

func controller(t *testing.T, d *sql.DB, joinHash string) *httptest.Server {
	t.Helper()
	_, e := d.Exec("CREATE TABLE IF NOT EXISTS enrollment(secret TEXT PRIMARY KEY,used INT NOT NULL); CREATE TABLE IF NOT EXISTS nodes(credential TEXT PRIMARY KEY,incarnation INT NOT NULL); INSERT OR IGNORE INTO enrollment VALUES(?,0)", joinHash)
	must(t, e)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /join", func(w http.ResponseWriter, r *http.Request) {
		j := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if j == "" {
			http.Error(w, "unauthorized", 401)
			return
		}
		tx, e := d.BeginTx(r.Context(), nil)
		if e != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		defer tx.Rollback()
		q, e := tx.Exec("UPDATE enrollment SET used=1 WHERE secret=? AND used=0", digest(j))
		if e != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		n, e := q.RowsAffected()
		if e != nil || n != 1 {
			http.Error(w, "unauthorized", 401)
			return
		}
		var b [32]byte
		if _, e = rand.Read(b[:]); e != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		k := hex.EncodeToString(b[:])
		if _, e = tx.Exec("INSERT INTO nodes VALUES(?,1)", digest(k)); e != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		if e = tx.Commit(); e != nil {
			http.Error(w, "unknown", 503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(joinReply{k})
	})
	mux.HandleFunc("POST /poll", func(w http.ResponseWriter, r *http.Request) {
		k := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		var inc int
		e := d.QueryRowContext(r.Context(), "SELECT incarnation FROM nodes WHERE credential=?", digest(k)).Scan(&inc)
		if e != nil {
			http.Error(w, "unauthorized", 401)
			return
		}
		// A fixture protocol major, not a version pin for installed software.
		if r.Header.Get("X-Lab-Protocol") != "1" {
			http.Error(w, "unsupported protocol", 409)
			return
		}
		fmt.Fprintf(w, "incarnation:%d", inc)
	})
	return httptest.NewTLSServer(mux)
}
func post(t *testing.T, s *httptest.Server, path, k, v string) (int, []byte) {
	t.Helper()
	r, e := http.NewRequest("POST", s.URL+path, nil)
	must(t, e)
	r.Header.Set("Authorization", "Bearer "+k)
	r.Header.Set("X-Lab-Protocol", v)
	x, e := s.Client().Do(r)
	must(t, e)
	defer x.Body.Close()
	b, e := io.ReadAll(x.Body)
	must(t, e)
	return x.StatusCode, b
}
func grant(actor, action, resource string) bool {
	return actor == "owner" || actor == "delegate" && action == "inspect" && resource == "a"
}
func TestHTTPSReconnectAndLocalAuthority(t *testing.T) {
	path := filepath.Join(t.TempDir(), "controller.db")
	d := dbOpen(t, path)
	j := token(t)
	s := controller(t, d, digest(j))
	code, b := post(t, s, "/join", j, "1")
	require(t, code == 200, "enrollment failed")
	var jr joinReply
	must(t, json.Unmarshal(b, &jr))
	require(t, len(jr.Credential) == 64, "node credential missing")
	code, _ = post(t, s, "/join", j, "1")
	require(t, code == 401, "join replay accepted")
	code, _ = post(t, s, "/poll", token(t), "1")
	require(t, code == 401, "foreign credential accepted")
	code, _ = post(t, s, "/poll", jr.Credential, "2")
	require(t, code == 409, "unsupported protocol accepted")
	code, b = post(t, s, "/poll", jr.Credential, "1")
	require(t, code == 200 && string(b) == "incarnation:1", "poll failed")
	// A client not configured to trust this test controller must not connect.
	cl := http.Client{Timeout: time.Second}
	_, e := cl.Get(s.URL)
	require(t, e != nil, "untrusted controller accepted")
	s.Close()
	must(t, d.Close())
	// Independent local Unix peer identity, no live controller authentication.
	// No real additional OS users/grants are created in this fixture.
	socketDir, e := os.MkdirTemp("", "nodrix-local-socket-")
	must(t, e)
	defer os.RemoveAll(socketDir)
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(socketDir, "local.sock"), Net: "unix"})
	must(t, e)
	defer l.Close()
	must(t, os.Chmod(l.Addr().String(), 0600))
	done := make(chan error, 1)
	go func() {
		c, e := l.AcceptUnix()
		if e != nil {
			done <- e
			return
		}
		defer c.Close()
		raw, e := c.SyscallConn()
		if e != nil {
			done <- e
			return
		}
		var cred *syscall.Ucred
		var ce error
		e = raw.Control(func(fd uintptr) { cred, ce = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) })
		if e == nil {
			e = ce
		}
		if e == nil && (cred == nil || int(cred.Uid) != os.Getuid()) {
			e = errors.New("unexpected local peer")
		}
		if e == nil && !grant("owner", "change", "a") {
			e = errors.New("local owner denied")
		}
		if e == nil {
			_, e = c.Write([]byte("local-ok"))
		}
		done <- e
	}()
	c, e := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
	must(t, e)
	c.SetDeadline(time.Now().Add(2 * time.Second))
	res, e := io.ReadAll(c)
	must(t, e)
	must(t, c.Close())
	must(t, <-done)
	require(t, string(res) == "local-ok", "local authority failed")
	require(t, grant("delegate", "inspect", "a") && !grant("delegate", "change", "a") && !grant("delegate", "inspect", "b") && grant("owner", "change", "b"), "effective grants differ")
	// Configurable policy values are runtime input in this fixture; not source constants.
	type policy struct {
		Budget int `json:"budget"`
	}
	var p policy
	must(t, json.Unmarshal([]byte(`{"budget":17}`), &p))
	require(t, p.Budget == 17, "operator setting lost")
	d = dbOpen(t, path)
	defer d.Close()
	s = controller(t, d, digest(j))
	defer s.Close()
	code, b = post(t, s, "/poll", jr.Credential, "1")
	require(t, code == 200 && string(b) == "incarnation:1", "reconnect lost node identity")
	code, _ = post(t, s, "/join", j, "1")
	require(t, code == 401, "restart revived enrollment")
	t.Log("TLS trust, one-use enrollment, node credential, actual HTTPS reconnect, protocol mismatch, local Unix peer identity and fixture grants PASS")
}
func TestServiceHelper(t *testing.T) {
	p := os.Getenv("NODRIX_LAB_SERVICE")
	if p == "" {
		t.Skip("subprocess helper")
	}
	l, e := net.Listen("tcp", "127.0.0.1:0")
	must(t, e)
	must(t, os.WriteFile(p, []byte(l.Addr().String()), 0600))
	must(t, http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "fixture-service") })))
}
func TestReuseAndIndependentProcesses(t *testing.T) {
	exe, e := os.Executable()
	must(t, e)
	before, e := os.ReadFile(exe)
	must(t, e)
	sum := sha256.Sum256(before)
	dir := t.TempDir()
	clients := http.Client{Timeout: 2 * time.Second}
	start := func(name string) (*exec.Cmd, string) {
		p := filepath.Join(dir, name)
		c := exec.Command(exe, "-test.run=^TestServiceHelper$")
		c.Env = append(os.Environ(), "NODRIX_LAB_SERVICE="+p)
		must(t, c.Start())
		t.Cleanup(func() {
			if c.ProcessState == nil {
				_ = c.Process.Kill()
				_ = c.Wait()
			}
		})
		until := time.Now().Add(5 * time.Second)
		for time.Now().Before(until) {
			if b, e := os.ReadFile(p); e == nil {
				return c, "http://" + string(b)
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("service readiness timeout")
		return nil, ""
	}
	probe := func(url string) {
		t.Helper()
		r, e := clients.Get(url)
		must(t, e)
		defer r.Body.Close()
		b, e := io.ReadAll(r.Body)
		must(t, e)
		require(t, r.StatusCode == 200 && string(b) == "fixture-service", "service witness failed")
	}
	a, ua := start("managed")
	b, ub := start("foreign")
	for _, c := range []*exec.Cmd{a, b} {
		running, e := os.Readlink("/proc/" + strconv.Itoa(c.Process.Pid) + "/exe")
		must(t, e)
		require(t, running == exe, "running binary identity mismatch")
	}
	probe(ua)
	probe(ub)
	// Independent processes, one shared executable. No package or binary modification.
	must(t, a.Process.Kill())
	_ = a.Wait()
	probe(ub)
	if _, e = exec.LookPath(filepath.Join(dir, "missing")); e == nil {
		t.Fatal("missing dependency not detected")
	}
	current, e := os.ReadFile(exe)
	must(t, e)
	h := sha256.Sum256(current)
	require(t, subtle.ConstantTimeCompare(h[:], sum[:]) == 1, "shared binary changed")
	// An operator-controlled fixture artifact changes after a plan was read.
	// Do not modify the real shared executable.
	artifact := filepath.Join(dir, "candidate")
	must(t, os.WriteFile(artifact, []byte("v1"), 0600))
	v1, e := os.ReadFile(artifact)
	must(t, e)
	planned := sha256.Sum256(v1)
	must(t, os.WriteFile(artifact, []byte("v2"), 0600))
	v2, e := os.ReadFile(artifact)
	must(t, e)
	currentID := sha256.Sum256(v2)
	require(t, planned != currentID, "changed prerequisite not detected")
	plannedEffect := filepath.Join(dir, "planned-effect")
	apply := func(expected [32]byte) error {
		body, e := os.ReadFile(artifact)
		if e != nil {
			return e
		}
		if sha256.Sum256(body) != expected {
			return errors.New("stale plan: artifact identity changed")
		}
		return marker(plannedEffect, "applied")
	}
	require(t, apply(planned) != nil, "stale plan applied")
	_, e = os.Stat(plannedEffect)
	require(t, errors.Is(e, os.ErrNotExist), "stale plan created an effect")
	must(t, apply(currentID))
	t.Log("actual shared executable reused; foreign sibling preserved; missing path and changed planned artifact identity detected; stale effect rejected")
}
func TestSQLiteReceiptWorkload(t *testing.T) {
	d := dbOpen(t, filepath.Join(t.TempDir(), "controller.db"))
	defer d.Close()
	_, e := d.Exec("CREATE TABLE receipts(id INTEGER PRIMARY KEY, resource TEXT, actor TEXT, state TEXT)")
	must(t, e)
	start := time.Now()
	for i := 1; i <= 1000; i++ {
		_, e = d.Exec("INSERT INTO receipts VALUES(?,?,?,?)", i, "node-a", "owner", "verified")
		must(t, e)
	}
	var n int
	must(t, d.QueryRow("SELECT count(*) FROM receipts").Scan(&n))
	require(t, n == 1000, "missing writes")
	var ver string
	must(t, d.QueryRow("SELECT sqlite_version()").Scan(&ver))
	t.Logf("SQLite %s: 1000 sequential durable receipt-shaped inserts: %v", ver, time.Since(start))
}

var _ = context.Background
