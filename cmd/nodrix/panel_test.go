package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/AChWorks/nodrix/internal/controller"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/alexedwards/argon2id"
	"github.com/jackc/pgx/v5"
)

const panelTestPassword = "synthetic-panel-test-password-only"

func panelTestConfig(t *testing.T, root string) panelConfig {
	t.Helper()
	hash, e := argon2id.CreateHash(panelTestPassword, argon2id.DefaultParams)
	if e != nil {
		t.Fatal(e)
	}
	c := panelConfig{Listen: "127.0.0.1:7788", State: filepath.Join(root, "state"), Catalog: filepath.Join(root, "catalog"), Owner: "fixture-owner", PasswordHash: hash}
	if e = panelPrivateDir(c.State, true); e != nil {
		t.Fatal(e)
	}
	if e = panelCatalogDir(c.Catalog, true); e != nil {
		t.Fatal(e)
	}
	return c
}

type panelTestClient struct {
	t      *testing.T
	server *httptest.Server
	client *http.Client
	csrf   string
}

func openPanelTestClient(t *testing.T, ctx context.Context, c panelConfig, b *backupManager, target string, intercept ...func(http.Handler) http.Handler) *panelTestClient {
	t.Helper()
	h, e := newPanel(ctx, c, b, target)
	if e != nil {
		t.Fatal(e)
	}
	for _, wrap := range intercept {
		h = wrap(h)
	}
	server := httptest.NewServer(h)
	t.Cleanup(server.Close)
	return panelClientAt(t, server)
}

// Independent cookie jars against one actual panel instance.
func panelClientAt(t *testing.T, server *httptest.Server) *panelTestClient {
	t.Helper()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client := *server.Client()
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	p := &panelTestClient{t: t, server: server, client: &client}
	return p
}
func (p *panelTestClient) request(method, path, ct string, body io.Reader, want int) ([]byte, string, http.Header) {
	p.t.Helper()
	req, e := http.NewRequest(method, p.server.URL+path, body)
	if e != nil {
		p.t.Fatal(e)
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	resp, e := p.client.Do(req)
	if e != nil {
		p.t.Fatal(e)
	}
	defer resp.Body.Close()
	raw, e := io.ReadAll(resp.Body)
	if e != nil {
		p.t.Fatal(e)
	}
	if resp.StatusCode != want {
		// Test data is synthetic; don't dump HTML which might contain a
		// session confirmation or protected configuration.
		p.t.Fatalf("%s %s: got %d want %d", method, path, resp.StatusCode, want)
	}
	return raw, resp.Header.Get("Location"), resp.Header
}
func (p *panelTestClient) get(path string, want int) []byte {
	raw, _, _ := p.request("GET", path, "", nil, want)
	return raw
}
func (p *panelTestClient) post(path string, values url.Values, want int) ([]byte, string) {
	if values == nil {
		values = url.Values{}
	}
	values.Set("csrf", p.csrf)
	raw, loc, _ := p.request("POST", path, "application/x-www-form-urlencoded", strings.NewReader(values.Encode()), want)
	return raw, loc
}
func (p *panelTestClient) login() {
	p.t.Helper()
	_, loc := p.post("/login", url.Values{"owner": {"fixture-owner"}, "password": {panelTestPassword}}, 303)
	if loc != "/" {
		p.t.Fatal("login redirect", loc)
	}
	raw := p.get("/restore", 200)
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindSubmatch(raw)
	if len(m) != 2 {
		p.t.Fatal("missing CSRF")
	}
	p.csrf = string(m[1])
}
func (p *panelTestClient) upload(paths []string, kind string, want int) ([]byte, string) {
	p.t.Helper()
	var b bytes.Buffer
	m := multipart.NewWriter(&b)
	_ = m.WriteField("csrf", p.csrf)
	_ = m.WriteField("kind", kind)
	for _, path := range paths {
		part, e := m.CreateFormFile("files", filepath.Base(path))
		if e != nil {
			p.t.Fatal(e)
		}
		f, e := os.Open(path)
		if e != nil {
			p.t.Fatal(e)
		}
		_, e = io.Copy(part, f)
		f.Close()
		if e != nil {
			p.t.Fatal(e)
		}
	}
	if e := m.Close(); e != nil {
		p.t.Fatal(e)
	}
	raw, loc, _ := p.request("POST", "/restore/import", m.FormDataContentType(), &b, want)
	return raw, loc
}
func requirePanelText(t *testing.T, raw []byte, text string) {
	t.Helper()
	if !bytes.Contains(raw, []byte(text)) {
		t.Fatalf("missing rendered text %q", text)
	}
}
func TestPanelSessionAndOfflineImport(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	c := panelTestConfig(t, root)
	c.FormBytes = 512 // multipart archives must still stream past the ordinary form budget
	p := openPanelTestClient(t, ctx, c, nil, "")
	p.get("/backups", 303)
	_, _ = p.post("/restore/import", url.Values{"paths": {"/not-a-real-path"}}, 401)
	raw := p.get("/login?lang=fa", 200)
	requirePanelText(t, raw, `lang="fa" dir="rtl"`)
	requirePanelText(t, raw, "ورود به نودریکس")
	for _, part := range []string{`for="user"`, `for="pw"`, `autocomplete="username"`, `autocomplete="current-password"`, `type="submit"`, `/assets/login.js`, `/assets/login.css`} {
		requirePanelText(t, raw, part)
	}
	for _, file := range []string{"login.js", "login.css", "Vazirmatn.woff2"} {
		if len(p.get("/assets/"+file, 200)) == 0 {
			t.Fatalf("empty login asset %s", file)
		}
	}
	if bytes.Contains(raw, []byte(`id="navigation"`)) || bytes.Contains(raw, []byte(`class="mode"`)) {
		t.Fatal("login displayed the authenticated shell")
	}
	if bytes.Contains(raw, []byte(c.PasswordHash)) {
		t.Fatal("password hash rendered")
	}
	_, _ = p.post("/login", url.Values{"owner": {"fixture-owner"}, "password": {"wrong"}}, 401)
	p.login()
	for _, path := range []string{"/backups", "/restore", "/storage", "/settings"} {
		raw := p.get(path+"?lang=en", 200)
		requirePanelText(t, raw, `</html>`)
		if bytes.Contains(raw, []byte(c.PasswordHash)) {
			t.Fatal("password hash rendered")
		}
		raw = p.get(path+"?lang=fa", 200)
		requirePanelText(t, raw, `lang="fa" dir="rtl"`)
	}
	// Denied CSRF and cross-origin requests must not create import state.
	bad := url.Values{"csrf": {"wrong"}, "kind": {"ordinary"}, "paths": {"/nonexistent"}}
	p.request("POST", "/restore/import", "application/x-www-form-urlencoded", strings.NewReader(bad.Encode()), 403)
	req, _ := http.NewRequest("POST", p.server.URL+"/logout", strings.NewReader("csrf="+p.csrf))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://unrelated.invalid")
	resp, e := p.client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatal("cross-origin action accepted")
	}
	archive := writeReconciliationFixture(t, root, recoveryRuntimeMaterial(t, root, "reconciliation-fixture", "synthetic-private-connection"))
	badFile := filepath.Join(root, "invalid.zip")
	if e := os.WriteFile(badFile, []byte("bad ZIP"), 0600); e != nil {
		t.Fatal(e)
	}
	p.upload([]string{badFile}, "ordinary", 422)
	p.upload([]string{archive, archive}, "ordinary", 422)
	// A broken closing boundary also leaves no import and no residual ZIP.
	var broken bytes.Buffer
	writer := multipart.NewWriter(&broken)
	if err := writer.WriteField("csrf", p.csrf); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("kind", "ordinary"); err != nil {
		t.Fatal(err)
	}
	stream, err := writer.CreateFormFile("files", "valid.zip")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = stream.Write(payload); err != nil {
		t.Fatal(err)
	}
	p.request("POST", "/restore/import", writer.FormDataContentType(), &broken, 422)
	if entries, err := filepath.Glob(filepath.Join(c.State, "restore-*")); err != nil || len(entries) != 0 {
		t.Fatalf("rejected upload left state: %v %v", entries, err)
	}
	_, loc := p.upload([]string{archive}, "ordinary", 303)
	if !strings.HasPrefix(loc, "/restore/") {
		t.Fatal("import locator", loc)
	}
	raw = p.get(loc+"?lang=en", 200)
	requirePanelText(t, raw, "Imported archive")
	if bytes.Contains(raw, []byte("synthetic-private-connection")) {
		t.Fatal("source credentials rendered")
	}
	original, e := os.ReadFile(archive)
	if e != nil {
		t.Fatal(e)
	}
	id := strings.TrimPrefix(loc, "/restore/")
	stored, e := os.ReadFile(filepath.Join(c.State, "restore-"+id, "archive.zip"))
	if e != nil || !bytes.Equal(stored, original) {
		t.Fatal("imported bytes mismatch")
	}
	// Real ZIP envelopes, reorder and duplicate, plus missing part.
	f, e := os.Open(archive)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	sum := sha256.Sum256(original)
	// This deliberately small synthetic route exercises UI import; the
	// accepted real >50 MB native fixture is not repeated.
	max := uint64(1600)
	plan, e := recovery.PlanParts(ctx, f, uint64(len(original)), hex.EncodeToString(sum[:]), max)
	if e != nil {
		t.Fatal(diagnostic.Describe(e))
	}
	var parts []string
	for i := uint64(0); i < plan.Set.Count(); i++ {
		path := filepath.Join(root, fmt.Sprintf("part-%d.zip", i))
		out, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		_, e = recovery.WritePart(ctx, f, out, plan, i)
		out.Close()
		if e != nil {
			t.Fatal(diagnostic.Describe(e))
		}
		parts = append(parts, path)
	}
	if len(parts) < 2 {
		t.Fatal("fixture should exercise multiple parts")
	}
	p.upload(parts[:len(parts)-1], "multipart", 422)
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	_, loc = p.upload(append(parts, parts[0]), "multipart", 303)
	id = strings.TrimPrefix(loc, "/restore/")
	stored, e = os.ReadFile(filepath.Join(c.State, "restore-"+id, "archive.zip"))
	if e != nil || !bytes.Equal(stored, original) {
		t.Fatal("multipart reconstructed bytes mismatch")
	}
	_, _ = p.post("/logout", nil, 303)
	p.get("/restore", 303)
}

func TestPanelEndpointAndSettingsConflict(t *testing.T) {
	root := t.TempDir()
	c := panelTestConfig(t, root)
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	c.Listen = l.Addr().String()
	if other, e := panelListener(c); e == nil {
		other.Close()
		t.Fatal("port collision accepted")
	}
	path := filepath.Join(root, "controller.json")
	old := []byte("old\n")
	next := []byte("new\n")
	if e := os.WriteFile(path, old, 0600); e != nil {
		t.Fatal(e)
	}
	if e := replacePanelSettings(path, []byte("different"), next); e == nil {
		t.Fatal("stale config replaced")
	}
	if e := replacePanelSettings(path, old, next); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(b, next) {
		t.Fatal("configuration replacement mismatch")
	}
	c.PublicURL = "https://panel.example.invalid"
	c.Listen = "0.0.0.0:7788"
	if e = c.validate(); e == nil {
		t.Fatal("unprotected remote ingress accepted")
	}
	c.TrustedIngress = []string{"192.0.2.0/24"}
	if e = c.validate(); e != nil {
		t.Fatal(diagnostic.Describe(e))
	}
	h, e := newPanel(context.Background(), c, nil, "")
	if e != nil {
		t.Fatal(e)
	}
	req := httptest.NewRequest("GET", "https://panel.example.invalid/login", nil)
	req.TLS = nil
	req.RemoteAddr = "198.51.100.10:1234"
	req.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 400 {
		t.Fatal("untrusted ingress accepted", w.Code)
	}
	req.RemoteAddr = "192.0.2.10:1234"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatal("trusted ingress failed", w.Code)
	}
}

// Dedicated two-cluster native HTTP acceptance. No real provider or installed
// lab VM is involved; the fixture's synthetic rows are not live telemetry.
func TestNativePanelManagement(t *testing.T) {
	root := os.Getenv("NODRIX_PANEL_FIXTURE")
	if root == "" {
		t.Skip("requires validation/stage-b/recovery-fixture.sh panel")
	}
	if !filepath.IsAbs(root) || !strings.HasPrefix(filepath.Base(root), "nodrix-panel-") {
		t.Fatal("select private panel fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	dsn := func(side string) string {
		q := url.Values{"host": {filepath.Join(root, side, "sock")}, "sslmode": {"disable"}}
		return "postgresql://fixture_app@/nodrix_panel_" + side + "?" + q.Encode()
	}
	const epoch = "panel-fixture"
	for _, side := range []string{"source", "target"} {
		dir := filepath.Join(root, side+"-config")
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
		installRecoveryRuntimeMaterial(t, dir, recoveryRuntimeMaterial(t, dir, epoch, dsn(side)))
	}
	sourcePath := filepath.Join(root, "source-config", "controller.json")
	targetPath := filepath.Join(root, "target-config", "controller.json")
	r, e := openControllerRuntime(ctx, sourcePath)
	if e != nil {
		t.Fatal(diagnostic.Describe(e))
	}
	defer r.store.Close()
	if e = r.store.Register(ctx, protocol.NodeRegistration{Node: "fixture-node", CertificateSHA256: strings.Repeat("a", 64), JoinSHA256: strings.Repeat("b", 64), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}); e != nil {
		t.Fatal(diagnostic.Describe(e))
	}
	c := panelTestConfig(t, root)
	manager := newBackupManager(r, sourcePath)
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); manager.run(runCtx) }()
	defer func() { stop(); <-done }()
	<-manager.ready
	p := openPanelTestClient(t, ctx, c, manager, "")
	p.login()
	g, _ := manager.snapshot()
	_, _ = p.post("/schedules", url.Values{"revision": {g.revision}, "catalog_path": {c.Catalog}, "interval": {"24h"}, "scope": {"full_database"}, "paused": {"yes"}}, 303)
	g, _ = manager.snapshot()
	if len(g.schedules) != 1 || !g.schedules[0].Paused {
		t.Fatal("schedule effective state not applied")
	}
	savedID := g.schedules[0].ID
	savedNotice := p.get("/schedules?lang=en", 200)
	requirePanelText(t, savedNotice, "Settings saved and applied.")
	requirePanelText(t, savedNotice, savedID)
	invalid, _ := p.post("/schedules", url.Values{"revision": {g.revision}, "id": {savedID}, "catalog_path": {c.Catalog}, "interval": {"invalid-interval"}, "scope": {"full_database"}, "paused": {"yes"}}, 422)
	requirePanelText(t, invalid, "Unapplied settings")
	requirePanelText(t, invalid, `name="interval" value="invalid-interval"`)
	requirePanelText(t, invalid, panelText("en", "interval")+": "+panelText("en", "guidance_policy_duration"))
	unchanged, _ := manager.snapshot()
	if unchanged.revision != g.revision {
		t.Fatal("invalid duration changed saved configuration")
	}
	localized := switchFixtureView(t, p, invalid, "fa", 422)
	requirePanelText(t, localized, `lang="fa" dir="rtl"`)
	requirePanelText(t, localized, `name="interval" value="invalid-interval"`)
	requirePanelText(t, localized, panelText("fa", "interval")+": "+panelText("fa", "guidance_policy_duration"))
	invalid = switchFixtureView(t, p, localized, "en", 422)
	requirePanelText(t, invalid, "Unapplied settings")
	stale, _ := p.post("/schedules", url.Values{"revision": {"stale"}, "id": {savedID}, "catalog_path": {c.Catalog}, "interval": {"1h"}}, 422)
	requirePanelText(t, stale, "The saved revision changed.")
	requirePanelText(t, stale, `name="interval" value="24h0m0s"`)
	requirePanelText(t, stale, "<bdi>1h</bdi>")
	p.get("/schedules?lang=fa", 200)
	p.get("/storage", 200)
	sum := sha256.Sum256([]byte(c.Catalog))
	catalog := hex.EncodeToString(sum[:])
	_, loc := p.post("/backups/create", url.Values{"catalog": {catalog}, "revision": {g.revision}, "scope": {"full_database"}}, 303)
	raw := p.get(loc+"&lang=en", 200)
	requirePanelText(t, raw, "Verify &amp; download")
	u, e := url.Parse(loc)
	if e != nil {
		t.Fatal(e)
	}
	download, _, headers := p.request("GET", u.Path+"/download?"+u.RawQuery, "", nil, 200)
	if headers.Get("Content-Type") != "application/zip" {
		t.Fatal("download content type")
	}
	backupPath := filepath.Join(root, "downloaded.zip")
	if e = os.WriteFile(backupPath, download, 0600); e != nil {
		t.Fatal(e)
	}
	// Verify saved effective configuration is what the native archive
	// captured, including the just-applied paused schedule.
	_, material, e := recovery.InspectMaterial(ctx, backupPath)
	if e != nil {
		t.Fatal(diagnostic.Describe(e))
	}
	actual, e := os.ReadFile(sourcePath)
	if e != nil || !bytes.Equal(material.Config, actual) {
		t.Fatal("snapshot config generation differs from saved config")
	}
	// Generate a genuine failed scheduled pg_dump attempt through the
	// native worker. Its diagnostic must survive a fresh session.
	g, _ = manager.snapshot()
	if e = manager.apply(ctx, g.revision, func(fields map[string]json.RawMessage) error {
		return updatePolicyRow(fields, "backup_schedules", "", func(row map[string]json.RawMessage) error {
			setPolicy(row, "catalog", c.Catalog)
			setPolicy(row, "interval", "24h")
			setPolicy(row, "native", map[string]string{"executable": filepath.Join(root, "intentionally-missing-pg-dump")})
			return nil
		})
	}); e != nil {
		t.Fatal(diagnostic.Describe(e))
	}
	g, _ = manager.snapshot()
	badSchedule := g.schedules[len(g.schedules)-1].ID
	var failed controller.BackupEntry
	for failed.ID == "" {
		entries, err := controller.ListBackupCatalog(ctx, c.Catalog)
		if err != nil {
			t.Fatal(diagnostic.Describe(err))
		}
		for _, entry := range entries.Entries {
			if entry.Schedule != nil && entry.Schedule.ScheduleID == badSchedule && entry.Completion != nil {
				failed = entry
				break
			}
		}
		if failed.ID != "" {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("failed backup did not complete")
		case <-time.After(20 * time.Millisecond):
		}
	}
	if failed.State != controller.BackupFailed || failed.Completion.Failure == nil {
		t.Fatal("expected recorded native failure")
	}
	if e = manager.apply(ctx, g.revision, func(fields map[string]json.RawMessage) error {
		return updatePolicyRow(fields, "backup_schedules", badSchedule, func(row map[string]json.RawMessage) error { setPolicy(row, "paused", true); return nil })
	}); e != nil {
		t.Fatal(diagnostic.Describe(e))
	}
	reopened := openPanelTestClient(t, ctx, c, manager, "")
	reopened.login()
	for _, lang := range []string{"en", "fa"} {
		failureHTML := reopened.get("/backups/"+failed.ID+"?catalog="+catalog+"&lang="+lang, 200)
		requirePanelText(t, failureHTML, failed.Completion.Failure.Stage)
		requirePanelText(t, failureHTML, failed.Completion.Failure.Class)
		requirePanelText(t, failureHTML, panelText(lang, "execution_failure"))
		if bytes.Contains(failureHTML, []byte("intentionally-missing-pg-dump")) {
			t.Fatal("native executable path in safe failure detail")
		}
	}
	// Explicitly select a local synthetic provider, never Telegram.
	var sent atomic.Int64
	var bot123, bot456 atomic.Int64
	held := make(chan struct{})
	releaseProvider := make(chan struct{})
	var releaseOnce sync.Once
	releaseSend := func() { releaseOnce.Do(func() { close(releaseProvider) }) }
	var blockProvider atomic.Bool
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m, e := r.MultipartReader()
		if e != nil {
			w.WriteHeader(400)
			return
		}
		var size int64
		for {
			part, e := m.NextPart()
			if e == io.EOF {
				break
			}
			if e != nil {
				w.WriteHeader(400)
				return
			}
			n, _ := io.Copy(io.Discard, part)
			if part.FormName() == "document" {
				size = n
			}
			part.Close()
		}
		messageID := sent.Add(1)
		if strings.Contains(r.URL.Path, "bot123:") {
			bot123.Add(1)
			if blockProvider.CompareAndSwap(true, false) {
				close(held)
				select {
				case <-releaseProvider:
				case <-ctx.Done():
					return
				}
			}
		} else if strings.Contains(r.URL.Path, "bot456:") {
			bot456.Add(1)
		} else {
			t.Error("wrong fixture route")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"ok":true,"result":{"message_id":%d,"chat":{"id":12345},"document":{"file_id":"synthetic-file","file_unique_id":"synthetic-unique","file_size":%d}}}`, messageID, size)
	}))
	defer provider.Close()
	defer releaseSend()
	g, _ = manager.snapshot()
	_, _ = p.post("/destinations", url.Values{"revision": {g.revision}, "schedule": {g.schedules[0].ID}, "chat": {"12345"}, "token": {"123:synthetic-test-token"}, "base_url": {provider.URL}, "check": {"1h"}, "paused": {"yes"}}, 303)
	g, _ = manager.snapshot()
	if sent.Load() != 0 || len(g.deliveries) != 1 {
		t.Fatal("inspection/configuration sent unexpectedly")
	}
	firstID := g.deliveries[0].ID
	_, _ = p.post("/destinations", url.Values{"revision": {g.revision}, "schedule": {g.schedules[0].ID}, "chat": {"12345"}, "token": {"456:synthetic-second-token"}, "base_url": {provider.URL}, "check": {"1h"}, "paused": {"yes"}, "thread": {"7"}}, 303)
	g, _ = manager.snapshot()
	secondID := g.deliveries[1].ID
	raw = p.get(loc, 200)
	for _, value := range []string{firstID, secondID, "123", "456", "12345", "7"} {
		requirePanelText(t, raw, value)
	}
	_, _ = p.post(u.Path+"/deliver", url.Values{"catalog": {catalog}, "revision": {g.revision}, "destination": {secondID}, "confirm": {"yes"}}, 303)
	if sent.Load() != 1 || bot123.Load() != 0 || bot456.Load() != 1 {
		t.Fatal("wrong selected fixture destination")
	}
	history, err := controller.ListBackupDeliveries(ctx, c.Catalog, strings.TrimPrefix(u.Path, "/backups/"))
	if err != nil || len(history.Attempts) != 1 || history.Attempts[0].Selection == nil || history.Attempts[0].Selection.ID != secondID {
		t.Fatal("configured manual acknowledgement not attributed")
	}
	previous := g.revision
	_, _ = p.post("/destinations", url.Values{"revision": {previous}, "id": {secondID}, "schedule": {g.schedules[0].ID}, "chat": {"12345"}, "token": {"456:rotated-fixture-token"}, "check": {"1h"}, "paused": {"yes"}, "thread": {"7"}}, 303)
	g, _ = manager.snapshot()
	if g.deliveries[1].ID == secondID {
		t.Fatal("credential replacement retained old generation")
	}
	_, _ = p.post(u.Path+"/deliver", url.Values{"catalog": {catalog}, "revision": {previous}, "destination": {secondID}, "confirm": {"yes"}}, 422)
	if sent.Load() != 1 {
		t.Fatal("stale confirmation sent")
	}
	raw = p.get(loc, 200)
	requirePanelText(t, raw, secondID)
	requirePanelText(t, raw, g.deliveries[1].ID)

	// Activate a native scheduled backup and its first private fixture
	// destination; stop its new admissions while its send is held in flight.
	blockProvider.Store(true)
	activeSchedule := g.schedules[0].ID
	if e = manager.apply(ctx, g.revision, func(fields map[string]json.RawMessage) error {
		if err := updatePolicyRow(fields, "backup_schedules", activeSchedule, func(row map[string]json.RawMessage) error { setPolicy(row, "paused", false); return nil }); err != nil {
			return err
		}
		return updatePolicyRow(fields, "backup_deliveries", firstID, func(row map[string]json.RawMessage) error {
			setPolicy(row, "paused", false)
			setPolicy(row, "check_interval", "20ms")
			return nil
		})
	}); e != nil {
		t.Fatal(diagnostic.Describe(e))
	}
	select {
	case <-held:
	case <-ctx.Done():
		t.Fatal("scheduled provider was not reached")
	}
	g, _ = manager.snapshot()
	oldGeneration := g.revision
	newID := diagnostic.NewRequestID()
	updated := make(chan error, 1)
	go func() {
		updated <- manager.apply(ctx, oldGeneration, func(fields map[string]json.RawMessage) error {
			if err := updatePolicyRow(fields, "backup_schedules", activeSchedule, func(row map[string]json.RawMessage) error { setPolicy(row, "paused", true); return nil }); err != nil {
				return err
			}
			return updatePolicyRow(fields, "backup_deliveries", firstID, func(row map[string]json.RawMessage) error {
				var telegram map[string]json.RawMessage
				if err := json.Unmarshal(row["telegram"], &telegram); err != nil {
					return err
				}
				setPolicy(telegram, "bot_token", "123:rotated-native-fixture-token")
				setPolicy(row, "telegram", telegram)
				setPolicy(row, "id", newID)
				setPolicy(row, "paused", true)
				return nil
			})
		})
	}()
	for {
		_, applying, _ := manager.generationState()
		if applying {
			break
		}
		select {
		case err := <-updated:
			t.Fatalf("update returned before drain: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	observed, err := os.ReadFile(sourcePath)
	if err != nil || !bytes.Equal(observed, g.material.Config) {
		t.Fatal("new config published during active native provider send")
	}
	pending := make(chan error, 1)
	go func() {
		_, finish, err := manager.admit(ctx, oldGeneration)
		if finish != nil {
			finish()
		}
		pending <- err
	}()
	select {
	case <-pending:
		t.Fatal("manual admission completed during drain")
	case <-time.After(20 * time.Millisecond):
	}
	releaseSend()
	if e = <-updated; e != nil {
		t.Fatal(diagnostic.Describe(e))
	}
	if e = <-pending; e == nil {
		t.Fatal("stale manual admission after native drain")
	}
	entries, err := controller.ListBackupCatalog(ctx, c.Catalog)
	if err != nil {
		t.Fatal(diagnostic.Describe(err))
	}
	var scheduled int
	for _, entry := range entries.Entries {
		if entry.Schedule == nil || entry.Schedule.ScheduleID != activeSchedule {
			continue
		}
		scheduled++
		h, err := controller.ListBackupDeliveries(ctx, c.Catalog, entry.ID)
		if err != nil || len(h.Attempts) != 1 || h.Attempts[0].State != controller.DeliveryDelivered || h.Attempts[0].Selection == nil || h.Attempts[0].Selection.ID != firstID {
			t.Fatal("admitted old-generation native receipt was not retained")
		}
	}
	if scheduled != 1 || bot123.Load() != 1 || bot456.Load() != 1 {
		t.Fatal("duplicate native work or lost delivery", scheduled, bot123.Load(), bot456.Load())
	}
	t.Log("NATIVE_GENERATION_DRAIN_AND_RECEIPT_PASS")
	raw = p.get(loc, 200)
	if bytes.Contains(raw, []byte("synthetic-test-token")) {
		t.Fatal("token rendered")
	}
	stop()
	<-done
	// Close the original Store. The destination panel does not open the
	// original DB or use Telegram to import/restore the downloaded ZIP.
	r.store.Close()
	offline := openPanelTestClient(t, ctx, c, nil, targetPath)
	offline.login()
	_, importLoc := offline.upload([]string{backupPath}, "ordinary", 303)
	_, planLoc := offline.post(importLoc+"/plan", url.Values{"target": {targetPath}}, 303)
	raw = offline.get(planLoc+"?lang=fa", 200)
	requirePanelText(t, raw, "بازبینی برنامه بازیابی")
	_, _ = offline.post(planLoc+"/apply", url.Values{"action": {"apply"}, "confirm": {"yes"}}, 303)
	raw = offline.get(planLoc+"?lang=en", 200)
	requirePanelText(t, raw, "Restored identity verified")
	requirePanelText(t, raw, "Prepared")
	db, e := pgx.Connect(ctx, dsn("target"))
	if e != nil {
		t.Fatal(diagnostic.Describe(e))
	}
	defer db.Close(context.Background())
	var nodes int
	if e = db.QueryRow(ctx, "SELECT count(*) FROM public.nodes WHERE id='fixture-node'").Scan(&nodes); e != nil || nodes != 1 {
		t.Fatal("restored native rows", nodes, diagnostic.Describe(e))
	}
	// Reopen read-only status; no blind reexecution of a completed restore.
	_, _ = offline.post(planLoc+"/apply", url.Values{"action": {"apply"}, "confirm": {"yes"}}, 422)
	// Test confirmed retention only against the fixture catalog, after
	// independent recovery already proved the downloaded copy usable.
	raw, _ = offline.post("/storage/preview", url.Values{"catalog": {catalog}, "count": {"0"}}, 200)
	extract := func(name string) string {
		re := regexp.MustCompile(`name="` + name + `" value="([^"]*)"`)
		m := re.FindSubmatch(raw)
		if len(m) != 2 {
			t.Fatalf("missing %s", name)
		}
		return string(m[1])
	}
	digest := extract("digest")
	_, _ = offline.post("/storage/apply", url.Values{"catalog": {catalog}, "count": {"0"}, "digest": {"incorrect"}, "confirm": {"yes"}}, 422)
	_, _ = offline.post("/storage/apply", url.Values{"catalog": {catalog}, "count": {"0"}, "digest": {digest}, "confirm": {"yes"}}, 303)
	raw = offline.get("/storage?catalog="+catalog, 200)
	requirePanelText(t, raw, "Cleanup activity")
	requirePanelText(t, raw, "Removed")
	offline.get(u.Path+"/download?"+u.RawQuery, 422)
	// The historic backup and delivery records survive archive cleanup.
	raw = offline.get(loc, 200)
	requirePanelText(t, raw, "Delivered")
	t.Logf("PANEL_NATIVE_OK backup_bytes=%d restored_nodes=%d fixture_messages=%d", len(download), nodes, sent.Load())
}
