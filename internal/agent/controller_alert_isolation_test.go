package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The same real Store serves management and delivery. Exercise both
// the normal shared pool budget and the single-connection fallback.
func testAlertInvocationIsolation(t *testing.T, ctx context.Context, b *fixtureNode, p controller.ProbeHealthPolicy, collect func(int) protocol.TelemetryPosition, cert tls.Certificate, pool *x509.CertPool) {
	t.Helper()
	for _, size := range []int32{4, 1} {
		t.Run(fmt.Sprintf("alert_pool_%d", size), func(t *testing.T) {
			testAlertInvocationPool(t, ctx, b, p, collect, cert, pool, size)
		})
	}
}

func testAlertInvocationPool(t *testing.T, ctx context.Context, b *fixtureNode, p controller.ProbeHealthPolicy, collect func(int) protocol.TelemetryPosition, cert tls.Certificate, pool *x509.CertPool, size int32) {
	t.Helper()
	dsn := os.Getenv("NODRIX_TEST_PG_DSN")
	capacity := strconv.Itoa(int(size))
	limitedDSN := dsn + " pool_max_conns=" + capacity
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, e := url.Parse(dsn)
		if e != nil {
			t.Fatal(e)
		}
		q := u.Query()
		q.Set("pool_max_conns", capacity)
		u.RawQuery = q.Encode()
		limitedDSN = u.String()
	}
	cfg, e := pgxpool.ParseConfig(limitedDSN)
	if e != nil || cfg.MaxConns != size {
		t.Fatal("fixture pool capacity", e)
	}
	s, e := controller.Open(ctx, limitedDSN, b.j.epoch)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	remote := httptest.NewUnstartedServer(s.Remote(5 * time.Second))
	remote.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}
	remote.StartTLS()
	defer remote.Close()
	originalURL := b.sync.c.URL
	b.sync.c.URL = remote.URL
	defer func() { b.sync.c.URL = originalURL }()
	db, e := pgx.Connect(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close(ctx)
	var calls atomic.Int64
	entered := make(chan int64, 8)
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m struct {
			ChatID string `json:"chat_id"`
		}
		if json.NewDecoder(r.Body).Decode(&m) != nil {
			w.WriteHeader(400)
			return
		}
		id, e := strconv.ParseInt(m.ChatID, 10, 64)
		if e != nil {
			w.WriteHeader(400)
			return
		}
		n := calls.Add(1)
		if id >= -303 && id <= -301 {
			entered <- id
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		fmt.Fprintf(w, `{"ok":true,"result":{"message_id":%d,"chat":{"id":%d}}}`, n, id)
	}))
	defer provider.Close()
	var wg sync.WaitGroup
	defer func() { unblock(); wg.Wait() }()
	token := filepath.Join(t.TempDir(), "bot")
	if e = os.WriteFile(token, []byte("777:fixture-notification-secret"), 0600); e != nil {
		t.Fatal(e)
	}
	makeChannel := func(id string, chat int) controller.AlertChannel {
		t.Helper()
		v, e := controller.NewTelegramAlertChannel(id, controller.TelegramAlertConfig{BaseURL: provider.URL, BotID: 777, TokenFile: token, ChatID: strconv.Itoa(chat)}, provider.Client())
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	slow := []controller.AlertChannel{makeChannel("slow-a", -301), makeChannel("slow-b", -302), makeChannel("slow-c", -303)}
	fast := makeChannel("fast", -304)
	muted := makeChannel("window-muted", -305)
	deferred := makeChannel("window-deferred", -306)
	p.ID = "notification-isolation-" + capacity
	p.Rule.OpenSamples, p.Rule.RecoverySamples = 1, 1
	p.Rule.OpenFor, p.Rule.RecoveryFor = 0, 0
	match := controller.AlertMatch{Policy: p.ID, Revision: p.Revision, Events: []string{"resolved"}}
	r := controller.AlertRouting{Activation: "fixture-isolation-" + capacity, Routes: []controller.AlertRoute{{Channel: muted.Destination().ID, Match: match}, {Channel: deferred.Destination().ID, Match: match}}}
	for _, c := range append(append([]controller.AlertChannel{}, slow...), fast, muted, deferred) {
		r.Destinations = append(r.Destinations, c.Destination())
	}
	backoff := controller.AlertBackoff{Initial: 10 * time.Millisecond, Maximum: 100 * time.Millisecond}
	type outcome struct {
		v   controller.AlertDelivery
		err error
	}
	test := func(c controller.AlertChannel, id string, budget time.Duration) outcome {
		call, cancel := context.WithTimeout(ctx, budget)
		defer cancel()
		v, e := s.RunAlertTestOnce(call, r, c, backoff, 5*time.Second, id)
		return outcome{v, e}
	}
	launch := func(c controller.AlertChannel, id string, budget time.Duration) <-chan outcome {
		ch := make(chan outcome, 1)
		wg.Add(1)
		go func() { defer wg.Done(); ch <- test(c, id, budget) }()
		return ch
	}
	await := func(ch <-chan outcome) outcome {
		t.Helper()
		select {
		case v := <-ch:
			return v
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		return outcome{}
	}
	waitEntered := func(want int64) {
		t.Helper()
		select {
		case got := <-entered:
			if got != want {
				t.Fatal("wrong provider", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("slow provider did not start", want)
		}
	}
	active, e := s.EnqueueAlertTest(ctx, r, slow[0].Destination().ID, "slow-first")
	if e != nil {
		t.Fatal(e)
	}
	a := launch(slow[0], "slow-first", 25*time.Second)
	waitEntered(-301)
	running := []<-chan outcome{a}
	wantCalls := int64(1)
	if size == 4 {
		bb := launch(slow[1], "slow-second", 25*time.Second)
		waitEntered(-302)
		// Contenders for the same recipient must not consume the last
		// delivery slot for the duration of the first provider call.
		busy := make([]<-chan outcome, 4)
		for i := range busy {
			busy[i] = launch(slow[0], fmt.Sprintf("busy-%d", i), 3*time.Second)
		}
		independent := launch(fast, "independent", 3*time.Second)
		for _, ch := range busy {
			v := await(ch)
			if v.err != nil || v.v.State != controller.AlertQueued || v.v.Attempts != 0 {
				t.Fatal("same-recipient contention", v)
			}
		}
		if v := await(independent); v.err != nil || v.v.State != controller.DeliveryDelivered {
			t.Fatal("independent recipient blocked", v)
		}
		cc := launch(slow[2], "slow-third", 25*time.Second)
		waitEntered(-303)
		running = append(running, bb, cc)
		wantCalls = 4
	}
	// Reconciliation is an ordinary owner operation using the same
	// management pool. The provider still holds the selected row; a
	// NOWAIT conflict must preserve both management capacity and intent.
	resolution := controller.AlertResolution{Action: "dismiss", ExpectedAttempt: 1, Reason: "fixture active attempt inspection"}
	resolveCtx, stopResolve := context.WithTimeout(ctx, time.Second)
	_, busyErr := s.ResolveAlertDelivery(resolveCtx, active.ID, resolution)
	stopResolve()
	if !errors.Is(busyErr, controller.ErrConflict) || diagnostic.Describe(busyErr).Stage != "alert.resolve.busy" {
		t.Fatal("active attempt did not return precise busy conflict", busyErr)
	}
	rawResolution, e := json.Marshal(resolution)
	if e != nil {
		t.Fatal(e)
	}
	resolved := make(chan int, 4)
	for range cap(resolved) {
		wg.Go(func() {
			w := httptest.NewRecorder()
			s.Local(time.Second).ServeHTTP(w, httptest.NewRequest("POST", "/v1/monitoring/alert-deliveries/"+active.ID+"/resolve", bytes.NewReader(rawResolution)))
			if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "retry reconciliation") {
				t.Errorf("active reconciliation HTTP diagnostic: %d %s", w.Code, w.Body.String())
			}
			resolved <- w.Code
		})
	}
	canceled := launch(fast, "capacity-canceled", 150*time.Millisecond)
	// All invocation slots are occupied. Authenticated poll, command
	// receipt, owner read, measurement intake and incident evaluation
	// must still complete on the remaining management connection.
	c := b.command("notification-pool-management-"+capacity, "ensure", 0)
	if e = s.Enqueue(ctx, c, "fixture-owner"); e != nil {
		t.Fatal(e)
	}
	if e = b.sync.cycle(ctx); e != nil {
		t.Fatal("authenticated poll/receipt", e)
	}
	if j, e := s.Job(ctx, c.ID); e != nil || j.State != "verified" {
		t.Fatal("management progress", j.State, e)
	}
	w := httptest.NewRecorder()
	s.Local(time.Second).ServeHTTP(w, httptest.NewRequest("GET", "/v1/nodes", nil))
	if w.Code != 200 {
		t.Fatal("owner read", w.Code, w.Body.String())
	}
	collect(200)
	if _, e = s.EvaluateProbeHealthPolicy(ctx, p); e != nil {
		t.Fatal(e)
	}
	collect(503)
	if v, e := s.EvaluateProbeHealthPolicy(ctx, p); e != nil || len(v.Transitions) != 1 || v.Transitions[0].Event.State != "open" {
		t.Fatal("measurement/incident progress", v.Transitions, e)
	}
	for range cap(resolved) {
		select {
		case code := <-resolved:
			if code != http.StatusConflict {
				t.Fatal("reconciliation blocked or changed active attempt", code)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	detail, e := s.ReadAlertDelivery(ctx, active.ID, 0, 10)
	if e != nil || detail.Delivery.State != controller.AlertSending || detail.Delivery.LastResolution != nil || len(detail.Attempts) != 1 || detail.Attempts[0].Result != nil {
		t.Fatal("busy reconciliation modified durable intent", detail, e)
	}
	if v := await(canceled); !errors.Is(v.err, context.DeadlineExceeded) {
		t.Fatal("capacity cancellation", v.err)
	}
	v, e := s.EnqueueAlertTest(ctx, r, fast.Destination().ID, "capacity-canceled")
	if e != nil || v.Attempts != 0 || v.State != controller.AlertQueued || calls.Load() != wantCalls {
		t.Fatal("canceled capacity wait admitted invocation", v, e, calls.Load())
	}
	unblock()
	for _, ch := range running {
		v := await(ch)
		if v.err != nil || v.v.State != controller.DeliveryDelivered {
			t.Fatal("slow completion", v)
		}
	}
	if v := test(fast, "capacity-canceled", 3*time.Second); v.err != nil || v.v.State != controller.DeliveryDelivered || v.v.Attempts != 1 {
		t.Fatal("capacity did not recover", v)
	}
	detail, e = s.ReadAlertDelivery(ctx, active.ID, 0, 10)
	if e != nil || detail.Delivery.State != controller.DeliveryDelivered || detail.Delivery.LastResolution != nil || len(detail.Attempts) != 1 || detail.Attempts[0].Result == nil || detail.Attempts[0].Result.State != controller.DeliveryDelivered {
		t.Fatal("active provider result was not authoritative", detail, e)
	}
	if _, e = s.ResolveAlertDelivery(ctx, active.ID, resolution); !errors.Is(e, controller.ErrConflict) {
		t.Fatal("stale reconciliation overwrote completed delivery", e)
	}
	// Actual provider acceptance followed by failure of the result
	// transaction leaves a genuinely unfinished durable attempt. A
	// released row must remain explicitly reconcilable on either pool.
	interrupted, e := s.EnqueueAlertTest(ctx, r, fast.Destination().ID, "capacity-interrupted")
	if e != nil {
		t.Fatal(e)
	}
	_, e = db.Exec(ctx, fmt.Sprintf(`CREATE FUNCTION fixture_isolation_completion_fail() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN IF NEW.delivery_id='%s' THEN RAISE EXCEPTION 'fixture completion failure'; END IF; RETURN NEW; END $$;
CREATE TRIGGER fixture_isolation_completion_fail BEFORE UPDATE ON alert_delivery_attempts FOR EACH ROW EXECUTE FUNCTION fixture_isolation_completion_fail()`, interrupted.ID))
	if e != nil {
		t.Fatal(e)
	}
	priorCalls := calls.Load()
	failed := test(fast, "capacity-interrupted", 3*time.Second)
	if failed.err == nil || calls.Load() != priorCalls+1 {
		t.Fatal("fixture did not interrupt durable completion after provider acceptance", failed)
	}
	if _, e = db.Exec(ctx, "DROP TRIGGER fixture_isolation_completion_fail ON alert_delivery_attempts; DROP FUNCTION fixture_isolation_completion_fail()"); e != nil {
		t.Fatal(e)
	}
	detail, e = s.ReadAlertDelivery(ctx, interrupted.ID, 0, 10)
	if e != nil || detail.Delivery.State != controller.AlertSending || len(detail.Attempts) != 1 || detail.Attempts[0].Result != nil {
		t.Fatal("interrupted attempt lost durable intent", detail, e)
	}
	if again := test(fast, "capacity-interrupted", 3*time.Second); again.err != nil || again.v.State != controller.AlertSending || calls.Load() != priorCalls+1 {
		t.Fatal("unfinished attempt automatically replayed", again)
	}
	v, e = s.ResolveAlertDelivery(ctx, interrupted.ID, resolution)
	if e != nil || v.State != controller.AlertDismissed {
		t.Fatal("released interrupted attempt not reconcilable", v, e)
	}
	detail, e = s.ReadAlertDelivery(ctx, interrupted.ID, 0, 10)
	if e != nil || len(detail.Attempts) != 1 || detail.Attempts[0].Result == nil || detail.Attempts[0].Result.State != controller.DeliveryOutcomeUnknown {
		t.Fatal("interrupted attempt outcome invented", detail, e)
	}
	t.Log("ALERT_RECONCILIATION_ISOLATION_PASS", "pool", size, "active row conflicts, authenticated management/measurement/incident progress, authoritative provider result and interrupted reconciliation")
	if size == 1 {
		return
	}
	t.Log("ALERT_POOL_ISOLATION_PASS actual pool=4, three slow invocations, busy recipient, independent recipient, authenticated management/measurement/incident progress and canceled admission")

	// Admit a real new resolved event before the future window. Hold
	// the sampled-transition ledger read at the actual send boundary,
	// after durable claim. No fake clock, production provider or sleeps
	// inside the implementation are needed.
	var now time.Time
	if e = db.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); e != nil {
		t.Fatal(e)
	}
	from := now.Add(2 * time.Second)
	end := from.Add(time.Second)
	r.Silences = []controller.AlertSilence{
		{Channel: muted.Destination().ID, From: from, Until: from.Add(time.Hour), Mode: "defer"},
		{Channel: muted.Destination().ID, From: from, Until: from.Add(time.Hour), Mode: "suppress"},
		{Channel: deferred.Destination().ID, From: from, Until: end.Add(-200 * time.Millisecond), Mode: "defer"},
		{Channel: deferred.Destination().ID, From: from, Until: end, Mode: "defer"},
	}
	stop, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.RunProbeHealthPoliciesWithAlertsUntil(ctx, stop, []controller.ProbeHealthPolicy{p}, 10*time.Millisecond, 2*time.Second, &r)
	}()
	halt := func() { cancel(); <-done }
	defer halt()
	collect(200)
	var rows []controller.AlertDelivery
	for time.Now().Before(from) {
		page, e := s.ListAlertDeliveries(ctx, controller.AlertBrowseQuery{Policy: p.ID, Revision: p.Revision, Limit: 10})
		if e != nil {
			t.Fatal(e)
		}
		rows = page.Items
		if len(rows) == 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	halt()
	if len(rows) != 2 || rows[0].State != controller.AlertQueued || rows[1].State != controller.AlertQueued {
		t.Fatal("future-window obligations", rows)
	}
	tx, e := db.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback(ctx)
	if _, e = tx.Exec(ctx, "LOCK TABLE incident_transitions IN ACCESS EXCLUSIVE MODE"); e != nil {
		t.Fatal(e)
	}
	before := calls.Load()
	send := func(c controller.AlertChannel) <-chan outcome {
		ch := make(chan outcome, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, e := s.RunAlertDeliveryOnce(ctx, r, c, backoff, 5*time.Second)
			ch <- outcome{v, e}
		}()
		return ch
	}
	suppressed, postponed := send(muted), send(deferred)
	claimed := false
	for time.Now().Before(from) {
		var n int
		if e = tx.QueryRow(ctx, "SELECT count(*) FROM alert_deliveries WHERE policy_id=$1 AND state='sending'", p.ID).Scan(&n); e != nil {
			t.Fatal(e)
		}
		if n == 2 {
			claimed = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !claimed {
		t.Fatal("did not commit both intents before window")
	}
	time.Sleep(max(0, time.Until(from)) + 30*time.Millisecond)
	if calls.Load() != before {
		t.Fatal("provider invoked through blocked ledger")
	}
	if e = tx.Commit(ctx); e != nil {
		t.Fatal(e)
	}
	for i, ch := range []<-chan outcome{suppressed, postponed} {
		v := await(ch)
		want := controller.AlertSuppressed
		if i == 1 {
			want = controller.AlertRetryWait
		}
		if v.err != nil || v.v.State != want || v.v.Attempts != 1 {
			t.Fatal("invocation window disposition", v)
		}
		details, e := s.ReadAlertDelivery(ctx, v.v.ID, 0, 10)
		if e != nil || len(details.Attempts) != 1 || details.Attempts[0].Result == nil || details.Attempts[0].Result.State != controller.DeliveryNotStarted {
			t.Fatal("truthful attempt", details, e)
		}
		if i == 1 && v.v.NextAt.Sub(end).Abs() > time.Microsecond {
			t.Fatal("overlap deferral", v.v.NextAt, end)
		}
	}
	if calls.Load() != before {
		t.Fatal("maintenance invoked provider")
	}
	if v := test(muted, "explicit-during-window", 3*time.Second); v.err != nil || v.v.State != controller.DeliveryDelivered {
		t.Fatal("explicit test should bypass window", v)
	}
	time.Sleep(max(0, time.Until(end)) + 25*time.Millisecond)
	if v, e := s.RunAlertDeliveryOnce(ctx, r, deferred, backoff, 5*time.Second); e != nil || v.State != controller.DeliveryDelivered || v.Attempts != 2 {
		t.Fatal("deferred obligation did not resume", v, e)
	}
	if v, e := s.RunAlertDeliveryOnce(ctx, r, muted, backoff, 5*time.Second); e != nil || v.ID != "" || calls.Load() != before+2 {
		t.Fatal("suppression replayed", v, e)
	}
	t.Log("ALERT_INVOCATION_WINDOW_PASS committed intents before window, actual ledger lock, suppression/overlap deferral, not_started evidence, explicit test and deferred resume")
}
