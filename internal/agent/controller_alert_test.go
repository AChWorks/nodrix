package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Native scheduled probe acquisition and actual mTLS intake come from
// the shared sampled fixture. All notification IO stays on loopback.
func testAlertingMTLS(t *testing.T, ctx context.Context, s, reopened *controller.Store, p controller.ProbeHealthPolicy, collect func(int) protocol.TelemetryPosition) {
	t.Helper()
	p.ID = "notification-fixture"
	p.Rule.OpenSamples, p.Rule.RecoverySamples = 1, 1
	p.Rule.OpenFor, p.Rule.RecoveryFor = 0, 0
	db, err := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	execSQL := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	var calls atomic.Int64
	var mode atomic.Value
	mode.Store("ok")
	received := make(chan string, 32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var m struct {
			ChatID string `json:"chat_id"`
			Text   string `json:"text"`
		}
		if r.URL.Path != "/bot777:fixture-notification-secret/sendMessage" || json.NewDecoder(r.Body).Decode(&m) != nil {
			t.Error("invalid fixture notification request")
			w.WriteHeader(400)
			return
		}
		id, e := strconv.ParseInt(m.ChatID, 10, 64)
		if e != nil {
			t.Error(e)
			w.WriteHeader(400)
			return
		}
		received <- m.Text
		switch mode.Load().(string) {
		case "rate":
			w.WriteHeader(429)
			io.WriteString(w, `{"ok":false,"error_code":429,"parameters":{"retry_after":1},"description":"fixture-notification-secret"}`)
		case "lost":
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
		default:
			fmt.Fprintf(w, `{"ok":true,"result":{"message_id":%d,"chat":{"id":%d}}}`, calls.Load(), id)
		}
	}))
	defer server.Close()
	token := filepath.Join(t.TempDir(), "bot")
	if err = os.WriteFile(token, []byte("777:fixture-notification-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	makeChannel := func(id, chat string) controller.AlertChannel {
		t.Helper()
		v, err := controller.NewTelegramAlertChannel(id, controller.TelegramAlertConfig{BaseURL: server.URL, BotID: 777, TokenFile: token, ChatID: chat}, server.Client())
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	primary := makeChannel("primary", "-101")
	muted := makeChannel("muted", "-102")
	deferred := makeChannel("deferred", "-103")
	match := controller.AlertMatch{Policy: p.ID, Revision: p.Revision, Node: p.Rule.Selection.Node, Severity: p.Rule.Severity, Events: []string{"open", "resolved"}}
	onlyOpen := match
	onlyOpen.Events = []string{"open"}
	r := controller.AlertRouting{Activation: "fixture-activation-a", Destinations: []controller.AlertDestination{primary.Destination(), muted.Destination(), deferred.Destination()}, Routes: []controller.AlertRoute{
		{Channel: "primary", Match: match}, {Channel: "primary", Match: match}, // overlapping routes must not duplicate
		{Channel: "muted", Match: onlyOpen}, {Channel: "deferred", Match: onlyOpen},
	}}
	backoff := controller.AlertBackoff{Initial: 10 * time.Millisecond, Maximum: 100 * time.Millisecond}
	evaluate := func() controller.ProbeHealthEvaluation {
		t.Helper()
		v, err := s.EvaluateProbeHealthPolicy(ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	// A manual historical/sampled decision from before explicit routing
	// must not be replayed, even though its selector matches all routes.
	evaluate()
	collect(503)
	old := evaluate()
	if len(old.Transitions) != 1 || old.Transitions[0].Event.State != "open" {
		t.Fatal("pre-activation fixture", old)
	}
	key := old.DomainKey
	list := func() []controller.AlertDelivery {
		t.Helper()
		v, err := s.ListAlertDeliveries(ctx, controller.AlertBrowseQuery{Policy: p.ID, Revision: p.Revision, Limit: 20})
		if err != nil {
			t.Fatal(err)
		}
		return v.Items
	}
	read := func(store *controller.Store, id string) controller.AlertDeliveryDetails {
		t.Helper()
		v, err := store.ReadAlertDelivery(ctx, id, 0, 20)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	timeline := func() controller.IncidentTimeline {
		t.Helper()
		v, err := s.ReadIncidentTimeline(ctx, controller.IncidentTimelineQuery{PolicyID: p.ID, Revision: p.Revision, DomainKey: key, Limit: 20})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	waitFor := func(what string, condition func() bool) {
		t.Helper()
		budget, finish := context.WithTimeout(ctx, 5*time.Second)
		defer finish()
		for budget.Err() == nil {
			if condition() {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("condition not reached", what, budget.Err())
	}
	start := func(routing controller.AlertRouting) func() {
		stop, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.RunProbeHealthPoliciesWithAlertsUntil(ctx, stop, []controller.ProbeHealthPolicy{p}, 10*time.Millisecond, 2*time.Second, &routing)
		}()
		halt := func() { cancel(); <-done }
		t.Cleanup(halt)
		return halt
	}
	halt := start(r)
	time.Sleep(25 * time.Millisecond)
	if len(list()) != 0 || len(timeline().Events) != 1 {
		t.Fatal("pre-activation history queued")
	}
	collect(200)
	waitFor("new recovery", func() bool { return len(list()) == 1 && len(timeline().Events) == 2 })
	halt()
	recovery := list()[0]
	if recovery.Channel != "primary" || recovery.Message.Event != "resolved" || recovery.Message.Sequence != 2 || recovery.Message.AdmittedAfterSequence != 1 || recovery.State != controller.AlertQueued || recovery.Attempts != 0 {
		t.Fatal("atomic recovery notification", recovery)
	}
	// Test delivery uses only its explicit selected row, not the older
	// queued incident. Repeating the same test ID is idempotent.
	runTest := func(id string) controller.AlertDelivery {
		t.Helper()
		v, err := s.RunAlertTestOnce(ctx, r, primary, backoff, 2*time.Second, id)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	test := runTest("fixture-test-one")
	if test.State != controller.DeliveryDelivered || test.Message.Event != "test" || !strings.Contains(<-received, "notification test") || read(s, recovery.ID).Delivery.State != controller.AlertQueued {
		t.Fatal("test dispatched unrelated alert", test)
	}
	before := calls.Load()
	if v := runTest("fixture-test-one"); v.ID != test.ID || v.Attempts != 1 || calls.Load() != before {
		t.Fatal("duplicate test effect", v)
	}
	run := func(store *controller.Store, routing controller.AlertRouting, channel controller.AlertChannel) controller.AlertDelivery {
		t.Helper()
		v, err := store.RunAlertDeliveryOnce(ctx, routing, channel, backoff, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	// A real explicit provider rejection is retryable, and RetryAfter
	// applies to other pending messages for the same destination.
	mode.Store("rate")
	rate := run(s, r, primary)
	if rate.ID != recovery.ID || rate.State != controller.AlertRetryWait || rate.ProviderRetryUntil == nil || rate.Attempts != 1 || !strings.Contains(<-received, "resolved") {
		t.Fatal("provider retry state", rate)
	}
	detail := read(s, recovery.ID)
	if len(detail.Attempts) != 1 || detail.Attempts[0].Result == nil || detail.Attempts[0].Result.ProviderCode != 429 || detail.Attempts[0].Result.RetryAfterSeconds == nil || *detail.Attempts[0].Result.RetryAfterSeconds != 1 {
		t.Fatal("provider retry evidence", detail)
	}
	before = calls.Load()
	secondTest := runTest("fixture-test-throttled")
	if secondTest.State != controller.AlertQueued || calls.Load() != before || run(s, r, primary).ID != "" {
		t.Fatal("provider delay bypassed", secondTest)
	}
	time.Sleep(max(0, time.Until(*rate.ProviderRetryUntil)) + 20*time.Millisecond)
	mode.Store("ok")
	if v := runTest("fixture-test-throttled"); v.State != controller.DeliveryDelivered || v.ID != secondTest.ID || !strings.Contains(<-received, "notification test") {
		t.Fatal("throttled test not delivered", v)
	}
	// Competing Stores can claim the same queue item only once.
	before = calls.Load()
	type attemptResult struct {
		v   controller.AlertDelivery
		err error
	}
	results := make(chan attemptResult, 2)
	for _, store := range []*controller.Store{s, reopened} {
		go func(store *controller.Store) {
			v, e := store.RunAlertDeliveryOnce(ctx, r, primary, backoff, 2*time.Second)
			results <- attemptResult{v, e}
		}(store)
	}
	delivered := 0
	for i := 0; i < 2; i++ {
		v := <-results
		if v.err != nil {
			t.Fatal(v.err)
		}
		if v.v.ID != "" {
			if v.v.ID != recovery.ID || v.v.State != controller.DeliveryDelivered || v.v.Attempts != 2 {
				t.Fatal(v.v)
			}
			delivered++
		}
	}
	if delivered != 1 || calls.Load() != before+1 || !strings.Contains(<-received, "resolved") {
		t.Fatal("duplicate or missing recovery delivery", delivered, calls.Load()-before)
	}
	// Concurrent explicit test requests to the same recipient must
	// serialize the provider effect and recheck the first 429's delay,
	// even if both intents were claimed before the provider replied.
	mode.Store("rate")
	before = calls.Load()
	testResults := make(chan attemptResult, 2)
	for _, requestID := range []string{"fixture-rate-a", "fixture-rate-b"} {
		go func(id string) {
			v, e := s.RunAlertTestOnce(ctx, r, primary, backoff, 2*time.Second, id)
			testResults <- attemptResult{v, e}
		}(requestID)
	}
	var delayed []controller.AlertDelivery
	var gate time.Time
	for i := 0; i < 2; i++ {
		result := <-testResults
		if result.err != nil || result.v.ID == "" || (result.v.State != controller.AlertRetryWait && result.v.State != controller.AlertQueued) {
			t.Fatal("concurrent provider delay", result.v, result.err)
		}
		delayed = append(delayed, result.v)
		if result.v.ProviderRetryUntil != nil && result.v.ProviderRetryUntil.After(gate) {
			gate = *result.v.ProviderRetryUntil
		}
	}
	if gate.IsZero() || calls.Load() != before+1 || !strings.Contains(<-received, "notification test") {
		t.Fatal("concurrent provider delay ignored", calls.Load()-before)
	}
	time.Sleep(max(0, time.Until(gate)) + 30*time.Millisecond)
	mode.Store("ok")
	for _, v := range delayed {
		if sent := runTest(v.Message.TestRequest); sent.State != controller.DeliveryDelivered || !strings.Contains(<-received, "notification test") {
			t.Fatal("concurrent delayed test recovery", sent)
		}
	}
	// Inject a write failure only in the disposable fixture. The sequence
	// is nontransactional proof that the failed outbox insert actually ran.
	execSQL(`CREATE SEQUENCE fixture_alert_admission_attempt;
CREATE FUNCTION fixture_alert_admission_fail() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN IF NEW.policy_id='notification-fixture' AND NEW.sequence=3 THEN PERFORM nextval('fixture_alert_admission_attempt'); RAISE EXCEPTION 'fixture outbox failure'; END IF; RETURN NEW; END $$;
CREATE TRIGGER fixture_alert_admission_fail BEFORE INSERT ON alert_deliveries FOR EACH ROW EXECUTE FUNCTION fixture_alert_admission_fail()`)
	now := time.Now()
	until := now.Add(3 * time.Second)
	r.Silences = []controller.AlertSilence{
		{Channel: "muted", From: now.Add(-time.Minute), Until: now.Add(time.Hour), Mode: "suppress"},
		{Channel: "deferred", From: now.Add(-time.Minute), Until: until, Mode: "defer"},
	}
	halt2 := start(r)
	collect(503)
	waitFor("failed outbox insert", func() bool {
		var called bool
		if err := db.QueryRow(ctx, "SELECT is_called FROM fixture_alert_admission_attempt").Scan(&called); err != nil {
			t.Fatal(err)
		}
		return called
	})
	if len(timeline().Events) != 2 || len(list()) != 1 {
		t.Fatal("outbox failure partially committed incident")
	}
	execSQL("DROP TRIGGER fixture_alert_admission_fail ON alert_deliveries; DROP FUNCTION fixture_alert_admission_fail(); DROP SEQUENCE fixture_alert_admission_attempt")
	waitFor("atomic opening and routed alerts", func() bool { return len(list()) == 4 && len(timeline().Events) == 3 })
	halt2()
	var opening, suppressed, postponed controller.AlertDelivery
	for _, v := range list() {
		if v.Message.Sequence == 3 {
			switch v.Channel {
			case "primary":
				opening = v
			case "muted":
				suppressed = v
			case "deferred":
				postponed = v
			}
		}
	}
	if opening.State != controller.AlertQueued || suppressed.State != controller.AlertSuppressed || postponed.State != controller.AlertRetryWait || !postponed.NextAt.Equal(until.Truncate(time.Microsecond)) && postponed.NextAt.Sub(until).Abs() > time.Microsecond || suppressed.Attempts != 0 {
		t.Fatal("maintenance routing", opening, suppressed, postponed)
	}
	if run(s, r, muted).ID != "" || run(s, r, deferred).ID != "" {
		t.Fatal("maintenance dispatch unexpectedly ran")
	}
	// Lost response is not a proven rejection. No automatic retry
	// across another Store, but the operator may deliberately reconcile.
	mode.Store("lost")
	unknown := run(s, r, primary)
	if unknown.ID != opening.ID || unknown.State != controller.DeliveryOutcomeUnknown || unknown.Attempts != 1 || !strings.Contains(<-received, "open") {
		t.Fatal("unknown effect", unknown)
	}
	before = calls.Load()
	if run(reopened, r, primary).ID != "" || calls.Load() != before {
		t.Fatal("unknown effect resent")
	}
	q := controller.AlertResolution{Action: "retry", ExpectedAttempt: 1, Reason: "fixture independently reviewed"}
	if _, err = s.ResolveAlertDelivery(ctx, opening.ID, q); err == nil {
		t.Fatal("unacknowledged uncertain resend")
	}
	q.AcknowledgePossibleDuplicate = true
	v, err := s.ResolveAlertDelivery(ctx, opening.ID, q)
	if err != nil || v.State != controller.AlertQueued || v.LastResolution == nil {
		t.Fatal(v, err)
	}
	mode.Store("ok")
	if v := run(reopened, r, primary); v.ID != opening.ID || v.State != controller.DeliveryDelivered || v.Attempts != 2 || !strings.Contains(<-received, "open") {
		t.Fatal("explicit retry", v)
	}
	detail = read(s, opening.ID)
	if len(detail.Attempts) != 2 || detail.Attempts[0].Result.State != controller.DeliveryOutcomeUnknown || detail.Attempts[1].Result.State != controller.DeliveryDelivered || detail.Delivery.LastResolution == nil {
		t.Fatal("attempt provenance lost", detail)
	}
	time.Sleep(max(0, time.Until(until)) + 20*time.Millisecond)
	if v := run(s, r, deferred); v.ID != postponed.ID || v.State != controller.DeliveryDelivered || !strings.Contains(<-received, "open") {
		t.Fatal("deferred delivery did not resume", v)
	}
	if run(s, r, muted).ID != "" || read(s, suppressed.ID).Delivery.State != controller.AlertSuppressed {
		t.Fatal("suppressed event replayed")
	}
	// Commit-loss after real acceptance must retain the durable intent,
	// never be mistaken for a failed send. A separate Store must not
	// reclaim it; an explicit dismissal preserves the unknown attempt.
	pending, err := s.EnqueueAlertTest(ctx, r, "primary", "fixture-commit-loss")
	if err != nil {
		t.Fatal(err)
	}
	execSQL(fmt.Sprintf(`CREATE FUNCTION fixture_alert_completion_fail() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN IF NEW.delivery_id='%s' THEN RAISE EXCEPTION 'fixture completion failure'; END IF; RETURN NEW; END $$;
CREATE TRIGGER fixture_alert_completion_fail BEFORE UPDATE ON alert_delivery_attempts FOR EACH ROW EXECUTE FUNCTION fixture_alert_completion_fail()`, pending.ID))
	before = calls.Load()
	if _, err = s.RunAlertTestOnce(ctx, r, primary, backoff, 2*time.Second, "fixture-commit-loss"); err == nil || calls.Load() != before+1 || !strings.Contains(<-received, "notification test") {
		t.Fatal("missing completion failure", err)
	}
	execSQL("DROP TRIGGER fixture_alert_completion_fail ON alert_delivery_attempts; DROP FUNCTION fixture_alert_completion_fail()")
	detail = read(reopened, pending.ID)
	if detail.Delivery.State != controller.AlertSending || len(detail.Attempts) != 1 || detail.Attempts[0].Result != nil {
		t.Fatal("lost intent evidence", detail)
	}
	before = calls.Load()
	if v := runTest("fixture-commit-loss"); v.State != controller.AlertSending || calls.Load() != before {
		t.Fatal("unfinished send reclaimed", v)
	}
	if run(reopened, r, primary).ID != "" || calls.Load() != before {
		t.Fatal("worker replayed unfinished attempt")
	}
	v, err = reopened.ResolveAlertDelivery(ctx, pending.ID, controller.AlertResolution{Action: "dismiss", ExpectedAttempt: 1, Reason: "fixture verified provider-side acceptance"})
	if err != nil || v.State != controller.AlertDismissed || read(s, pending.ID).Attempts[0].Result.State != controller.DeliveryOutcomeUnknown {
		t.Fatal("unfinished reconciliation", v, err)
	}
	// Safe owner-local history and attempt pagination, with no credential
	// or provider description in returned records.
	h := s.Local(2 * time.Second)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/v1/monitoring/alert-deliveries/"+opening.ID+"?limit=1", nil))
	var page controller.AlertDeliveryDetails
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Attempts) != 1 || page.NextAfterAttempt == nil || *page.NextAfterAttempt != 1 || bytes.Contains(w.Body.Bytes(), []byte("fixture-notification-secret")) {
		t.Fatal("owner notification details", w.Code, w.Body.String())
	}
	first, err := s.ListAlertDeliveries(ctx, controller.AlertBrowseQuery{Policy: p.ID, Limit: 2})
	if err != nil || len(first.Items) != 2 || first.NextCursor == "" {
		t.Fatal("alert list paging", first, err)
	}
	second, err := s.ListAlertDeliveries(ctx, controller.AlertBrowseQuery{Policy: p.ID, Limit: 2, Cursor: first.NextCursor})
	if err != nil || len(second.Items) != 2 || second.NextCursor != "" || second.Items[0].ID == first.Items[1].ID {
		t.Fatal("alert list continuation", second, err)
	}
	grouped, err := s.ListAlertDeliveries(ctx, controller.AlertBrowseQuery{Incident: opening.Message.Incident, Limit: 20})
	if err != nil || len(grouped.Items) != 3 {
		t.Fatal("incident delivery grouping", grouped, err)
	}
	for _, v := range grouped.Items {
		if v.Message.Incident != opening.Message.Incident {
			t.Fatal("unrelated incident grouped")
		}
	}
	// Changing activation or recipient cannot claim old pending rows.
	oldPending, err := s.EnqueueAlertTest(ctx, r, "primary", "fixture-old-activation")
	if err != nil {
		t.Fatal(err)
	}
	newer := r
	newer.Activation = "fixture-activation-b"
	before = calls.Load()
	if run(s, newer, primary).ID != "" || calls.Load() != before || read(s, oldPending.ID).Delivery.State != controller.AlertQueued {
		t.Fatal("activation scope crossed")
	}
	// Retired writer cannot enqueue or claim an effect.
	var writer string
	if err = db.QueryRow(ctx, "SELECT writer_generation FROM controller_identity WHERE singleton").Scan(&writer); err != nil {
		t.Fatal(err)
	}
	func() {
		execSQL("UPDATE controller_identity SET writer_generation=$1 WHERE singleton", protocol.Digest([]byte("alert-new-writer")))
		defer execSQL("UPDATE controller_identity SET writer_generation=$1 WHERE singleton", writer)
		if _, err := s.EnqueueAlertTest(ctx, r, "primary", "fixture-retired"); !errors.Is(err, controller.ErrConflict) {
			t.Fatal("retired admission", err)
		}
		if _, err := s.RunAlertDeliveryOnce(ctx, r, primary, backoff, 2*time.Second); !errors.Is(err, controller.ErrConflict) || calls.Load() != before {
			t.Fatal("retired dispatch", err)
		}
	}()
	t.Log("ALERT_DELIVERY_MTLS_PASS no replay, atomic incident/outbox rollback, exact scope/dedup, real local Telegram test/recovery, provider delay, competing claims, maintenance suppress/defer, explicit uncertain retry, commit-loss intent, paging and writer/activation fence")
}
