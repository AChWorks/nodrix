package controller

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type AlertDelivery struct {
	ID, Activation, Channel, DestinationKey, WriterGeneration string
	Message                                                   AlertMessage
	State, Reason                                             string
	Attempts                                                  int64
	NextAt, CreatedAt, UpdatedAt                              time.Time
	LastResolution                                            *AlertResolution `json:",omitempty"`
	ProviderRetryUntil                                        *time.Time       `json:",omitempty"`
}
type AlertSendResult struct {
	State                    string
	Stage                    string
	HTTPStatus, ProviderCode int
	Retryable                bool
	RetryAfterSeconds        *int64 `json:",omitempty"`
	ReceiptID                string `json:",omitempty"`
}
type AlertAttempt struct {
	Attempt    int64
	StartedAt  time.Time
	FinishedAt *time.Time
	Result     *AlertSendResult
}
type AlertChannel interface {
	Destination() AlertDestination
	Send(context.Context, AlertMessage) AlertSendResult
}
type AlertBackoff struct {
	Initial, Maximum time.Duration
}

func (p AlertBackoff) Validate() error {
	if p.Initial <= 0 || p.Maximum < p.Initial {
		return diagnostic.Known("alert.backoff", "validation", errors.New("positive initial and maximum retry delays required"))
	}
	return nil
}
func alertProviderDelay(seconds int64) time.Duration {
	if seconds <= 0 {
		return 0
	}
	if seconds > math.MaxInt64/int64(time.Second) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(seconds) * time.Second
}
func (p AlertBackoff) delay(attempt int64, provider *int64) time.Duration {
	d := p.Initial
	for i := int64(1); i < attempt && d < p.Maximum; i++ {
		if d > p.Maximum/2 {
			d = p.Maximum
		} else {
			d *= 2
		}
	}
	if provider != nil {
		d = max(d, alertProviderDelay(*provider))
	}
	return d
}
func validAlertResult(r AlertSendResult) bool {
	if !incidentText(r.Stage) || (r.RetryAfterSeconds != nil && *r.RetryAfterSeconds < 0) {
		return false
	}
	switch r.State {
	case DeliveryDelivered:
		return !r.Retryable && r.RetryAfterSeconds == nil && incidentText(r.ReceiptID)
	case DeliveryRejected, DeliveryNotStarted:
		return r.ReceiptID == "" && (r.RetryAfterSeconds == nil || r.Retryable)
	case DeliveryOutcomeUnknown:
		return !r.Retryable && r.ReceiptID == ""
	}
	return false
}
func (s *Store) alertWriter(ctx context.Context, tx pgx.Tx) error {
	if err := requireDurableCommit(ctx, tx); err != nil {
		return diagnostic.Wrap("alert.durable_commit", err)
	}
	var writer string
	if err := tx.QueryRow(ctx, "SELECT writer_generation FROM controller_identity WHERE singleton FOR SHARE").Scan(&writer); err != nil {
		return diagnostic.Wrap("alert.writer", err)
	}
	if writer != s.writerGeneration {
		return diagnostic.Known("alert.writer", "conflict", ErrConflict)
	}
	return nil
}
func (s *Store) insertAlerts(ctx context.Context, tx pgx.Tx, alerts []alertAdmission) error {
	for _, a := range alerts {
		if err := s.insertAlert(ctx, tx, a, false); err != nil {
			return err
		}
	}
	return nil
}
func (s *Store) insertAlert(ctx context.Context, tx pgx.Tx, a alertAdmission, test bool) error {
	m := a.Message
	var policy, rev, domain, sequence any
	if !test {
		policy, rev, domain, sequence = m.Policy, m.Revision, m.Domain, m.Sequence
	}
	tag, err := tx.Exec(ctx, `INSERT INTO alert_deliveries(id,activation,channel,destination_key,writer_generation,policy_id,revision,domain_key,sequence,message,state,reason,next_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) ON CONFLICT(id) DO NOTHING`,
		m.ID, a.Activation, a.Destination.ID, a.Destination.Key, s.writerGeneration, policy, rev, domain, sequence, m, a.State, alertWindowReason(a.State), a.NextAt)
	if err != nil {
		return diagnostic.Wrap("alert.admit", err)
	}
	if tag.RowsAffected() == 0 && !test {
		return diagnostic.Known("alert.duplicate_admission", "integrity", errors.New("duplicate new alert obligation"))
	}
	return nil
}
func alertWindowReason(state string) string {
	switch state {
	case AlertSuppressed:
		return "maintenance_suppressed"
	case AlertRetryWait:
		return "maintenance_deferred"
	default:
		return ""
	}
}

const alertFields = "id,activation,channel,destination_key,writer_generation,message,state,reason,attempts,next_at,created_at,updated_at,last_resolution,policy_id,revision,domain_key,sequence,provider_retry_until"

func scanAlertDelivery(row interface{ Scan(...any) error }) (AlertDelivery, error) {
	var v AlertDelivery
	var policy, revision, domain *string
	var sequence *int64
	err := row.Scan(&v.ID, &v.Activation, &v.Channel, &v.DestinationKey, &v.WriterGeneration, &v.Message, &v.State, &v.Reason, &v.Attempts, &v.NextAt, &v.CreatedAt, &v.UpdatedAt, &v.LastResolution, &policy, &revision, &domain, &sequence, &v.ProviderRetryUntil)
	if err != nil {
		return v, err
	}
	if v.Message.ID != v.ID || !protocol.ValidDigest(v.ID) || !protocol.ValidDigest(v.DestinationKey) || !protocol.ValidWriterGeneration(v.WriterGeneration) ||
		!incidentText(v.Activation) || !incidentText(v.Channel) || !protocol.ValidID(v.Message.Epoch) || v.Attempts < 0 || !validAlertDeliveryState(v.State) ||
		v.CreatedAt.IsZero() || v.UpdatedAt.IsZero() || v.NextAt.IsZero() || v.Message.ObservedAt.IsZero() {
		return v, diagnostic.Known("alert.read_identity", "integrity", errors.New("invalid durable alert identity"))
	}
	if v.Attempts == 0 && (v.State == AlertSending || v.State == DeliveryDelivered || v.State == DeliveryRejected || v.State == DeliveryOutcomeUnknown) {
		return v, diagnostic.Known("alert.read_attempt_state", "integrity", errors.New("effect state has no durable attempt"))
	}
	if v.Message.Event == "test" {
		if v.Message.Path != nil || v.Message.Policy != "" || v.Message.Sequence != 0 || v.Message.AdmittedAfterSequence != 0 || !incidentText(v.Message.TestRequest) || v.ID != alertDigest(struct{ Epoch, Writer, Activation, Channel, Destination, Request string }{v.Message.Epoch, v.WriterGeneration, v.Activation, v.Channel, v.DestinationKey, v.Message.TestRequest}) || policy != nil || revision != nil || domain != nil || sequence != nil {
			return v, diagnostic.Known("alert.read_test", "integrity", errors.New("test alert has incident identity"))
		}
	} else {
		m := v.Message
		if policy == nil || revision == nil || domain == nil || sequence == nil || *policy != m.Policy || *revision != m.Revision || *domain != m.Domain || *sequence != m.Sequence {
			return v, diagnostic.Known("alert.read_transition", "integrity", errors.New("notification references a different ledger transition"))
		}
		if !validAlertEvent(m.Event) || !incidentText(m.Policy) || !incidentText(m.Revision) || !protocol.ValidDigest(m.Domain) || !protocol.ValidDigest(m.Incident) || m.Sequence <= 0 || m.AdmittedAfterSequence < 0 || m.Sequence <= m.AdmittedAfterSequence || m.TestRequest != "" ||
			!protocol.ValidID(m.Node) || protocol.TelemetryKind(m.Resource) != protocol.TelemetryProbe || !incidentText(m.Severity) || !incidentText(m.Reason) ||
			v.ID != alertDigest(struct {
				Epoch, Policy, Revision, Domain, Channel, Destination string
				Sequence                                              int64
			}{m.Epoch, m.Policy, m.Revision, m.Domain, v.Channel, v.DestinationKey, m.Sequence}) {
			return v, diagnostic.Known("alert.read_message", "integrity", errors.New("invalid incident notification identity"))
		}
	}
	return v, nil
}
func validAlertDeliveryState(v string) bool {
	switch v {
	case AlertQueued, AlertRetryWait, AlertSending, DeliveryDelivered, DeliveryRejected, DeliveryOutcomeUnknown, AlertSuppressed, AlertHeld, AlertDismissed:
		return true
	}
	return false
}

// Test admission is explicit, deduplicated by caller ID and independently
// selected loaded destination. No historical transition is read.
func (s *Store) EnqueueAlertTest(ctx context.Context, r AlertRouting, channel, requestID string) (AlertDelivery, error) {
	d, ok := r.destination(channel)
	if err := r.Validate(); err != nil || !ok || !incidentText(requestID) {
		return AlertDelivery{}, diagnostic.Known("alert.test", "validation", errors.New("select a configured channel and stable test ID"))
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return AlertDelivery{}, diagnostic.Wrap("alert.test.begin", err)
	}
	defer tx.Rollback(ctx)
	if err = s.alertWriter(ctx, tx); err != nil {
		return AlertDelivery{}, err
	}
	var at time.Time
	if err = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&at); err != nil {
		return AlertDelivery{}, err
	}
	m := AlertMessage{ID: alertDigest(struct{ Epoch, Writer, Activation, Channel, Destination, Request string }{s.epoch, s.writerGeneration, r.Activation, d.ID, d.Key, requestID}), Epoch: s.epoch, Event: "test", Reason: "operator_test", ObservedAt: at, TestRequest: requestID}
	if err = s.insertAlert(ctx, tx, alertAdmission{Activation: r.Activation, Destination: d, Message: m, State: AlertQueued, NextAt: at}, true); err != nil {
		return AlertDelivery{}, err
	}
	v, err := scanAlertDelivery(tx.QueryRow(ctx, "SELECT "+alertFields+" FROM alert_deliveries WHERE id=$1", m.ID))
	if err != nil {
		return v, err
	}
	if v.Activation != r.Activation || v.Channel != d.ID || v.DestinationKey != d.Key || v.WriterGeneration != s.writerGeneration || v.Message.Event != "test" {
		return v, diagnostic.Known("alert.test.identity", "conflict", ErrConflict)
	}
	return v, diagnostic.Wrap("alert.test.commit", tx.Commit(ctx))
}

type claimedAlert struct {
	Delivery AlertDelivery
	Token    string
}

// Commit an attempt intent before doing any provider IO. Concurrent
// workers skip locked rows; never automatically reclaim a sending row.
func (s *Store) claimAlert(ctx context.Context, conn *pgxpool.Conn, r AlertRouting, channel AlertChannel, targetID string) (v AlertDelivery, claim []claimedAlert, err error) {
	d := channel.Destination()
	tx, err := conn.Begin(ctx)
	if err != nil {
		return v, nil, diagnostic.Wrap("alert.claim.begin", err)
	}
	defer tx.Rollback(ctx)
	if err = s.alertWriter(ctx, tx); err != nil {
		return v, nil, err
	}
	var at time.Time
	if err = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&at); err != nil {
		return v, nil, err
	}
	v, err = scanAlertDelivery(tx.QueryRow(ctx, "SELECT "+alertFields+` FROM alert_deliveries
WHERE writer_generation=$1 AND activation=$2 AND channel=$3 AND destination_key=$4
AND state IN ('queued','retry_wait') AND next_at<=$5
AND ($6='' OR (id=$6 AND message->>'Event'='test'))
AND NOT EXISTS(SELECT 1 FROM alert_deliveries throttled WHERE throttled.destination_key=$4 AND throttled.provider_retry_until>$5)
ORDER BY next_at,id FOR UPDATE SKIP LOCKED LIMIT 1`, s.writerGeneration, r.Activation, d.ID, d.Key, at, targetID))
	if errors.Is(err, pgx.ErrNoRows) {
		return AlertDelivery{}, nil, nil
	}
	if err != nil {
		return v, nil, diagnostic.Wrap("alert.claim.read", err)
	}
	if v.Message.Epoch != s.epoch {
		return v, nil, diagnostic.Known("alert.claim.epoch", "conflict", ErrConflict)
	}
	// Claim a candidate row before trying the recipient lock. A worker
	// with no eligible row must not contend with the handoff between
	// another worker's committed intent and provider invocation. Never
	// wait behind a recipient lock while holding the candidate row.
	var available bool
	if err = tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(hashtextextended('nodrix-alert:'||$1,0))", d.Key).Scan(&available); err != nil {
		return v, nil, diagnostic.Wrap("alert.claim.destination_lock", err)
	}
	if !available {
		return AlertDelivery{}, nil, nil
	}
	// Another invocation may have finished and recorded a provider delay
	// between candidate selection and acquiring the recipient lock.
	var delayed bool
	if err = tx.QueryRow(ctx, "SELECT clock_timestamp(),EXISTS(SELECT 1 FROM alert_deliveries WHERE destination_key=$1 AND provider_retry_until>clock_timestamp())", d.Key).Scan(&at, &delayed); err != nil {
		return v, nil, diagnostic.Wrap("alert.claim.provider_delay", err)
	}
	if delayed {
		return AlertDelivery{}, nil, nil
	}
	state, next := r.window(d.ID, v.Message, at)
	reason := alertWindowReason(state)
	if !r.matches(d.ID, v.Message) {
		state, reason, next = AlertHeld, "routing_selection_changed", at
	}
	if state != AlertQueued {
		if _, err = tx.Exec(ctx, "UPDATE alert_deliveries SET state=$2,reason=$3,next_at=$4,updated_at=$5 WHERE id=$1", v.ID, state, reason, next, at); err != nil {
			return v, nil, err
		}
		v.State, v.Reason, v.NextAt, v.UpdatedAt = state, reason, next, at
		return v, nil, diagnostic.Wrap("alert.claim.defer", tx.Commit(ctx))
	}
	batch, err := matchingPathDeliveries(ctx, tx, r, channel, v, at)
	if err != nil {
		return v, nil, err
	}
	for _, item := range batch {
		a, e := recordAlertIntent(ctx, tx, item, at)
		if e != nil {
			return v, nil, e
		}
		claim = append(claim, a)
	}
	if err = tx.Commit(ctx); err != nil {
		return v, nil, diagnostic.Wrap("alert.claim.commit", err)
	}
	return claim[0].Delivery, claim, nil
}
func recordAlertIntent(ctx context.Context, tx pgx.Tx, v AlertDelivery, at time.Time) (claimedAlert, error) {
	if v.Attempts == math.MaxInt64 {
		return claimedAlert{}, diagnostic.Known("alert.claim.attempt", "capacity", errors.New("attempt sequence exhausted"))
	}
	var err error
	token := diagnostic.NewRequestID()
	v.Attempts++
	if _, err = tx.Exec(ctx, "INSERT INTO alert_delivery_attempts(delivery_id,attempt,token,started_at) VALUES($1,$2,$3,$4)", v.ID, v.Attempts, token, at); err != nil {
		return claimedAlert{}, diagnostic.Wrap("alert.claim.intent", err)
	}
	if _, err = tx.Exec(ctx, "UPDATE alert_deliveries SET state='sending',reason='attempt_committed',attempts=$2,updated_at=$3 WHERE id=$1", v.ID, v.Attempts, at); err != nil {
		return claimedAlert{}, err
	}
	v.State, v.Reason, v.UpdatedAt = AlertSending, "attempt_committed", at
	return claimedAlert{Delivery: v, Token: token}, nil
}

// Hold the exact row and current writer fence while the bounded provider
// invocation is active. A deliberate manual reconciliation cannot race a
// running attempt; if it wins before invocation, the token check prevents
// the old worker from sending. The prior committed intent survives crash.
func (s *Store) sendClaimedAlert(ctx context.Context, conn *pgxpool.Conn, r AlertRouting, claims []claimedAlert, channel AlertChannel, backoff AlertBackoff, completionTimeout time.Duration) (v AlertDelivery, err error) {
	v = claims[0].Delivery
	// A canceled generation can still record that invocation did not
	// start, within the existing completion budget.
	setup, stopSetup := context.WithTimeout(context.WithoutCancel(ctx), completionTimeout)
	defer stopSetup()
	tx, err := conn.Begin(setup)
	if err != nil {
		return v, diagnostic.Wrap("alert.send.begin", err)
	}
	defer tx.Rollback(setup)
	if err = s.alertWriter(setup, tx); err != nil {
		return v, err
	}
	// Serialize invocations to the same configured recipient, even
	// across Store processes. A prior explicit provider delay can have
	// been recorded after this row's durable claim.
	var available bool
	if err = tx.QueryRow(setup, "SELECT pg_try_advisory_xact_lock(hashtextextended('nodrix-alert:'||$1,0))", v.DestinationKey).Scan(&available); err != nil {
		return v, diagnostic.Wrap("alert.send.destination_lock", err)
	}
	batch := make([]AlertDelivery, 0, len(claims))
	for _, c := range claims {
		actual, e := s.verifyAlertIntent(setup, tx, r, c, channel)
		if e != nil {
			// An operator may already have reconciled one intent. Never
			// invoke it or strand the independent remaining intents.
			if errors.Is(e, ErrConflict) {
				continue
			}
			return v, e
		}
		batch = append(batch, actual)
	}
	if len(batch) == 0 {
		return v, diagnostic.Known("alert.send.intent", "conflict", ErrConflict)
	}
	// Recheck using the database clock after all potentially blocking
	// acquisition and ledger checks. A committed intent is not permission
	// to invoke during a newly active maintenance window.
	var providerGate *time.Time
	var invocationAt time.Time
	if err = tx.QueryRow(setup, "SELECT max(provider_retry_until),clock_timestamp() FROM alert_deliveries WHERE destination_key=$1 AND provider_retry_until>clock_timestamp()", v.DestinationKey).Scan(&providerGate, &invocationAt); err != nil {
		return v, diagnostic.Wrap("alert.send.provider_delay", err)
	}
	type decision struct {
		state, reason string
		until         time.Time
	}
	decisions := make([]decision, len(batch))
	var eligible []AlertMessage
	for i, item := range batch {
		state, until := r.window(item.Channel, item.Message, invocationAt)
		reason := alertWindowReason(state)
		if !r.matches(item.Channel, item.Message) {
			state, reason = AlertHeld, "routing_selection_changed"
		}
		decisions[i] = decision{state, reason, until}
		if state == AlertQueued {
			eligible = append(eligible, item.Message)
		}
	}
	result := AlertSendResult{State: DeliveryNotStarted, Stage: "canceled_before_invocation", Retryable: true}
	switch {
	case !available:
		result.Stage = "recipient_busy_before_invocation"
	case providerGate != nil:
		result.Stage = "provider_delay_observed_before_invocation"
	case ctx.Err() == nil && len(eligible) > 0:
		if len(eligible) == 1 {
			result = channel.Send(ctx, eligible[0])
		} else {
			result = channel.(*telegramAlertChannel).sendText(ctx, telegramPathText(eligible))
		}
	}
	if !validAlertResult(result) {
		result = AlertSendResult{State: DeliveryOutcomeUnknown, Stage: "invalid_adapter_evidence"}
	}
	// Preserve the completion even if the provider request timed out,
	// using the caller's existing bounded completion budget. No retry
	// is performed when acknowledgement is missing or contradictory.
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), completionTimeout)
	defer cancel()
	var at time.Time
	if err = tx.QueryRow(finish, "SELECT clock_timestamp()").Scan(&at); err != nil {
		return v, diagnostic.Wrap("alert.send.completion_clock", err)
	}
	for i, item := range batch {
		d := decisions[i]
		evidence := result
		if d.state != AlertQueued {
			evidence = AlertSendResult{State: DeliveryNotStarted, Stage: d.reason, Retryable: d.state == AlertRetryWait}
		}
		recorded, e := recordAlertResult(finish, tx, item, evidence, at, d.state, d.until, providerGate, backoff)
		if e != nil {
			return v, e
		}
		if i == 0 {
			v = recorded
		}
	}
	if err = tx.Commit(finish); err != nil {
		return v, diagnostic.Wrap("alert.send.commit", err)
	}
	return v, nil
}

func (s *Store) verifyAlertIntent(ctx context.Context, tx pgx.Tx, r AlertRouting, c claimedAlert, channel AlertChannel) (AlertDelivery, error) {
	v := c.Delivery
	actual, err := scanAlertDelivery(tx.QueryRow(ctx, "SELECT "+alertFields+" FROM alert_deliveries WHERE id=$1 FOR UPDATE", v.ID))
	if err != nil {
		return v, err
	}
	if actual.State != AlertSending || actual.Attempts != v.Attempts || actual.WriterGeneration != s.writerGeneration || actual.Activation != v.Activation || actual.Activation != r.Activation || actual.DestinationKey != channel.Destination().Key || actual.Channel != channel.Destination().ID {
		return actual, diagnostic.Known("alert.send.intent", "conflict", ErrConflict)
	}
	var token string
	var unfinished bool
	if err = tx.QueryRow(ctx, "SELECT token,finished_at IS NULL FROM alert_delivery_attempts WHERE delivery_id=$1 AND attempt=$2", v.ID, v.Attempts).Scan(&token, &unfinished); err != nil {
		return v, err
	}
	if token != c.Token || !unfinished {
		return v, diagnostic.Known("alert.send.attempt", "conflict", ErrConflict)
	}
	if actual.Message.Event != "test" {
		var definition incidentDefinition
		var event IncidentTransition
		var eventRaw []byte
		m := actual.Message
		err = tx.QueryRow(ctx, `SELECT p.definition,t.event FROM incident_transitions t JOIN incident_policy_revisions p USING(policy_id,revision)
WHERE t.policy_id=$1 AND t.revision=$2 AND t.domain_key=$3 AND t.sequence=$4`, m.Policy, m.Revision, m.Domain, m.Sequence).Scan(&definition, &eventRaw)
		if err != nil {
			return actual, diagnostic.Wrap("alert.send.ledger", err)
		}
		if err = json.Unmarshal(eventRaw, &event); err != nil {
			return actual, diagnostic.Wrap("alert.send.ledger_decode", err)
		}
		event.Sequence = m.Sequence
		if definition.ProbeHealth == nil || definition.ProbeHealth.Validate() != nil || !validSampledTransition(event, *definition.ProbeHealth) ||
			definition.Epoch != m.Epoch || definition.Node != m.Node || definition.Resource != m.Resource || definition.ProbeHealth.Severity != m.Severity ||
			!samePathEvidence(event.Path, m.Path) || alertEvent(event) != m.Event || event.IncidentID != m.Incident || event.Reason != m.Reason || !event.SnapshotAt.Equal(m.ObservedAt) {
			return actual, diagnostic.Known("alert.send.ledger", "integrity", errors.New("notification differs from committed sampled transition"))
		}
	}
	return actual, nil
}

func recordAlertResult(finish context.Context, tx pgx.Tx, v AlertDelivery, result AlertSendResult, at time.Time, disposition string, deferredUntil time.Time, providerGate *time.Time, backoff AlertBackoff) (AlertDelivery, error) {
	next, state := at, result.State
	if disposition != AlertQueued {
		state = disposition
		if disposition == AlertRetryWait {
			if deferredUntil.After(next) {
				next = deferredUntil
			}
			if providerGate != nil && providerGate.After(next) {
				next = *providerGate
			}
		}
	} else if result.Retryable && (state == DeliveryNotStarted || state == DeliveryRejected) {
		state = AlertRetryWait
		next = at.Add(backoff.delay(v.Attempts, result.RetryAfterSeconds))
		if providerGate != nil && providerGate.After(next) {
			next = *providerGate
		}
	} else if state == DeliveryNotStarted {
		state = DeliveryRejected
	}
	tag, err := tx.Exec(finish, "UPDATE alert_delivery_attempts SET finished_at=$3,result=$4 WHERE delivery_id=$1 AND attempt=$2 AND finished_at IS NULL", v.ID, v.Attempts, at, result)
	if err != nil {
		return v, diagnostic.Wrap("alert.send.record_attempt", err)
	}
	if tag.RowsAffected() != 1 {
		return v, diagnostic.Known("alert.send.record_attempt", "conflict", ErrConflict)
	}
	var providerUntil *time.Time
	if result.Retryable && result.RetryAfterSeconds != nil && *result.RetryAfterSeconds > 0 {
		// Persist the observed provider delay across other queued
		// messages and activation changes for this exact destination.
		until := at.Add(alertProviderDelay(*result.RetryAfterSeconds))
		providerUntil = &until
	}
	if _, err = tx.Exec(finish, "UPDATE alert_deliveries SET state=$2,reason=$3,next_at=$4,updated_at=$5,provider_retry_until=$6 WHERE id=$1", v.ID, state, result.Stage, next, at, providerUntil); err != nil {
		return v, diagnostic.Wrap("alert.send.record_delivery", err)
	}
	v.State, v.Reason, v.NextAt, v.UpdatedAt, v.ProviderRetryUntil = state, result.Stage, next, at, providerUntil
	return v, nil
}

func (s *Store) RunAlertDeliveryOnce(ctx context.Context, r AlertRouting, channel AlertChannel, backoff AlertBackoff, completionTimeout time.Duration) (AlertDelivery, error) {
	return s.runAlertDeliveryOnce(ctx, r, channel, backoff, completionTimeout, "")
}

// Target an explicitly admitted test only; never opportunistically send
// unrelated queued incident alerts from a test command.
func (s *Store) RunAlertTestOnce(ctx context.Context, r AlertRouting, channel AlertChannel, backoff AlertBackoff, completionTimeout time.Duration, requestID string) (AlertDelivery, error) {
	if channel == nil {
		return AlertDelivery{}, errHistoryQuery
	}
	d, err := s.EnqueueAlertTest(ctx, r, channel.Destination().ID, requestID)
	if err != nil {
		return d, err
	}
	if d.DestinationKey != channel.Destination().Key {
		return d, diagnostic.Known("alert.test.channel", "conflict", ErrConflict)
	}
	v, err := s.runAlertDeliveryOnce(ctx, r, channel, backoff, completionTimeout, d.ID)
	if err != nil || v.ID != "" {
		return v, err
	}
	current, err := s.ReadAlertDelivery(ctx, d.ID, 0, 1)
	return current.Delivery, err
}

func (s *Store) runAlertDeliveryOnce(ctx context.Context, r AlertRouting, channel AlertChannel, backoff AlertBackoff, completionTimeout time.Duration, targetID string) (AlertDelivery, error) {

	if channel == nil || completionTimeout <= 0 {
		return AlertDelivery{}, errHistoryQuery
	}
	if err := r.Validate(); err != nil {
		return AlertDelivery{}, err
	}
	if err := backoff.Validate(); err != nil {
		return AlertDelivery{}, err
	}
	d := channel.Destination()
	selected, ok := r.destination(d.ID)
	if !ok || d != selected {
		return AlertDelivery{}, diagnostic.Known("alert.channel.selection", "conflict", ErrConflict)
	}
	// Reserve capacity and acquire the actual connection before claiming
	// anything. Both short claim and fenced send reuse this connection.
	select {
	case s.alertSlots <- struct{}{}:
		defer func() { <-s.alertSlots }()
	case <-ctx.Done():
		return AlertDelivery{}, diagnostic.Wrap("alert.capacity.wait", ctx.Err())
	}
	conn, err := s.alertDB.Acquire(ctx)
	if err != nil {
		return AlertDelivery{}, diagnostic.Wrap("alert.capacity.acquire", err)
	}
	defer conn.Release()
	v, c, err := s.claimAlert(ctx, conn, r, channel, targetID)
	if err != nil || c == nil {
		return v, err
	}
	return s.sendClaimedAlert(ctx, conn, r, c, channel, backoff, completionTimeout)
}

// Explicit operator reconciliation of uncertainty, never an automatic
// resend. The exact attempt number prevents an old UI/CLI response
// from overriding a newer delivery result. No assertion of delivery
// is manufactured from an operator dismissal.
type AlertResolution struct {
	Action                       string    `json:"action"`
	ExpectedAttempt              int64     `json:"expected_attempt"`
	AcknowledgePossibleDuplicate bool      `json:"acknowledge_possible_duplicate,omitempty"`
	Reason                       string    `json:"reason"`
	At                           time.Time `json:"at,omitempty"`
}

var errAlertDeliveryBusy = errors.New("alert delivery is busy; inspect and retry reconciliation after the active transaction finishes")

func (s *Store) ResolveAlertDelivery(ctx context.Context, id string, q AlertResolution) (v AlertDelivery, err error) {
	if !protocol.ValidDigest(id) || q.ExpectedAttempt < 0 || !incidentText(q.Reason) || !q.At.IsZero() || (q.Action != "retry" && q.Action != "dismiss") {
		return v, errHistoryQuery
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return v, err
	}
	defer tx.Rollback(ctx)
	if err = s.alertWriter(ctx, tx); err != nil {
		return v, err
	}
	// A provider invocation may hold this exact row for its entire
	// external IO. Never consume the management pool waiting for it.
	// Once acquired, retain all existing attempt and writer checks.
	v, err = scanAlertDelivery(tx.QueryRow(ctx, "SELECT "+alertFields+" FROM alert_deliveries WHERE id=$1 FOR UPDATE NOWAIT", id))
	if err != nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "55P03" {
			return v, diagnostic.WithDetail("alert.resolve.busy", "conflict", errAlertDeliveryBusy.Error(), errors.Join(ErrConflict, errAlertDeliveryBusy, err))
		}
		return v, diagnostic.Wrap("alert.resolve.lock_delivery", err)
	}
	if v.WriterGeneration != s.writerGeneration || v.Message.Epoch != s.epoch || v.Attempts != q.ExpectedAttempt || v.State == DeliveryDelivered || v.State == AlertDismissed {
		return v, diagnostic.Known("alert.resolve.identity", "conflict", ErrConflict)
	}
	uncertain := v.State == AlertSending || v.State == DeliveryOutcomeUnknown
	if uncertain && q.Action == "retry" && !q.AcknowledgePossibleDuplicate {
		return v, diagnostic.Known("alert.resolve.uncertain", "validation", errors.New("inspect the uncertain attempt; an explicit retry may duplicate a delivered message"))
	}
	if err = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&q.At); err != nil {
		return v, err
	}
	if v.State == AlertSending {
		result := AlertSendResult{State: DeliveryOutcomeUnknown, Stage: "operator_reconciled_unfinished_attempt"}
		tag, e := tx.Exec(ctx, "UPDATE alert_delivery_attempts SET finished_at=$3,result=$4 WHERE delivery_id=$1 AND attempt=$2 AND finished_at IS NULL", id, v.Attempts, q.At, result)
		if e != nil {
			return v, e
		}
		if tag.RowsAffected() != 1 {
			return v, diagnostic.Known("alert.resolve.attempt", "conflict", ErrConflict)
		}
	}
	next, state := q.At, AlertQueued
	if q.Action == "dismiss" {
		state = AlertDismissed
	} else if v.ProviderRetryUntil != nil && v.ProviderRetryUntil.After(next) {
		// Operator retry may accelerate local backoff or an edited
		// maintenance window, but does not disregard provider pacing.
		state, next = AlertRetryWait, *v.ProviderRetryUntil
	}
	if _, err = tx.Exec(ctx, "UPDATE alert_deliveries SET state=$2,reason=$3,next_at=$4,updated_at=$5,last_resolution=$6 WHERE id=$1", id, state, "operator_"+q.Action, next, q.At, q); err != nil {
		return v, err
	}
	v.State, v.Reason, v.NextAt, v.UpdatedAt, v.LastResolution = state, "operator_"+q.Action, next, q.At, &q
	return v, diagnostic.Wrap("alert.resolve.commit", tx.Commit(ctx))
}
