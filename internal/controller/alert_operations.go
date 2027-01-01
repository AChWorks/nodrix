package controller

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

type AlertBrowseQuery struct {
	Channel, Policy, Revision, State, Incident, Cursor string
	Limit                                              int64
}

func (q AlertBrowseQuery) valid() bool {
	return (q.Channel == "" || incidentText(q.Channel)) && (q.Policy == "" || incidentText(q.Policy)) &&
		(q.Revision == "" || incidentText(q.Revision)) && (q.State == "" || validAlertDeliveryState(q.State)) && (q.Incident == "" || protocol.ValidDigest(q.Incident)) && q.Limit > 0 && q.Limit < math.MaxInt64
}
func AlertBrowseQueryFields() []string {
	return []string{"channel", "policy", "revision", "state", "incident", "cursor", "limit"}
}

func ParseAlertBrowseQuery(raw string) (AlertBrowseQuery, error) {
	v, err := historyValues(raw, AlertBrowseQueryFields()...)
	if err != nil {
		return AlertBrowseQuery{}, err
	}
	limit, err := historyLimit(v)
	q := AlertBrowseQuery{Channel: v.Get("channel"), Policy: v.Get("policy"), Revision: v.Get("revision"), State: v.Get("state"), Incident: v.Get("incident"), Cursor: v.Get("cursor"), Limit: limit}
	if err != nil || !q.valid() {
		return q, errHistoryQuery
	}
	return q, nil
}

type alertBrowsePosition struct {
	Epoch, Channel, Policy, Revision, State, Incident, LastID string
	LastAt                                                    time.Time
}

func (s *Store) ListAlertDeliveries(ctx context.Context, q AlertBrowseQuery) (BrowsePage[AlertDelivery], error) {
	out := BrowsePage[AlertDelivery]{Epoch: s.epoch, WriterGeneration: s.writerGeneration, Items: []AlertDelivery{}}
	if !q.valid() {
		return out, errHistoryQuery
	}
	pos := alertBrowsePosition{Epoch: s.epoch, Channel: q.Channel, Policy: q.Policy, Revision: q.Revision, State: q.State, Incident: q.Incident}
	if q.Cursor != "" {
		var old alertBrowsePosition
		if cursorDecode(q.Cursor, &old) != nil || !protocol.ValidDigest(old.LastID) || old.LastAt.IsZero() {
			return out, errHistoryQuery
		}
		check := old
		check.LastAt = time.Time{}
		check.LastID = ""
		if check != pos {
			return out, errHistoryQuery
		}
		pos = old
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	out.AsOf = at
	rows, err := tx.Query(ctx, "SELECT "+alertFields+` FROM alert_deliveries
WHERE message->>'Epoch'=$1 AND ($2='' OR channel=$2) AND ($3='' OR policy_id=$3) AND ($4='' OR revision=$4)
AND ($5='' OR state=$5) AND ($6='' OR (created_at,id)<($7,$6)) AND ($8='' OR message->>'Incident'=$8)
ORDER BY created_at DESC,id DESC LIMIT $9`, s.epoch, q.Channel, q.Policy, q.Revision, q.State, pos.LastID, pos.LastAt, q.Incident, q.Limit+1)
	if err != nil {
		return out, diagnostic.Wrap("alert.list", err)
	}
	defer rows.Close()
	for rows.Next() {
		if int64(len(out.Items)) == q.Limit {
			last := out.Items[len(out.Items)-1]
			pos.LastAt, pos.LastID = last.CreatedAt, last.ID
			out.NextCursor, err = cursorEncode(pos)
			if err != nil {
				return out, err
			}
			break
		}
		v, e := scanAlertDelivery(rows)
		if e != nil {
			return out, diagnostic.Wrap("alert.list.decode", e)
		}
		out.Items = append(out.Items, v)
	}
	return out, rows.Err()
}

type AlertDeliveryDetails struct {
	AsOf             time.Time
	Delivery         AlertDelivery
	CurrentWriter    bool
	Attempts         []AlertAttempt
	NextAfterAttempt *int64 `json:",omitempty"`
}

func (s *Store) ReadAlertDelivery(ctx context.Context, id string, after, limit int64) (AlertDeliveryDetails, error) {
	out := AlertDeliveryDetails{Attempts: []AlertAttempt{}}
	if !protocol.ValidDigest(id) || after < 0 || limit <= 0 || limit == math.MaxInt64 {
		return out, errHistoryQuery
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	out.AsOf = at
	out.Delivery, err = scanAlertDelivery(tx.QueryRow(ctx, "SELECT "+alertFields+" FROM alert_deliveries WHERE id=$1", id))
	if errors.Is(err, pgx.ErrNoRows) {
		return out, diagnostic.Known("alert.read", "not_found", err)
	}
	if err != nil {
		return out, diagnostic.Wrap("alert.read", err)
	}
	if out.Delivery.Message.Epoch != s.epoch {
		return out, diagnostic.Known("alert.read.epoch", "conflict", ErrConflict)
	}
	var writer string
	if err = tx.QueryRow(ctx, "SELECT writer_generation FROM controller_identity WHERE singleton").Scan(&writer); err != nil {
		return out, err
	}
	out.CurrentWriter = writer == s.writerGeneration && writer == out.Delivery.WriterGeneration
	rows, err := tx.Query(ctx, "SELECT attempt,started_at,finished_at,result FROM alert_delivery_attempts WHERE delivery_id=$1 AND attempt>$2 ORDER BY attempt LIMIT $3", id, after, limit+1)
	if err != nil {
		return out, diagnostic.Wrap("alert.attempts", err)
	}
	defer rows.Close()
	for rows.Next() {
		var v AlertAttempt
		if err = rows.Scan(&v.Attempt, &v.StartedAt, &v.FinishedAt, &v.Result); err != nil {
			return out, diagnostic.Wrap("alert.attempts.decode", err)
		}
		if v.Attempt != after+int64(len(out.Attempts))+1 || v.Attempt > out.Delivery.Attempts || v.StartedAt.IsZero() || (v.Result == nil) != (v.FinishedAt == nil) ||
			(v.Result != nil && !validAlertResult(*v.Result)) ||
			(v.Result == nil && (v.Attempt != out.Delivery.Attempts || out.Delivery.State != AlertSending)) {
			return out, diagnostic.Known("alert.attempts.integrity", "integrity", errors.New("invalid durable notification attempt"))
		}
		if v.Attempt == out.Delivery.Attempts && v.Result != nil {
			state := out.Delivery.State
			if state == AlertSending || (state == DeliveryDelivered && v.Result.State != DeliveryDelivered) ||
				(state == DeliveryOutcomeUnknown && v.Result.State != DeliveryOutcomeUnknown) ||
				(state == DeliveryRejected && ((v.Result.State != DeliveryRejected && v.Result.State != DeliveryNotStarted) || v.Result.Retryable)) {
				return out, diagnostic.Known("alert.attempts.terminal_state", "integrity", errors.New("delivery state differs from latest attempt evidence"))
			}
		}
		if int64(len(out.Attempts)) == limit {
			last := out.Attempts[len(out.Attempts)-1].Attempt
			out.NextAfterAttempt = &last
			break
		}
		out.Attempts = append(out.Attempts, v)
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	if out.NextAfterAttempt == nil && after <= out.Delivery.Attempts && int64(len(out.Attempts)) != out.Delivery.Attempts-after {
		return out, diagnostic.Known("alert.attempts.coverage", "integrity", errors.New("notification attempt history missing"))
	}
	return out, ctx.Err()
}

// Only the loaded Controller generation supplies these callbacks. No
// raw endpoint, password, token or routing authority arrives via a test
// request. Safe configuration discovery is available on the owner socket.
type AlertConfiguredChannel struct {
	Destination AlertDestination
	Paused      bool
	Interval    time.Duration
	Backoff     AlertBackoff
}
type AlertConfigurationReport struct {
	Configured, Enabled, Applying, Uncertain, Invalid bool
	Routing                                           AlertRouting
	Channels                                          []AlertConfiguredChannel
}
type AlertTestRequest struct {
	ID             string `json:"id"`
	Activation     string `json:"activation"`
	Channel        string `json:"channel"`
	DestinationKey string `json:"destination_key"`
}
type AlertLocalOperations struct {
	Configuration func(context.Context) (AlertConfigurationReport, error)
	Test          func(context.Context, AlertTestRequest) (AlertDelivery, error)
}

func (s *Store) registerAlertOperations(m *http.ServeMux, timeout time.Duration, options []AlertLocalOperations) {
	m.HandleFunc("GET /v1/monitoring/alert-deliveries", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		q, err := ParseAlertBrowseQuery(r.URL.RawQuery)
		var result BrowsePage[AlertDelivery]
		if err == nil {
			result, err = s.ListAlertDeliveries(ctx, q)
		}
		s.sendHistoryPage(w, r, result, err)
	})
	m.HandleFunc("GET /v1/monitoring/alert-deliveries/{id}", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		v, err := historyValues(r.URL.RawQuery, "limit", "after_attempt")
		var limit, after int64
		if err == nil {
			limit, err = historyLimit(v)
		}
		if err == nil && v.Has("after_attempt") {
			after, err = strconv.ParseInt(v.Get("after_attempt"), 10, 64)
			if err != nil {
				err = errHistoryQuery
			}
		}
		var result AlertDeliveryDetails
		if err == nil {
			result, err = s.ReadAlertDelivery(ctx, r.PathValue("id"), after, limit)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			s.failure(w, r, http.StatusNotFound, err, errors.New("unknown alert delivery"))
			return
		}
		s.sendHistoryPage(w, r, result, err)
	})
	m.HandleFunc("POST /v1/monitoring/alert-deliveries/{id}/resolve", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		var q AlertResolution
		if err := localapi.Decode(r, &q); err != nil {
			s.invalid(w, r, "alert.resolve.decode", err, "invalid alert resolution")
			return
		}
		result, err := s.ResolveAlertDelivery(ctx, r.PathValue("id"), q)
		if errors.Is(err, errAlertDeliveryBusy) {
			s.failure(w, r, http.StatusConflict, err, errAlertDeliveryBusy)
			return
		}
		if errors.Is(err, pgx.ErrNoRows) {
			s.failure(w, r, http.StatusNotFound, err, errors.New("unknown alert delivery"))
			return
		}
		s.sendHistoryPage(w, r, result, err)
	})
	if len(options) != 1 {
		return
	}
	selected := options[0]
	if selected.Configuration != nil {
		m.HandleFunc("GET /v1/monitoring/alert-configuration", func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), timeout)
			defer cancel()
			v, err := selected.Configuration(ctx)
			s.sendHistoryPage(w, r, v, err)
		})
	}
	if selected.Test != nil {
		m.HandleFunc("POST /v1/monitoring/alert-test", func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), timeout)
			defer cancel()
			var q AlertTestRequest
			if err := localapi.Decode(r, &q); err != nil {
				s.invalid(w, r, "alert.test.decode", err, "invalid test selection")
				return
			}
			if !incidentText(q.ID) || !incidentText(q.Activation) || !incidentText(q.Channel) || !protocol.ValidDigest(q.DestinationKey) {
				s.sendHistoryPage(w, r, nil, errHistoryQuery)
				return
			}
			v, err := selected.Test(ctx, q)
			s.sendHistoryPage(w, r, v, err)
		})
	}
}
