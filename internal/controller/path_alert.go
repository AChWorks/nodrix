package controller

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Only like events in one evaluation snapshot. A common service revision
// is an operator declaration, not a diagnosis. Never infer a shared cause
// merely from an address, observer, pair or failing public check.
func relatedPathAlerts(a, b AlertMessage) bool {
	x, y := a.Path, b.Path
	if x == nil || y == nil || x.Samples == 0 || y.Samples == 0 || a.Epoch != b.Epoch || a.Event != b.Event || a.Severity != b.Severity || !a.ObservedAt.Equal(b.ObservedAt) {
		return false
	}
	if x.Method != y.Method || x.Outcome != y.Outcome || x.HTTPStatus != y.HTTPStatus {
		return false
	}
	return (x.ServiceSHA256 != "" && x.ServiceSHA256 == y.ServiceSHA256) ||
		(x.Connection == y.Connection && a.Node == b.Node && a.Resource == b.Resource && x.MeasuredAt.Equal(y.MeasuredAt))
}

const telegramTextBudget = 4096

// Bound only the outgoing rendering, never the policy or retained IDs.
// Keep the incident and delivery identifiers even for unusually long IDs.
func telegramText(m AlertMessage) string {
	text := alertText(m)
	if m.Path == nil || len(text) <= telegramTextBudget {
		return text
	}
	p := *m.Path
	m.Path = &p
	fields := []*string{&p.Connection.ID, &m.Severity, &m.Node, &m.Resource}
	// Reserve space for every fixed field and split the remainder among
	// the four variable fields, including their UTF-8 truncation marks.
	remaining := telegramTextBudget - len(text)
	for _, s := range fields {
		remaining += len(*s)
	}
	budget := remaining / len(fields)
	for _, s := range fields {
		if len(*s) > budget {
			*s = strings.ToValidUTF8((*s)[:max(0, budget-len("…"))], "") + "…"
		}
	}
	return alertText(m)
}

func telegramPathText(messages []AlertMessage) string {
	var b strings.Builder
	for i, m := range messages {
		if i > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString(telegramText(m))
	}
	return b.String()
}

// Coalesce only ready Telegram rows. Each row keeps its own transition,
// attempt token, routing checks, result and operator reconciliation.
func matchingPathDeliveries(ctx context.Context, tx pgx.Tx, r AlertRouting, channel AlertChannel, first AlertDelivery, at time.Time) ([]AlertDelivery, error) {
	batch := []AlertDelivery{first}
	if _, ok := channel.(*telegramAlertChannel); !ok || first.Message.Path == nil || first.Message.Path.Samples == 0 {
		return batch, nil
	}
	rows, err := tx.Query(ctx, "SELECT "+alertFields+`
 FROM alert_deliveries WHERE writer_generation=$1 AND activation=$2 AND channel=$3 AND destination_key=$4
 AND state IN ('queued','retry_wait') AND next_at<=$5 AND id<>$6
 AND message->'ObservedAt'=$7::jsonb->'ObservedAt' AND message ? 'Path'
 ORDER BY next_at,id FOR UPDATE SKIP LOCKED`, first.WriterGeneration, r.Activation, first.Channel, first.DestinationKey, at, first.ID, first.Message)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	size := len(telegramText(first.Message))
	for rows.Next() {
		v, err := scanAlertDelivery(rows)
		if err != nil {
			return nil, err
		}
		if !relatedPathAlerts(first.Message, v.Message) || !r.matches(v.Channel, v.Message) {
			continue
		}
		if state, _ := r.window(v.Channel, v.Message, at); state != AlertQueued {
			continue
		}
		// Conservative UTF-8 byte budget for Telegram's 4096-character
		// sendMessage payload. Overflow stays eligible for its own send.
		next := size + 2 + len(telegramText(v.Message))
		if next > telegramTextBudget {
			break
		}
		size = next
		batch = append(batch, v)
	}
	return batch, rows.Err()
}
