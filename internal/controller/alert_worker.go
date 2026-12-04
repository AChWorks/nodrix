package controller

import (
	"context"
	"log/slog"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// This worker uses existing configuration-generation ownership. Each
// independently configured channel has its own cadence/retry policy;
// delivery failure cannot halt measurement or another destination.
func (s *Store) RunAlertChannelUntil(ctx, stop context.Context, r AlertRouting, channel AlertChannel, interval, requestTimeout time.Duration, backoff AlertBackoff) {
	if interval <= 0 || requestTimeout <= 0 || channel == nil || r.Validate() != nil || backoff.Validate() != nil {
		return
	}
	var lastFailure string
	for ctx.Err() == nil && stop.Err() == nil {
		tick, cancel := context.WithTimeout(stop, requestTimeout)
		v, err := s.RunAlertDeliveryOnce(tick, r, channel, backoff, requestTimeout)
		cancel()
		if err != nil {
			if stop.Err() != nil {
				return
			}
			d := diagnostic.Describe(err)
			key := d.Stage + "|" + d.Class + "|" + d.SQLState
			if key != lastFailure {
				slog.WarnContext(ctx, "notification delivery unavailable", append([]any{"channel", channel.Destination().ID, "delivery", v.ID}, d.Attrs()...)...)
				lastFailure = key
			}
		} else {
			lastFailure = ""
			if v.ID != "" {
				slog.InfoContext(ctx, "notification delivery state", "channel", v.Channel, "delivery", v.ID, "attempt", v.Attempts, "state", v.State, "reason", v.Reason)
			}
		}
		if !backupScheduleWait(stop, interval) {
			return
		}
	}
}
