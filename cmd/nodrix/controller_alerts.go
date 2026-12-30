package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

type configuredAlertChannel struct {
	channel  controller.AlertChannel
	interval time.Duration
	backoff  controller.AlertBackoff
	paused   bool
}
type configuredAlerts struct {
	enabled  bool
	routing  controller.AlertRouting
	channels []configuredAlertChannel
}

type alertChannelWire struct {
	ID           string                          `json:"id"`
	Interval     string                          `json:"interval"`
	RetryInitial string                          `json:"retry_initial"`
	RetryMaximum string                          `json:"retry_maximum"`
	Paused       bool                            `json:"paused,omitempty"`
	Telegram     *controller.TelegramAlertConfig `json:"telegram,omitempty"`
	SMTP         *controller.SMTPAlertConfig     `json:"smtp,omitempty"`
}
type alertConfigWire struct {
	Enabled    bool                      `json:"enabled"`
	Activation string                    `json:"activation"`
	Routes     []controller.AlertRoute   `json:"routes"`
	Silences   []controller.AlertSilence `json:"silences,omitempty"`
	Channels   []alertChannelWire        `json:"channels"`
}

func parseAlertConfiguration(raw json.RawMessage) (*configuredAlerts, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var c alertConfigWire
	bad := errors.New("invalid alerting section; select explicit activation, channel, routing, cadence and retry settings")
	if err := decodeConfig(bytes.NewReader(raw), &c); err != nil {
		return nil, bad
	}
	out := &configuredAlerts{enabled: c.Enabled, routing: controller.AlertRouting{Activation: c.Activation, Routes: c.Routes, Silences: c.Silences}}
	for _, v := range c.Channels {
		interval, err := time.ParseDuration(v.Interval)
		initial, e1 := time.ParseDuration(v.RetryInitial)
		maximum, e2 := time.ParseDuration(v.RetryMaximum)
		backoff := controller.AlertBackoff{Initial: initial, Maximum: maximum}
		if err != nil || e1 != nil || e2 != nil || interval <= 0 || backoff.Validate() != nil || (v.Telegram == nil) == (v.SMTP == nil) {
			return nil, bad
		}
		var channel controller.AlertChannel
		if v.Telegram != nil {
			channel, err = controller.NewTelegramAlertChannel(v.ID, *v.Telegram, nil)
		} else {
			channel, err = controller.NewSMTPAlertChannel(v.ID, *v.SMTP)
		}
		if err != nil {
			return nil, bad
		}
		out.channels = append(out.channels, configuredAlertChannel{channel: channel, interval: interval, backoff: backoff, paused: v.Paused})
		out.routing.Destinations = append(out.routing.Destinations, channel.Destination())
	}
	if err := out.routing.Validate(); err != nil {
		return nil, bad
	}
	return out, nil
}
func (m *backupManager) alertConfiguration(ctx context.Context) (controller.AlertConfigurationReport, error) {
	g, applying, uncertain := m.generationState()
	return g.alertReport(applying, uncertain), ctx.Err()
}
func (g backupGeneration) alertReport(applying, uncertain bool) controller.AlertConfigurationReport {
	out := controller.AlertConfigurationReport{Applying: applying, Uncertain: uncertain, Channels: []controller.AlertConfiguredChannel{}}

	if g.alerts == nil {
		for _, v := range g.failures {
			if len(v) >= 10 && v[:10] == "alerting: " {
				out.Invalid = true
			}
		}
		return out
	}
	out.Configured, out.Enabled, out.Routing = true, g.alerts.enabled, g.alerts.routing
	for _, c := range g.alerts.channels {
		out.Channels = append(out.Channels, controller.AlertConfiguredChannel{Destination: c.channel.Destination(), Paused: c.paused, Interval: c.interval, Backoff: c.backoff})
	}
	return out
}
func (m *backupManager) testAlert(ctx context.Context, q controller.AlertTestRequest) (controller.AlertDelivery, error) {
	g, _ := m.snapshot()
	return m.testAlertAt(ctx, g.revision, q)
}
func (m *backupManager) testAlertAt(ctx context.Context, revision string, q controller.AlertTestRequest) (controller.AlertDelivery, error) {
	admitted, done, err := m.admit(ctx, revision)
	if err != nil {
		return controller.AlertDelivery{}, diagnostic.Known("alert.test.generation", "conflict", controller.ErrConflict)
	}
	defer done()
	if admitted.alerts == nil || admitted.alerts.routing.Activation != q.Activation {
		return controller.AlertDelivery{}, diagnostic.Known("alert.test.activation", "conflict", controller.ErrConflict)
	}
	for _, c := range admitted.alerts.channels {
		d := c.channel.Destination()
		if d.ID == q.Channel && d.Key == q.DestinationKey {
			// Explicit selected test may run even with automatic alerting or
			// this channel paused; it never dispatches other queued events.
			return m.store.RunAlertTestOnce(ctx, admitted.alerts.routing, c.channel, c.backoff, m.requestTimeout, q.ID)
		}
	}
	return controller.AlertDelivery{}, diagnostic.Known("alert.test.selection", "conflict", controller.ErrConflict)
}
