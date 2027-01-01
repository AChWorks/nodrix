package controller

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/AChWorks/nodrix/internal/checkhost"
)

// CheckHostProvider is the only supported public disclosure destination.
const CheckHostProvider = "check_host"

// Keep a source's durable identity with its adapter. This is configured
// before serving requests, never selected by an untrusted endpoint.
type publicSource struct {
	id       string
	observer externalObserver
}

// PublicCheckOptions are deployment resources, independent of the active
// writer's pause/interval policy. Zero values select the operating defaults.
type PublicCheckOptions struct {
	NodeSourceAgeSeconds  int64 `json:"node_source_age_seconds,omitempty"`
	NodeReceiptAgeSeconds int64 `json:"node_receipt_age_seconds,omitempty"`
	ObserversPerRegion    int   `json:"observers_per_region,omitempty"`
	TimeoutMS             int64 `json:"timeout_ms,omitempty"`
	PollIntervalMS        int64 `json:"poll_interval_ms,omitempty"`
	ResponseBytes         int64 `json:"response_bytes,omitempty"`
	Concurrency           int   `json:"concurrency,omitempty"`
	MaxBackoffSeconds     int64 `json:"max_backoff_seconds,omitempty"`
}

func (o PublicCheckOptions) Validate() error {
	const maxMS = math.MaxInt64 / int64(time.Millisecond)
	if o.NodeSourceAgeSeconds < 0 || o.NodeSourceAgeSeconds > math.MaxInt64/int64(time.Second) ||
		o.NodeReceiptAgeSeconds < 0 || o.NodeReceiptAgeSeconds > math.MaxInt64/int64(time.Second) ||
		o.ObserversPerRegion < 0 || o.Concurrency < 0 || o.ResponseBytes < 0 || o.ResponseBytes == math.MaxInt64 ||
		o.TimeoutMS < 0 || o.TimeoutMS > maxMS || o.PollIntervalMS < 0 || o.PollIntervalMS > maxMS ||
		o.MaxBackoffSeconds < 0 || o.MaxBackoffSeconds > math.MaxInt64/int64(time.Second) {
		return errors.New("public_checks: use nonnegative, representable sizes and durations")
	}
	return nil
}

// ConfigurePublicChecks installs validated options before workers or handlers start.
func (s *Store) ConfigurePublicChecks(o PublicCheckOptions) {
	s.publicOptions = o
	s.publicSource = publicSource{id: CheckHostProvider, observer: checkhost.Client{
		Timeout:       time.Duration(o.TimeoutMS) * time.Millisecond,
		PollInterval:  time.Duration(o.PollIntervalMS) * time.Millisecond,
		ResponseBytes: o.ResponseBytes, ObserversPerRegion: o.ObserversPerRegion,
	}}
}
func (s *Store) externalTimeout() time.Duration {
	if s.publicOptions.TimeoutMS > 0 {
		return time.Duration(s.publicOptions.TimeoutMS) * time.Millisecond
	}
	return externalBudget
}
func (s *Store) automaticConcurrency() int {
	if s.publicOptions.Concurrency > 0 {
		return s.publicOptions.Concurrency
	}
	return 2
}
func (s *Store) automaticMaxBackoff() time.Duration {
	if s.publicOptions.MaxBackoffSeconds > 0 {
		return time.Duration(s.publicOptions.MaxBackoffSeconds) * time.Second
	}
	return time.Hour
}

// The Owner sees only IP observations for this selection's current members.
// This is context, never a statement about payload delivery or path health.
func (s *Store) ReadConnectionAutomaticChecks(ctx context.Context, d ConnectionDetail) (AutomaticOverview, error) {
	if d.Retired || d.Revision != d.CurrentRevision {
		return AutomaticOverview{}, nil
	}
	v, err := s.ReadAutomaticChecks(ctx)
	if err != nil {
		return AutomaticOverview{}, err
	}
	v.Targets = automaticForConnection(v.Targets, d)
	return v, nil
}
