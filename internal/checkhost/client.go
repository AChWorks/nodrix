// Package checkhost translates public Check-Host observations.
// It does not resolve targets, infer path health or expose provider reports.
package checkhost

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
)

const (
	origin = "https://check-host.net"
	budget = 10 * time.Second
	// Discovery includes the full fleet. Allow substantial growth over the
	// current few KiB, while bounding memory before decoding any response.
	maxResponse = 1 << 20
)

// Client's zero value uses the public HTTPS API. Only tests supply a transport.
type Client struct {
	transport          http.RoundTripper
	Timeout            time.Duration
	PollInterval       time.Duration
	ResponseBytes      int64
	ObserversPerRegion int
}

func interrupted(ctx context.Context) string {
	if errors.Is(ctx.Err(), context.Canceled) {
		return "interrupted"
	}
	return "timeout"
}

// Return a closed state instead of propagating errors that can contain
// request URLs, addresses or other raw provider data.
func (c Client) get(ctx context.Context, path string, out any) string {
	deadline, bounded := ctx.Deadline()
	if ctx.Err() != nil || (bounded && !time.Now().Before(deadline)) {
		return interrupted(ctx)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
	if err != nil {
		return "unavailable"
	}
	req.Header.Set("Accept", "application/json")
	client := http.Client{Transport: c.transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		var e *url.Error
		if ctx.Err() != nil || (errors.As(err, &e) && e.Timeout()) {
			return interrupted(ctx)
		}
		return "unavailable"
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		return "rate_limited"
	case http.StatusRequestTimeout, http.StatusGatewayTimeout:
		return "timeout"
	case http.StatusOK:
	default:
		return "unavailable"
	}
	limit := c.ResponseBytes
	if limit <= 0 {
		limit = maxResponse
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if ctx.Err() != nil {
		return interrupted(ctx)
	}
	if err != nil || int64(len(body)) > limit || json.Unmarshal(body, out) != nil {
		return "unavailable"
	}
	return ""
}

var requestID = regexp.MustCompile("^[a-zA-Z0-9_-]+$")

// Measure spends one shared deadline across discovery, submission and polling.
// No report link, request token, observer IP or arbitrary error leaves this package.
func (c Client) Measure(ctx context.Context, method string, address netip.Addr, port uint16) evidence.ExternalMeasurement {
	result := evidence.ExternalMeasurement{State: "unavailable"}
	if !evidence.PublicProbeAddress(address) {
		return result
	}
	host := address.String()
	switch method {
	case "tcp":
		if port == 0 {
			return result
		}
		host = netip.AddrPortFrom(address, port).String()
	case "ping":
		if port != 0 {
			return result
		}
	default:
		return result
	}
	if c.Timeout <= 0 {
		c.Timeout = budget
	}
	if c.PollInterval <= 0 {
		c.PollInterval = time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	var discovery struct {
		Nodes map[string]jsontext.Value `json:"nodes"`
	}
	if state := c.get(ctx, "/nodes/hosts", &discovery); state != "" {
		result.State = state
		return result
	}
	if c.ObserversPerRegion <= 0 {
		c.ObserversPerRegion = perRegion
	}
	selected := choose(discovery.Nodes, c.ObserversPerRegion)
	if len(selected) == 0 {
		if discovery.Nodes != nil {
			result.State = "inconclusive"
		}
		return result
	}
	query := url.Values{"host": {host}}
	for _, n := range selected {
		query.Add("node", n.id)
	}
	var submission struct {
		OK        int                       `json:"ok"`
		RequestID string                    `json:"request_id"`
		Nodes     map[string]jsontext.Value `json:"nodes"`
	}
	// This GET can start a measurement. Avoid automatic transport replays
	// caused by a failed reused connection on an otherwise idempotent GET.
	submit := c
	if submit.transport == nil {
		submit.transport = &http.Transport{Proxy: http.ProxyFromEnvironment, DisableKeepAlives: true}
	}
	if state := submit.get(ctx, "/check-"+method+"?"+query.Encode(), &submission); state != "" {
		result.State = state
		return result
	}
	if submission.OK != 1 || !requestID.MatchString(submission.RequestID) {
		return result
	}
	for _, n := range selected {
		if n.confirmed(submission.Nodes[n.id]) {
			result.Observations = append(result.Observations, evidence.ExternalObservation{
				ID: n.id, Location: n.location, Outcome: "unknown", Reason: "no_result",
			})
		}
	}
	if len(result.Observations) == 0 {
		return result
	}
	result.State = c.poll(ctx, submission.RequestID, method, address, result.Observations)
	return result
}

func (c Client) poll(ctx context.Context, id, method string, address netip.Addr, observations []evidence.ExternalObservation) string {
	// Wait between snapshots. A node may finish before another times out.
	for {
		select {
		case <-ctx.Done():
			return interrupted(ctx)
		case <-time.After(c.PollInterval):
		}
		var snapshot map[string]jsontext.Value
		if state := c.get(ctx, "/check-result/"+id, &snapshot); state != "" {
			return state
		}
		if snapshot == nil {
			return "unavailable"
		}
		pending, iran, other := false, 0, 0
		for i := range observations {
			o := &observations[i]
			if o.Reason == "no_result" {
				raw := snapshot[o.ID]
				if len(raw) == 0 || raw.Kind() == 'n' {
					pending = true
					continue
				}
				o.Outcome, o.Reason, o.LatencyMS = decode(method, address, raw, c.Timeout)
			}
			if o.Outcome != "unknown" {
				if o.Location.Country == "ir" {
					iran++
				} else {
					other++
				}
			}
		}
		if !pending {
			switch {
			case iran == 0 && other == 0:
				// The provider returned a snapshot, but none of the observers
				// obtained usable evidence about the endpoint.
				return "inconclusive"
			case iran == c.ObserversPerRegion && other == c.ObserversPerRegion:
				return "complete"
			default:
				return "partial"
			}
		}
	}
}
