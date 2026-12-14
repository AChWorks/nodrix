package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// ValidateManagementAlternateAddresses applies the existing runtime address
// grammar without opening a connection. Enrollment uses the same validation
// before retaining identity files; no new endpoint or trust rules are added.
func ValidateManagementAlternateAddresses(addresses []string) error {
	for i, address := range addresses {
		host, port, err := net.SplitHostPort(address)
		n, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || host == "" || portErr != nil || n == 0 {
			return fmt.Errorf("alternate management path %d requires a TCP host:port address", i+1)
		}
	}
	return nil
}

// ManagementRouteTransport is shared by enrollment and authenticated
// runtime management. An explicit transparent endpoint changes only TCP
// dialing. HTTPS authority, TLS verification, and request contents stay
// those of the canonical Controller, including through a relay. Each route
// owns its connection pool; relaying does not grant authority.
func ManagementRouteTransport(base *http.Transport, address string) (*http.Transport, error) {
	transport := base.Clone()
	if address == "" {
		return transport, nil
	}
	if err := ValidateManagementAlternateAddresses([]string{address}); err != nil {
		return nil, err
	}
	// Explicit TCP routing must not be interpreted as a CONNECT proxy.
	transport.Proxy = nil
	dial := transport.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dial(ctx, network, address)
	}
	return transport, nil
}

func alternateManagementClients(base *http.Transport, addresses []string, timeout time.Duration) ([]*http.Client, error) {
	if err := ValidateManagementAlternateAddresses(addresses); err != nil {
		return nil, err
	}
	out := make([]*http.Client, 0, len(addresses))
	for _, address := range addresses {
		transport, err := ManagementRouteTransport(base, address)
		if err != nil {
			return nil, err
		}
		out = append(out, managementClient(transport, timeout))
	}
	return out, nil
}

func managementClient(tr *http.Transport, timeout time.Duration) *http.Client {
	return &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type managementTransportFailure struct{ cause error }

func (e *managementTransportFailure) Error() string { return e.cause.Error() }
func (e *managementTransportFailure) Unwrap() error { return e.cause }
func managementPathFailure(err error) bool {
	var e *managementTransportFailure
	return errors.As(err, &e)
}

func (s *Syncer) managementClientAt(index int) *http.Client {
	if index == 0 {
		return s.client
	}
	return s.alternateClients[index-1]
}

func (s *Syncer) closeManagementClients() {
	s.client.CloseIdleConnections()
	for _, c := range s.alternateClients {
		c.CloseIdleConnections()
	}
}

func (s *Syncer) routeCount() int { return len(s.alternateClients) + 1 }

// session candidates are selected in the management loop only. A path
// failure may cause another read-only session query; do not retry a
// join, poll, receipt or other POST on a different route within that
// attempt. Durable application protocol recovery owns uncertain writes.
func (s *Syncer) managementSession(ctx context.Context) (protocol.JoinResult, error) {
	var result protocol.JoinResult
	var failure error
	count := s.routeCount()
	for offset := 0; offset < count; offset++ {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		index := (s.preferredRoute + offset) % count
		client := s.managementClientAt(index)
		result = protocol.JoinResult{}
		err := s.requestVia(ctx, client, "GET", "/v1/session", nil, &result, nil)
		if managementPathFailure(err) && count > 1 {
			failure = errors.Join(failure, diagnostic.WithDetail("management.path", "transport", fmt.Sprintf("management path %d unavailable", index), err))
			continue
		}
		// An authenticated HTTP response is not a route failure. In
		// particular a denial or wrong writer must not be evaded by trying
		// other routes. The ordinary join/session admission remains intact.
		if errors.Is(err, httpStatus(403)) && s.c.JoinFile != "" {
			err = s.joinVia(ctx, client, &result)
		}
		if err != nil {
			if managementPathFailure(err) {
				s.preferredRoute = (index + 1) % count
			}
			return result, err
		}
		if err = s.verifySession(result); err != nil {
			return result, err
		}
		previous := s.activeRoute.Swap(int64(index))
		s.preferredRoute = index
		if count > 1 && previous != int64(index) {
			s.managementClientAt(int(previous)).CloseIdleConnections()
			s.reportManagementPath(ctx, index)
		}
		return result, nil
	}
	return result, failure
}

func interruptedResponse(err error) bool {
	if err == nil {
		return false
	}
	var network net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &network)
}
