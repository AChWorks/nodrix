package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Advisory native observations, not a managed-resource identity or proof
// of peer authorization. The enclosing managed runtime sample binds the
// exact node, epoch, Resource, fence, spec and acquisition window.
const FRPRegistrationSource = "frp_v2_registry"

type FRPRegisteredClient struct {
	Key      string `json:"key"`
	User     string `json:"user,omitempty"`
	ClientID string `json:"client_id"`
	RunID    string `json:"run_id,omitempty"`
	Online   bool   `json:"online"`
}
type FRPRegisteredProxy struct {
	Name        string  `json:"name"`
	User        string  `json:"user,omitempty"`
	ClientID    string  `json:"client_id,omitempty"`
	Protocol    string  `json:"protocol"`
	Phase       string  `json:"phase"`
	RemotePort  *uint16 `json:"remote_port,omitempty"`
	RouteSHA256 string  `json:"route_sha256,omitempty"`
}
type FRPRegistrationReading struct {
	Source   string                `json:"source"`
	State    string                `json:"state"`
	Reason   string                `json:"reason,omitempty"`
	Listener ListenerEvidence      `json:"listener"`
	Clients  []FRPRegisteredClient `json:"clients"`
	Proxies  []FRPRegisteredProxy  `json:"proxies"`
}

func (r FRPRegistrationReading) Validate() error {
	if r.Source != FRPRegistrationSource || r.Clients == nil || r.Proxies == nil {
		return errors.New("invalid FRP registration evidence source")
	}
	switch r.State {
	case "observed":
		if r.Reason != "" || r.Listener.State != "verified" || !r.Listener.OwnedMatch {
			return errors.New("FRP registration lacks qualified local listener")
		}
	case "partial", "unavailable":
		if r.Reason == "" {
			return errors.New("incomplete FRP registration requires a reason")
		}
	default:
		return errors.New("invalid FRP registration observation state")
	}
	clients := map[string]bool{}
	for _, c := range r.Clients {
		if c.Key == "" || c.ClientID == "" || c.Online && c.RunID == "" || clients[c.Key] {
			return errors.New("invalid or duplicate FRP client observation")
		}
		clients[c.Key] = true
	}
	proxies := map[string]bool{}
	for _, p := range r.Proxies {
		if p.Name == "" || p.Protocol == "" || p.Phase == "" || proxies[p.Name] || p.RouteSHA256 != "" && (!protocol.ValidDigest(p.RouteSHA256) || !protocol.FRPRoutedProxy(p.Protocol) || p.RemotePort != nil) || p.RemotePort != nil && *p.RemotePort == 0 {
			return errors.New("invalid or duplicate FRP proxy observation")
		}
		proxies[p.Name] = true
	}
	return nil
}

// Only the typed fields required for correlation are decoded. Arbitrary
// upstream metadata, annotations and credentials are not collected.
type nativeFRPClientRow struct {
	Key, User, ClientID, RunID string
	Online                     *bool
}
type nativeFRPRoute struct {
	CustomDomains, Locations                                   []string
	Subdomain, HostHeaderRewrite, Multiplexer, RouteByHTTPUser string
}
type nativeFRPProxyRow struct {
	Name, User, ClientID string
	Spec                 struct {
		Type                string
		HTTP, HTTPS, TCPMux *nativeFRPRoute
		TCP, UDP            *struct{ RemotePort *uint16 }
	}
	Status struct{ Phase string }
}

func projectFRPClient(v nativeFRPClientRow) (FRPRegisteredClient, bool) {
	if v.Key == "" || v.ClientID == "" || v.Online == nil || *v.Online && v.RunID == "" {
		return FRPRegisteredClient{}, false
	}
	return FRPRegisteredClient{v.Key, v.User, v.ClientID, v.RunID, *v.Online}, true
}
func projectFRPProxy(v nativeFRPProxyRow) (FRPRegisteredProxy, bool) {
	p := FRPRegisteredProxy{Name: v.Name, User: v.User, ClientID: v.ClientID, Protocol: v.Spec.Type, Phase: v.Status.Phase}
	var route *nativeFRPRoute
	switch p.Protocol {
	case "http":
		route = v.Spec.HTTP
	case "https":
		route = v.Spec.HTTPS
	case "tcpmux":
		if m := v.Spec.TCPMux; m != nil && m.Multiplexer == "httpconnect" && m.RouteByHTTPUser == "" {
			route = m
		}
	case "tcp":
		if v.Spec.TCP != nil {
			p.RemotePort = v.Spec.TCP.RemotePort
		}
	case "udp":
		if v.Spec.UDP != nil {
			p.RemotePort = v.Spec.UDP.RemotePort
		}
	}
	if route != nil {
		p.RouteSHA256 = (protocol.FRPRoute{CustomDomains: route.CustomDomains, Subdomain: route.Subdomain, Locations: route.Locations, HostHeaderRewrite: route.HostHeaderRewrite}).Digest()
	}
	return p, p.Name != "" && p.Protocol != "" && p.Phase != "" && (p.RemotePort == nil || *p.RemotePort != 0)
}

type nativeFRPPage[T any] struct {
	Total          *int
	Page, PageSize int
	Items          []T
}

// Upstream's maximum page size is a wire constraint, not a product
// inventory limit. Traverse until native total is consumed, the caller's
// existing acquisition budget expires, or churn/incomplete data is seen.
const frpRegistryPageSize = 200

func readFRPRegistrationPages[T any, R any](ctx context.Context, client *http.Client, endpoint string, auth frpWebCredentials, route string, project func(T) (R, bool), key func(R) string) (out []R, reason string) {
	out = []R{}
	total := -1
	seen := map[string]bool{}
	for page := 1; ; page++ {
		if ctx.Err() != nil {
			return out, "registration_deadline"
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+endpoint+route+"?page="+strconv.Itoa(page)+"&pageSize="+strconv.Itoa(frpRegistryPageSize), nil)
		if err != nil {
			return out, "registration_request_invalid"
		}
		req.SetBasicAuth(auth.User, auth.Password)
		resp, err := client.Do(req)
		if err != nil {
			return out, "registration_source_unavailable"
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			switch resp.StatusCode {
			case http.StatusUnauthorized, http.StatusForbidden:
				return out, "registration_authentication_failed"
			case http.StatusNotFound:
				return out, "registration_capability_unavailable"
			default:
				return out, "registration_http_failed"
			}
		}
		var env struct {
			Code *int
			Data nativeFRPPage[T]
		}
		d := json.NewDecoder(resp.Body)
		err = d.Decode(&env)
		if err == nil {
			var extra any
			if e := d.Decode(&extra); !errors.Is(e, io.EOF) {
				err = errors.New("extra native response")
			}
		}
		resp.Body.Close()
		if err != nil || env.Code == nil || *env.Code != 200 {
			return out, "registration_response_invalid"
		}
		v := env.Data
		if v.Total == nil || *v.Total < 0 || v.Page != page || v.PageSize != frpRegistryPageSize || v.Items == nil || len(v.Items) > v.PageSize ||
			total >= 0 && total != *v.Total {
			return out, "registration_page_changed"
		}
		total = *v.Total
		if len(out) > total || len(v.Items) > total-len(out) {
			return out, "registration_page_changed"
		}
		for _, raw := range v.Items {
			row, ok := project(raw)
			if !ok {
				return out, "registration_row_unqualified"
			}
			k := key(row)
			if seen[k] {
				return out, "registration_page_changed"
			}
			seen[k] = true
			out = append(out, row)
		}
		if len(out) == total {
			return out, ""
		}
		if len(v.Items) != v.PageSize {
			return out, "registration_page_incomplete"
		}
	}
}

// This check reuses the existing native established TCP tuple and
// exclusive PID attribution semantics. A connected TCP socket cannot
// be handed to a newly bound listener on the same port. Verify before
// allowing HTTP to transmit Basic credentials, not merely after a GET.
func ownedFRPRegistrationConnection(raw string, server, client netip.AddrPort, pid int) bool {
	count := 0
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		local, lok := protocol.ParseNumericEndpoint(f[2])
		remote, rok := protocol.ParseNumericEndpoint(f[3])
		if !lok || !rok || local != server || remote != client {
			continue
		}
		if listenerOwner(line, pid) != "verified" {
			return false
		}
		count++
	}
	return count == 1
}
func frpConnectedEndpoint(addr net.Addr) (netip.AddrPort, bool) {
	return protocol.ParseNumericEndpoint(addr.String())
}

func nativeFRPEstablished(ctx context.Context, ss string, port uint16) (string, error) {
	raw, err := exec.CommandContext(ctx, ss, "-H", "-ntp", "state", "established", "sport", "=", ":"+strconv.Itoa(int(port))).Output()
	return string(raw), err
}

func frpRegistrationHTTP(acquisition context.Context, endpoint, ss string, pid int, identity func() bool) *http.Client {
	transport := &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		// net/http may detach its dial context from request cancellation.
		ctx, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(acquisition, cancel)
		defer func() { stop(); cancel() }()
		if acquisition.Err() != nil || network != "tcp" || address != endpoint || !identity() {
			return nil, errors.New("FRP registration source identity unavailable")
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, errors.New("FRP registration connection unavailable")
		}
		server, sok := frpConnectedEndpoint(conn.RemoteAddr())
		local, lok := frpConnectedEndpoint(conn.LocalAddr())
		if !sok || !lok || !server.Addr().IsLoopback() || !local.Addr().IsLoopback() {
			conn.Close()
			return nil, errors.New("FRP registration connection scope differs")
		}
		// A completed connect may precede the native accept syscall. Retry
		// the owned tuple only within the existing acquisition context.
		for ctx.Err() == nil && identity() {
			raw, e := nativeFRPEstablished(ctx, ss, server.Port())
			if e == nil && ownedFRPRegistrationConnection(raw, server, local, pid) && identity() {
				return conn, nil
			}
			select {
			case <-ctx.Done():
			case <-time.After(20 * time.Millisecond):
			}
		}
		conn.Close()
		return nil, errors.New("FRP registration peer socket identity unavailable")
	}}
	return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func captureFRPRegistration(ctx context.Context, client *http.Client, endpoint string, auth frpWebCredentials, listener ListenerEvidence) FRPRegistrationReading {
	r := FRPRegistrationReading{Source: FRPRegistrationSource, State: "unavailable", Listener: listener, Clients: []FRPRegisteredClient{}, Proxies: []FRPRegisteredProxy{}}
	if listener.State != "verified" || !listener.OwnedMatch || !auth.valid() {
		r.Reason = "registration_source_unverified"
		return r
	}
	clients, reason := readFRPRegistrationPages(ctx, client, endpoint, auth, "/api/v2/clients", projectFRPClient, func(v FRPRegisteredClient) string { return v.Key })
	r.Clients = clients
	if reason != "" {
		r.Reason = reason
		if len(clients) > 0 {
			r.State = "partial"
		}
		return r
	}
	proxies, reason := readFRPRegistrationPages(ctx, client, endpoint, auth, "/api/v2/proxies", projectFRPProxy, func(v FRPRegisteredProxy) string { return v.Name })
	r.Proxies = proxies
	if reason != "" {
		r.State, r.Reason = "partial", reason
		return r
	}
	// Bracket proxy collection with the exact same client identity/session
	// projection. This detects observed session churn, not an atomic API
	// snapshot; same-count unseen changes remain possible.
	after, reason := readFRPRegistrationPages(ctx, client, endpoint, auth, "/api/v2/clients", projectFRPClient, func(v FRPRegisteredClient) string { return v.Key })
	if reason != "" || !slices.Equal(clients, after) {
		r.State, r.Reason = "partial", "registration_client_snapshot_changed"
		return r
	}
	r.State = "observed"
	return r
}

func (i frpNativeInstance) observeRegistration(ctx context.Context, s frpLocalState) FRPRegistrationReading {
	r := FRPRegistrationReading{Source: FRPRegistrationSource, State: "unavailable", Listener: s.registrationListener, Clients: []FRPRegisteredClient{}, Proxies: []FRPRegisteredProxy{}}
	if s.marker == nil || s.reading.ConfigurationState != "verified" || s.reading.ProcessState != "verified" || s.pid <= 0 ||
		s.registrationListener.State != "verified" || !s.registrationListener.OwnedMatch || s.registrationStart == "" {
		r.Reason = "registration_source_unverified"
		return r
	}
	identity := func() bool {
		start, err := peerProcessStart(s.pid)
		return err == nil && start == s.registrationStart && i.service.pidOwns(s.pid, i.dir) == nil
	}
	if !identity() {
		r.Reason = "registration_process_changed"
		return r
	}
	cfg, err := readFRPRegistrationConfig(*s.marker, i.config, i.dir, 0, i.layout)
	if err != nil || net.JoinHostPort(cfg.Addr, fmt.Sprint(cfg.Port)) != i.registrationEndpoint {
		r.Reason = "registration_snapshot_unverified"
		return r
	}
	c := frpRegistrationHTTP(ctx, i.registrationEndpoint, i.ss, s.pid, identity)
	defer c.CloseIdleConnections()
	r = captureFRPRegistration(ctx, c, i.registrationEndpoint, frpWebCredentials{cfg.User, cfg.Password}, s.registrationListener)
	props, err := i.service.unit(ctx, i.unit, i.dir)
	if err != nil || props["MainPID"] != strconv.Itoa(s.pid) || !identity() {
		r.State, r.Reason = "unavailable", "registration_process_changed"
		r.Clients, r.Proxies = []FRPRegisteredClient{}, []FRPRegisteredProxy{}
	}
	return r
}
