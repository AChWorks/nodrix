package protocol

import (
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// FRPRoute selects a virtual host on a shared server listener.
// HTTP routes additionally support path prefixes and a backend Host override.
type FRPRoute struct {
	CustomDomains     []string `json:"custom_domains,omitempty"`
	Subdomain         string   `json:"subdomain,omitempty"`
	Locations         []string `json:"locations,omitempty"`
	HostHeaderRewrite string   `json:"host_header_rewrite,omitempty"`
}

func NativeFRPProxyTypes() []string   { return []string{"tcp", "udp", "http", "https", "tcpmux"} }
func FRPRoutedProxy(kind string) bool { return kind == "http" || kind == "https" || kind == "tcpmux" }
func (s FRPServer) RoutePort(kind string) uint16 {
	switch kind {
	case "http":
		return s.Options.VhostHTTPPort
	case "https":
		return s.Options.VhostHTTPSPort
	case "tcpmux":
		return s.Options.TCPMuxHTTPConnectPort
	}
	return 0
}
func (p FRPProxy) validateRoute() error {
	if !slices.Contains(NativeFRPProxyTypes(), p.Protocol) {
		return errors.New("FRP proxy mode not implemented")
	}
	r := p.Route
	if !FRPRoutedProxy(p.Protocol) {
		if r != nil {
			return errors.New("FRP TCP/UDP proxies use remote ports instead of virtual hosts")
		}
		return nil
	}
	if p.RemotePort != 0 || r == nil || len(r.CustomDomains) == 0 && r.Subdomain == "" {
		return errors.New("FRP shared listener requires a domain or subdomain and no dedicated port")
	}
	if p.Protocol != "http" && (len(r.Locations) != 0 || r.HostHeaderRewrite != "") {
		return errors.New("FRP locations and Host rewrite require HTTP")
	}
	if !utf8.ValidString(r.Subdomain) || !utf8.ValidString(r.HostHeaderRewrite) || strings.ContainsAny(r.HostHeaderRewrite, "\r\n") {
		return errors.New("invalid FRP route text")
	}
	for _, d := range r.CustomDomains {
		if strings.TrimSpace(d) == "" || !utf8.ValidString(d) {
			return errors.New("invalid FRP domain")
		}
	}
	for _, l := range r.Locations {
		if !utf8.ValidString(l) {
			return errors.New("invalid FRP location")
		}
	}
	return nil
}
func (f FRP) UsesRouting() bool {
	if s := f.Server; s != nil {
		o := s.Options
		if o.VhostHTTPPort != 0 || o.VhostHTTPSPort != 0 || o.TCPMuxHTTPConnectPort != 0 || o.VhostHTTPTimeout != nil || o.TCPMuxPassthrough != nil || o.SubDomainHost != "" {
			return true
		}
	}
	if c := f.Client; c != nil {
		for _, p := range c.Proxies {
			if p.Route != nil || FRPRoutedProxy(p.Protocol) {
				return true
			}
		}
	}
	return false
}

// RouteListeners excludes native virtual hosts multiplexed on control.
// frps compares the literal bind addresses before sharing a listener.
type FRPRouteListener struct {
	Kind string
	Port uint16
}

func (o FRPServerOptions) RouteListeners(host, bind string, control uint16) []FRPRouteListener {
	if host == "" {
		host = "0.0.0.0"
	}
	if bind == "" {
		bind = host
	}
	sameAddr := host == bind
	var out []FRPRouteListener
	for _, kind := range []string{"http", "https", "tcpmux"} {
		port := (FRPServer{Options: o}).RoutePort(kind)
		if port == 0 || sameAddr && port == control && kind != "tcpmux" {
			continue
		}
		out = append(out, FRPRouteListener{kind, port})
	}
	return out
}

func (s FRPServer) validateRouteListeners() error {
	if !utf8.ValidString(s.Options.SubDomainHost) {
		return errors.New("invalid subdomain host")
	}
	host, port := SplitFRPEndpoint(s.Control)
	bind := s.EffectiveProxyBind()
	seen := map[uint16]bool{}
	for _, l := range s.Options.RouteListeners(host, bind, port) {
		ep, err := ParseBindEndpoint(net.JoinHostPort(bind, strconv.Itoa(int(l.Port))))
		if err != nil {
			return err
		}
		if seen[l.Port] {
			return errors.New("FRP virtual host listeners overlap")
		}
		seen[l.Port] = true
		control, _ := ParseBindEndpoint(s.Control)
		if BindEndpointsOverlap(control, ep) {
			return errors.New("FRP routing listener conflicts with control")
		}
		if s.Registration != nil {
			admin, _ := ParseBindEndpoint(s.Registration.Bind)
			if BindEndpointsOverlap(admin, ep) {
				return errors.New("FRP routing listener conflicts with registration")
			}
		}
	}
	return nil
}
func (r FRPRoute) Digest() string { raw, _ := json.Marshal(r); return Digest(raw) }
