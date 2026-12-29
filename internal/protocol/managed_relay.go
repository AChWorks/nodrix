package protocol

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const (
	RelayTCP                    = "tcp"
	ResourceFeatureManagedRelay = "managed_relay_tcp_v1"
	CommandManagedRelayVersion  = 13
)

// Address is the advertised dial locator. Listen is its local bind, which
// can differ behind NAT. Target is supplied only by the Controller from
// its canonical configuration, never by the client opening a connection.
type RelayEndpoint struct {
	Listen  string `json:"listen"`
	Address string `json:"address"`
	Target  string `json:"target"`
}

type ManagedRelay struct {
	Method     string         `json:"method"`
	Management RelayEndpoint  `json:"management"`
	Enrollment *RelayEndpoint `json:"enrollment,omitempty"`
}

func (r ManagedRelay) Endpoints() []RelayEndpoint {
	out := []RelayEndpoint{r.Management}
	if r.Enrollment != nil {
		out = append(out, *r.Enrollment)
	}
	return out
}

func (r ManagedRelay) Fingerprint() string {
	raw, _ := json.Marshal(r)
	return Digest(raw)
}

// Canonicalize IP spellings, DNS case, trailing dot and port only. Never
// resolve names for dependency discovery on a different host.
func RelayLocator(s string) string {
	h, p, e := net.SplitHostPort(s)
	n, err := strconv.ParseUint(p, 10, 16)
	if e != nil || err != nil || n == 0 || !validProbeHost(h) {
		return ""
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		ip = ip.Unmap()
		if ip.IsMulticast() || ip.IsUnspecified() || ip.String() == "255.255.255.255" {
			return ""
		}
		h = ip.String()
	} else {
		h = strings.ToLower(strings.TrimSuffix(h, "."))
	}
	return net.JoinHostPort(h, strconv.Itoa(int(n)))
}

func RelayTarget(origin string) (string, error) {
	u, e := url.Parse(origin)
	if e == nil && u.Scheme == "https" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && (u.Path == "" || u.Path == "/") && !strings.HasSuffix(u.Host, ":") {
		port := u.Port()
		if port == "" {
			port = "443"
		}
		if address := RelayLocator(net.JoinHostPort(u.Hostname(), port)); address != "" {
			return address, nil
		}
	}
	return "", errors.New("relay requires a canonical Controller HTTPS origin")
}

func (r ManagedRelay) Validate() error {
	switch r.Method {
	case RelayTCP:
		return r.validateTCP()
	default:
		return errors.New("unsupported managed relay method")
	}
}

func (r ManagedRelay) validateTCP() error {
	endpoints := r.Endpoints()
	for i, ep := range endpoints {
		bind, err := ParseBindEndpoint(ep.Listen)
		if err != nil || bind.Addr().IsUnspecified() || RelayLocator(ep.Listen) == "" || RelayLocator(ep.Address) == "" || RelayLocator(ep.Target) == "" {
			return errors.New("relay requires a concrete local TCP bind, advertised address and fixed Controller endpoint")
		}
		for j, other := range endpoints {
			if RelayLocator(ep.Target) == RelayLocator(other.Address) || RelayLocator(ep.Target) == RelayLocator(other.Listen) {
				return errors.New("relay may not forward to itself")
			}
			if j < i && (RelayLocator(ep.Listen) == RelayLocator(other.Listen) || RelayLocator(ep.Address) == RelayLocator(other.Address)) && RelayLocator(ep.Target) != RelayLocator(other.Target) {
				return errors.New("different Controller endpoints require distinct relay ports or addresses")
			}
		}
	}
	return nil
}
