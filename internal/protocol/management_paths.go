package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
)

// ManagementPathSelection is the Agent's effective ordered TCP dial
// selection for a fixed authenticated Controller authority. It contains
// no credential, native executable, service command or firewall policy.
// The same typed value is used for local persistence and authenticated
// runtime observation. A zero primary means the canonical direct path.
type ManagementPathSelection struct {
	Node          string   `json:"node"`
	Epoch         string   `json:"epoch"`
	ControllerURL string   `json:"controller_url"`
	ServerName    string   `json:"server_name,omitempty"`
	Primary       string   `json:"primary"`
	Alternates    []string `json:"alternates"`
}

// ValidateManagementAddress is the common TCP dial locator grammar.
func ValidateManagementAddress(address string) error {
	host, port, err := net.SplitHostPort(address)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || portErr != nil || n == 0 {
		return errors.New("requires a TCP host:port address")
	}
	return nil
}

// ValidateManagementAddresses identifies an invalid ordered alternate
// using the same grammar as the primary route and actual transport.
func ValidateManagementAddresses(addresses []string) error {
	for i, address := range addresses {
		if err := ValidateManagementAddress(address); err != nil {
			return fmt.Errorf("alternate management path %d %w", i+1, err)
		}
	}
	return nil
}

func (p ManagementPathSelection) Validate() error {
	u, err := url.Parse(p.ControllerURL)
	if err != nil || u == nil || u.Scheme != "https" || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") ||
		!ValidID(p.Node) || !ValidID(p.Epoch) {
		return errors.New("select an existing managed Agent and canonical HTTPS Controller")
	}
	if p.Primary != "" {
		if err := ValidateManagementAddress(p.Primary); err != nil {
			return fmt.Errorf("primary management path %w", err)
		}
	}
	return ValidateManagementAddresses(p.Alternates)
}

func (p ManagementPathSelection) SameAuthority(other ManagementPathSelection) bool {
	return p.Node == other.Node && p.Epoch == other.Epoch && p.ControllerURL == other.ControllerURL && p.ServerName == other.ServerName
}

// Fingerprint compares effective ordered settings, not formatting or
// whether the same selection was inherited versus explicitly retained.
func (p ManagementPathSelection) Fingerprint() string {
	if len(p.Alternates) == 0 {
		p.Alternates = nil
	}
	raw, _ := json.Marshal(p)
	return Digest(raw)
}

// ManagementPathChange retains the exact reviewed before/after routes.
// Retaining the previous locators (not only a digest) gives the operator
// an independent local recovery path after an unsuccessful reconnect.
type ManagementPathChange struct {
	Previous ManagementPathSelection `json:"previous"`
	Desired  ManagementPathSelection `json:"desired"`
}

func (c ManagementPathChange) Validate() error {
	if err := c.Previous.Validate(); err != nil {
		return fmt.Errorf("previous management paths: %w", err)
	}
	if err := c.Desired.Validate(); err != nil {
		return fmt.Errorf("desired management paths: %w", err)
	}
	if !c.Previous.SameAuthority(c.Desired) {
		return errors.New("select valid previous and desired routes for the same Controller authority")
	}
	return nil
}

func (c ManagementPathChange) ExpectedSHA256() string { return c.Previous.Fingerprint() }
