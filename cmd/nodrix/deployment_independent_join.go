package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The owner-selected invitation is only a pre-enrollment capability.
// It cannot call the Controller's authenticated management API or SSH.
type independentJoinCode struct {
	Origin      string `json:"origin"`
	ID          string `json:"id"`
	Secret      string `json:"secret"`
	Pin         string `json:"pin,omitempty"`
	DialAddress string `json:"dial_address,omitempty"`
}

func (c independentJoinCode) validate() (*url.URL, error) {
	u, err := url.Parse(c.Origin)
	secret, e := base64.RawURLEncoding.DecodeString(c.Secret)
	defer clear(secret)
	if err != nil || u == nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" ||
		!diagnostic.ValidRequestID(c.ID) || e != nil || len(secret) != 32 ||
		base64.RawURLEncoding.EncodeToString(secret) != c.Secret ||
		(c.Pin != "" && !protocol.ValidDigest(c.Pin)) {
		return nil, onboardingError("join", "invalid independent enrollment invitation")
	}
	if c.DialAddress != "" {
		if err := agent.ValidateManagementAlternateAddresses([]string{c.DialAddress}); err != nil {
			return nil, onboardingError("join", err.Error())
		}
	}
	return u, nil
}

func (c independentJoinCode) encode() (string, error) {
	if _, err := c.validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(raw), err
}

func decodeIndependentJoinCode(code string) (c independentJoinCode, err error) {
	raw, err := base64.RawURLEncoding.DecodeString(code)
	if err != nil || decodeConfig(bytes.NewReader(raw), &c) != nil {
		return c, onboardingError("join", "invalid independent enrollment invitation")
	}
	_, err = c.validate()
	return
}

// For the ordinary private IP-SAN HTTPS endpoint, the independently
// selected public-key pin authenticates the server before sending any
// invitation. Publicly trusted HTTPS uses standard system trust.
func independentJoinTLS(origin *url.URL, pin string) *tls.Config {
	t := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: origin.Hostname()}
	if pin != "" {
		// Replace CA-chain authentication only with the explicit trust
		// anchor selected by the owner, never with an unauthenticated
		// fallback. TLS still proves possession of the pinned key.
		t.InsecureSkipVerify = true // verified by VerifyConnection below
		t.VerifyConnection = func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 0 {
				return errors.New("selected enrollment server certificate unavailable")
			}
			leaf := s.PeerCertificates[0]
			now := time.Now()
			if protocol.Digest(leaf.RawSubjectPublicKeyInfo) != pin || now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
				return errors.New("selected enrollment server trust differs from invitation")
			}
			return leaf.VerifyHostname(origin.Hostname())
		}
	}
	return t
}

// Direct file-based private TLS may not have a system-trusted chain.
// Derive the pin from the configured certificate, not a network probe.
// Publicly trusted ACME/ingress and direct certificates need no pin.
func independentJoinPin(cfg panelConfig, origin *url.URL) (string, error) {
	if cfg.Cert == "" {
		return "", nil
	}
	raw, err := readConfigBytes(cfg.Cert)
	if err != nil {
		return "", err
	}
	chain, leaf, _, err := identityCertificateChain(raw)
	if err != nil {
		return "", err
	}
	if err = leaf.VerifyHostname(origin.Hostname()); err != nil {
		return "", onboardingError("join", "configured HTTPS certificate differs from the selected enrollment endpoint")
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return "", onboardingError("join", "configured enrollment HTTPS certificate is not currently valid")
	}
	intermediates := x509.NewCertPool()
	for _, der := range chain[1:] {
		cert, e := x509.ParseCertificate(der)
		if e != nil {
			return "", e
		}
		intermediates.AddCert(cert)
	}
	if _, err = leaf.Verify(x509.VerifyOptions{DNSName: origin.Hostname(), Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		return "", nil
	}
	return protocol.Digest(leaf.RawSubjectPublicKeyInfo), nil
}

func (c independentJoinCode) exchange(ctx context.Context, client *http.Client, method string, input, output any) error {
	var raw []byte
	var err error
	if input != nil {
		raw, err = json.Marshal(input)
		if err != nil {
			return err
		}
	}
	path := strings.TrimRight(c.Origin, "/") + "/v1/node-enrollment/" + c.ID
	req, err := http.NewRequestWithContext(ctx, method, path, bytes.NewReader(raw))
	if err != nil {
		return onboardingError("join", "could not construct selected enrollment request")
	}
	req.Header.Set("Authorization", "Bearer "+c.Secret)
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return diagnostic.WithDetail("deployment.identity.exchange", "unavailable", "could not reach the selected authenticated enrollment endpoint", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return onboardingError("join", "selected enrollment request was not accepted; review its Controller receipt")
	}
	if err = decodeConfig(resp.Body, output); err != nil {
		return onboardingError("join", "invalid selected enrollment response")
	}
	return nil
}

func prepareIndependentJoin(ctx context.Context, code, version string, id artifact.Identity, selectedConfig string) (string, error) {
	c, err := decodeIndependentJoinCode(code)
	if err != nil {
		return "", err
	}
	origin, err := c.validate()
	if err != nil {
		return "", err
	}
	transport, err := agent.ManagementRouteTransport(http.DefaultTransport.(*http.Transport), c.DialAddress)
	if err != nil {
		return "", err
	}
	transport.TLSClientConfig = independentJoinTLS(origin, c.Pin)
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return prepareIndependentJoinWithClient(ctx, c, client, version, id, selectedConfig)
}

func prepareIndependentJoinWithClient(ctx context.Context, c independentJoinCode, client *http.Client, version string, id artifact.Identity, selectedConfig string) (string, error) {
	var profile independentNodeProfile
	if err := c.exchange(ctx, client, http.MethodGet, nil, &profile); err != nil {
		return "", err
	}
	config := filepath.Join(profile.Directory, nodeIdentityConfig)
	if profile.ID != c.ID || (selectedConfig != "" && selectedConfig != config) {
		return "", onboardingError("join", "selected enrollment profile differs from the invitation or local configuration")
	}
	request, err := profile.prepare(ctx, profile.Directory, version, id)
	if err != nil {
		return "", err
	}
	var response independentNodeResponse
	if err = c.exchange(ctx, client, http.MethodPost, request, &response); err != nil {
		return "", err
	}
	if response.ID != profile.ID || response.Directory != profile.Directory || response.Version != version || response.Artifact != id || response.RequestSHA256 != request.RequestSHA256 ||
		response.Registration.ExpiresAt != profile.RegistrationExpiresAt {
		return "", onboardingError("join", "selected enrollment response differs from the retained request")
	}
	if _, err = response.finish(ctx, profile.Directory); err != nil {
		return "", err
	}
	return config, nil
}
