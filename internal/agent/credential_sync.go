package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Clone the selected route including its canonical authority, custom
// dialer and recovered-writer verifier. Never reuse an authenticated
// connection or resumable session from a previous identity.
func clientWithCredential(client *http.Client, pair tls.Certificate) *http.Client {
	tr := client.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.Certificates = []tls.Certificate{pair}
	tr.TLSClientConfig.ClientSessionCache = nil
	return managementClient(tr, client.Timeout)
}

func (s *Syncer) switchCredential(pair tls.Certificate) {
	s.clientMu.Lock()
	defer s.clientMu.Unlock()
	s.closeManagementClients()
	s.client = clientWithCredential(s.client, pair)
	for i, c := range s.alternateClients {
		s.alternateClients[i] = clientWithCredential(c, pair)
	}
}

func (s *Syncer) requestCredential(ctx context.Context) error {
	c := s.credential
	if c.Request == nil {
		if err := c.prepare(s.j.writerGeneration); err != nil {
			return err
		}
		c.dirty = true
	}
	if !c.matches(s.j.writerGeneration) {
		return errCredential
	}
	if err := c.flush(); err != nil {
		return err
	}
	var offer protocol.CredentialOffer
	if err := s.request(ctx, "POST", "/v1/credentials/renew", c.Request, &offer); err != nil {
		return err
	}
	if offer.CredentialRevision != c.Request.CredentialRevision || len(offer.Chain) < 2 {
		return errCredential
	}
	next := *c.Pending
	next.Chain = offer.Chain
	pair, err := next.pair()
	if err != nil {
		return err
	}
	leaf := pair.Leaf
	issuer, err := x509.ParseCertificate(offer.Chain[1])
	if err != nil || c.leaf.CheckSignatureFrom(issuer) != nil || leaf.CheckSignatureFrom(issuer) != nil ||
		leaf.Subject.CommonName != c.Node || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		!leaf.NotAfter.After(c.leaf.NotAfter) || leaf.NotAfter.After(issuer.NotAfter) ||
		leaf.NotAfter.Sub(leaf.NotBefore) > c.leaf.NotAfter.Sub(c.leaf.NotBefore) {
		return errCredential
	}
	c.Pending = &next
	c.dirty = true
	return s.proveCredential(ctx)
}

func (s *Syncer) proveCredential(ctx context.Context) error {
	c := s.credential
	if !c.matches(s.j.writerGeneration) {
		return errCredential
	}
	if err := c.flush(); err != nil {
		return err
	}
	pair, err := c.Pending.pair()
	if err != nil {
		return err
	}
	now := time.Now()
	if now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter) {
		return errors.New("pending Agent credential is outside its validity interval; check clocks or stage a trusted replacement")
	}
	proof := protocol.CredentialProof{CredentialRevision: c.Request.CredentialRevision, Next: protocol.Digest(pair.Leaf.Raw)}
	var response protocol.CredentialProof
	client := clientWithCredential(s.managementClientAt(s.proofRoute), pair)
	defer client.CloseIdleConnections()
	if err = s.requestVia(ctx, client, "POST", "/v1/credentials/prove", proof, &response, nil); err != nil {
		if managementPathFailure(err) {
			s.proofRoute = (s.proofRoute + 1) % s.routeCount()
		}
		return err
	}
	if proof != response {
		return errCredential
	}
	// The candidate was durably stored before proof. A failed local
	// promotion can always retry the exact proof, even after old expiry.
	c.Active, c.Pending, c.Request, c.leaf = c.Pending, nil, nil, pair.Leaf
	s.credentialWarned = false
	c.dirty = true
	s.switchCredential(pair)
	slog.InfoContext(ctx, "Agent client credential activated", "node", c.Node, "certificate_sha256", proof.Next, "not_after", pair.Leaf.NotAfter)
	return c.flush()
}

func (c *clientCredential) flush() error {
	if !c.dirty {
		return nil
	}
	if err := c.save(); err != nil {
		return err
	}
	c.dirty = false
	return nil
}

// Resume a possibly committed proof before trying the old session. An
// unsuccessful attempt must not disable still-working management.
func (s *Syncer) resumeCredential(ctx context.Context) {
	c := s.credential
	if c == nil || c.Request != nil && c.Request.WriterGeneration != s.j.writerGeneration {
		return
	}
	var err error
	if c.Pending != nil && len(c.Pending.Chain) > 0 {
		err = s.proveCredential(ctx)
	} else if c.dirty {
		err = c.flush()
	}
	if err != nil {
		s.credentialFailure(ctx, err)
	}
}

func (s *Syncer) renewCredential(ctx context.Context, managed bool) {
	c := s.credential
	// This session authenticated with the retained active pair on a
	// newly admitted writer. Never carry the old writer's CSR or proof
	// into a new rotation. Keep the prior file until the next publication.
	if c != nil && c.Request != nil && c.Request.WriterGeneration != s.j.writerGeneration {
		c.Request, c.Pending, c.dirty = nil, nil, false
	}
	if c == nil || c.Pending != nil && len(c.Pending.Chain) > 0 || time.Now().Before(protocol.RenewalTime(c.leaf)) {
		return
	}
	if !managed {
		if !s.credentialWarned {
			slog.WarnContext(ctx, "Agent client expiry approaching without managed renewal; inspect issuer or stage a trusted replacement", "node", c.Node, "not_after", c.leaf.NotAfter)
			s.credentialWarned = true
		}
		return
	}
	s.proofRoute = int(s.activeRoute.Load())
	if err := s.requestCredential(ctx); err != nil {
		s.credentialFailure(ctx, err)
	}
}

func (s *Syncer) credentialFailure(ctx context.Context, err error) {
	slog.WarnContext(ctx, "Agent credential transition incomplete", "node", s.j.node, "not_after", s.credential.leaf.NotAfter, "error", err.Error())
}

// Do not sleep through the renewal window, even if the session itself
// failed at the boundary. Reserve several retry opportunities within the
// remaining lifetime. Never accelerate beyond one wake per second or
// keep accelerating once the usable credentials have expired.
func (s *Syncer) nextSyncDelay() time.Duration {
	delay := s.c.PollInterval
	c := s.credential
	if c == nil {
		return delay
	}
	now := time.Now()
	remaining := c.leaf.NotAfter.Sub(now)
	if c.Pending != nil && len(c.Pending.Chain) > 0 {
		// A committed proof with a lost reply can still be reconciled
		// with the successor even after the previous leaf expires.
		candidate, err := x509.ParseCertificate(c.Pending.Chain[0])
		if err != nil {
			return delay
		}
		lifetime := candidate.NotAfter.Sub(now)
		if remaining <= 0 || lifetime < remaining {
			remaining = lifetime
		}
	} else {
		if until := protocol.RenewalTime(c.leaf).Sub(now); until > 0 {
			return min(delay, until)
		}
		if s.credentialWarned && c.Pending == nil {
			return delay
		}
	}
	if remaining <= 0 {
		return delay
	}
	return min(delay, max(time.Second, remaining/4))
}
