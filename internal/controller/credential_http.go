package controller

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"time"

	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// TLS pools can outlive a leaf or its issuer. Only a verified chain
// still within its lifetime can be used, even on an established socket.
func verifiedClient(r *http.Request, issuer *x509.Certificate) *x509.Certificate {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil
	}
	now := time.Now()
	for _, chain := range r.TLS.VerifiedChains {
		if len(chain) == 0 || !chain[0].Equal(r.TLS.PeerCertificates[0]) || issuer != nil && (len(chain) < 2 || !chain[1].Equal(issuer)) {
			continue
		}
		current := true
		for _, cert := range chain {
			if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				current = false
				break
			}
		}
		if current {
			return chain[0]
		}
	}
	return nil
}

func (i *ClientIssuer) managed(r *http.Request, node string) bool {
	if i == nil || i.Certificate == nil || i.Issue == nil {
		return false
	}
	leaf := verifiedClient(r, i.Certificate)
	return leaf != nil && !leaf.IsCA && leaf.Subject.CommonName == node && i.Certificate.NotAfter.After(leaf.NotAfter)
}

func (s *Store) registerCredentialRemote(m *http.ServeMux, timeout time.Duration, issuer *ClientIssuer) {
	m.HandleFunc("POST /v1/credentials/renew", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		var request protocol.CredentialRequest
		if e := localapi.Decode(r, &request); e != nil {
			s.invalid(w, r, "credential.renew", e, "invalid credential request")
			return
		}
		if !issuer.managed(r, request.Node) {
			s.sendError(w, r, ErrDenied)
			return
		}
		out, e := s.offerCredential(ctx, issuer, verifiedClient(r, issuer.Certificate), request)
		if e != nil {
			s.sendError(w, r, e, identityAttrs(request.Node, "", "")...)
			return
		}
		localapi.JSON(w, 200, out)
	})
	m.HandleFunc("POST /v1/credentials/prove", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		var p protocol.CredentialProof
		if e := localapi.Decode(r, &p); e != nil {
			s.invalid(w, r, "credential.prove", e, "invalid credential proof")
			return
		}
		leaf := verifiedClient(r, nil)
		if leaf == nil || leaf.IsCA {
			s.sendError(w, r, ErrDenied)
			return
		}
		proofCtx, stop := context.WithDeadline(ctx, leaf.NotAfter)
		defer stop()
		if e := s.proveCredential(proofCtx, protocol.Digest(leaf.Raw), p); e != nil {
			s.sendError(w, r, e, identityAttrs(p.Node, "", "")...)
			return
		}
		localapi.JSON(w, 200, p)
	})
}

// No machine, browser or Agent route can stage an external credential.
func (s *Store) registerCredentialOwner(m *http.ServeMux, timeout time.Duration, owner func(uint32) bool) {
	m.HandleFunc("/v1/nodes/{node}/credential", func(w http.ResponseWriter, r *http.Request) {
		uid, ok := localapi.UID(r.Context())
		if !ok || !owner(uid) {
			s.sendError(w, r, ErrDenied)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		node := r.PathValue("node")
		switch r.Method {
		case "POST":
			var selection protocol.CredentialRecovery
			if err := localapi.Decode(r, &selection); err != nil {
				s.invalid(w, r, "credential.recover", err, "invalid credential recovery")
				return
			}
			if selection.Node != node {
				s.sendError(w, r, ErrConflict)
				return
			}
			if err := s.stageCredential(ctx, selection); err != nil {
				s.sendError(w, r, err, identityAttrs(node, "", "")...)
				return
			}
			localapi.JSON(w, 200, selection)
		case "GET":
			out := protocol.CredentialProof{CredentialRevision: protocol.CredentialRevision{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration}}
			err := s.db.QueryRow(ctx, `SELECT coalesce(n.active_certificate,n.certificate),coalesce(c.certificate,'') FROM nodes n
   LEFT JOIN node_credentials c ON n.id=c.node AND c.activated_at IS NULL AND c.superseded_at IS NULL
   WHERE n.id=$1 AND n.writer_generation=$2 AND n.enrolled AND NOT n.revoked AND EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$2)`, node, s.writerGeneration).Scan(&out.Previous, &out.Next)
			if err != nil {
				s.sendError(w, r, err)
				return
			}
			localapi.JSON(w, 200, out)
		default:
			localapi.Error(w, 405, errors.New("GET or POST required"))
		}
	})
}
