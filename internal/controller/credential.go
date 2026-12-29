package controller

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Only the dedicated client issuer is eligible. The runtime keeps the
// protected key locator and existing issuance/trust checks outside Store.
type ClientIssuer struct {
	Certificate *x509.Certificate
	Issue       func(node string, old *x509.Certificate, csr *x509.CertificateRequest) ([][]byte, error)
}

func reserveInitialCredential(ctx context.Context, tx pgx.Tx, node, writer, cert string) error {
	tag, err := tx.Exec(ctx, `INSERT INTO node_credentials(certificate,node,writer_generation,activated_at)
 VALUES($1,$2,$3,clock_timestamp()) ON CONFLICT DO NOTHING`, cert, node, writer)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrConflict
	}
	return err
}

// All transitions serialize with revocation, writer recovery and each
// other. Issuance is never an authentication grant.
func (s *Store) credentialTx(ctx context.Context, r protocol.CredentialRevision, fn func(pgx.Tx, string) error) error {
	if r.Version != protocol.Version || r.Epoch != s.epoch || r.WriterGeneration != s.writerGeneration || !protocol.ValidID(r.Node) || !protocol.ValidDigest(r.Previous) {
		return ErrDenied
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = s.lockCurrentWriter(ctx, tx); err != nil {
		return err
	}
	var active string
	err = tx.QueryRow(ctx, `SELECT coalesce(active_certificate,certificate) FROM nodes
 WHERE id=$1 AND writer_generation=$2 AND enrolled AND NOT revoked FOR UPDATE`, r.Node, r.WriterGeneration).Scan(&active)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return err
	}
	if err = fn(tx, active); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type pendingCredential struct {
	digest, request string
	chain           []byte
}

func pendingFor(ctx context.Context, tx pgx.Tx, node string) (pendingCredential, error) {
	var p pendingCredential
	err := tx.QueryRow(ctx, `SELECT certificate,request_sha256,issued_chain FROM node_credentials
 WHERE node=$1 AND activated_at IS NULL AND superseded_at IS NULL`, node).Scan(&p.digest, &p.request, &p.chain)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, nil
	}
	return p, err
}

func reserveCredential(ctx context.Context, tx pgx.Tx, proof protocol.CredentialProof, request string, chain []byte) error {
	tag, err := tx.Exec(ctx, `INSERT INTO node_credentials(certificate,node,writer_generation,previous,request_sha256,issued_chain)
 VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, proof.Next, proof.Node, proof.WriterGeneration, proof.Previous, request, chain)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrConflict
	}
	return err
}

func (s *Store) offerCredential(ctx context.Context, issuer *ClientIssuer, old *x509.Certificate, r protocol.CredentialRequest) (protocol.CredentialOffer, error) {
	out := protocol.CredentialOffer{CredentialRevision: r.CredentialRevision}
	if issuer == nil || issuer.Certificate == nil || issuer.Issue == nil || old == nil || r.Previous != protocol.Digest(old.Raw) || old.Subject.CommonName != r.Node || old.IsCA || old.CheckSignatureFrom(issuer.Certificate) != nil {
		return out, ErrDenied
	}
	csr, err := x509.ParseCertificateRequest(r.CSR)
	if err != nil || csr.CheckSignature() != nil || csr.Subject.CommonName != r.Node || bytes.Equal(csr.RawSubjectPublicKeyInfo, old.RawSubjectPublicKeyInfo) {
		return out, ErrDenied
	}
	request := protocol.Digest(r.CSR)
	err = s.credentialTx(ctx, r.CredentialRevision, func(tx pgx.Tx, active string) error {
		now := time.Now()
		if active != r.Previous || now.Before(protocol.RenewalTime(old)) || !now.Before(old.NotAfter) {
			return ErrDenied
		}
		pending, err := pendingFor(ctx, tx, r.Node)
		if err != nil {
			return err
		}
		if pending.digest != "" {
			if pending.request != request {
				return ErrConflict
			}
			return json.Unmarshal(pending.chain, &out.Chain)
		}
		out.Chain, err = issuer.Issue(r.Node, old, csr)
		if err != nil {
			return err
		}
		if len(out.Chain) < 2 {
			return ErrConflict
		}
		raw, err := json.Marshal(out.Chain)
		if err != nil {
			return err
		}
		proof := protocol.CredentialProof{CredentialRevision: r.CredentialRevision, Next: protocol.Digest(out.Chain[0])}
		return reserveCredential(ctx, tx, proof, request, raw)
	})
	return out, err
}

func (s *Store) stageCredential(ctx context.Context, r protocol.CredentialRecovery) error {
	if !protocol.ValidDigest(r.Next) || r.Previous == r.Next {
		return ErrConflict
	}
	return s.credentialTx(ctx, r.CredentialRevision, func(tx pgx.Tx, active string) error {
		if active != r.Previous {
			return ErrConflict
		}
		pending, err := pendingFor(ctx, tx, r.Node)
		if err != nil {
			return err
		}
		if pending.digest == r.Next {
			return nil
		}
		if pending.digest != r.Supersede {
			return ErrConflict
		}
		if pending.digest != "" {
			if _, err = tx.Exec(ctx, "UPDATE node_credentials SET superseded_at=clock_timestamp() WHERE certificate=$1", pending.digest); err != nil {
				return err
			}
		}
		return reserveCredential(ctx, tx, r.CredentialProof, "", nil)
	})
}

func (s *Store) proveCredential(ctx context.Context, peer string, p protocol.CredentialProof) error {
	if peer != p.Next || !protocol.ValidDigest(peer) || peer == p.Previous {
		return ErrDenied
	}
	return s.credentialTx(ctx, p.CredentialRevision, func(tx pgx.Tx, active string) error {
		var activated bool
		err := tx.QueryRow(ctx, `SELECT activated_at IS NOT NULL FROM node_credentials
  WHERE certificate=$1 AND node=$2 AND writer_generation=$3 AND previous=$4 AND superseded_at IS NULL`, peer, p.Node, p.WriterGeneration, p.Previous).Scan(&activated)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDenied
		}
		if err != nil {
			return err
		}
		if activated && active == peer {
			return nil
		}
		if activated || active != p.Previous {
			return ErrDenied
		}
		if _, err = tx.Exec(ctx, "UPDATE node_credentials SET activated_at=clock_timestamp() WHERE certificate=$1", peer); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE nodes SET active_certificate=$2 WHERE id=$1", p.Node, peer)
		return err
	})
}
