package protocol

import (
	"crypto/x509"
	"time"
)

// The exact current leaf is the revision. Neither enrollment nor renewal
// creates a new Node or selects a different Controller writer.
type CredentialRevision struct {
	Version          int    `json:"version"`
	Node             string `json:"node"`
	Epoch            string `json:"epoch"`
	WriterGeneration string `json:"writer_generation,omitempty"`
	Previous         string `json:"previous_sha256"`
}

type CredentialRequest struct {
	CredentialRevision
	CSR []byte `json:"csr_der"`
}

type CredentialOffer struct {
	CredentialRevision
	Chain [][]byte `json:"chain_der"`
}

type CredentialProof struct {
	CredentialRevision
	Next string `json:"next_sha256"`
}

// Only the Controller's local owner can explicitly replace a pending
// selection. A replay must still select the same resulting certificate.
type CredentialRecovery struct {
	CredentialProof
	Supersede string `json:"supersede_sha256,omitempty"`
}

func RenewalTime(leaf *x509.Certificate) time.Time {
	return leaf.NotAfter.Add(-leaf.NotAfter.Sub(leaf.NotBefore) / 3)
}
