package protocol

import (
	"crypto/ecdh"
	"encoding/json"
	"errors"
)

// Selection names an original native handoff, not a native operation,
// arbitrary source path or new authorization grant.
type HandoffSelection struct {
	ID        string `json:"id"`
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	Mode      string `json:"mode"`
	LinkID    string `json:"link_id"`
}

func (s HandoffSelection) Validate() error {
	if !ValidID(s.ID) || !ValidID(s.Sender) || !ValidID(s.Recipient) || s.Sender == s.Recipient || !ValidSTLLinkID(s.LinkID) {
		return errors.New("select exact distinct endpoints, transfer and native Link identity")
	}
	switch s.Mode {
	case "wireguard", "ipsec", "wss", "quic", "masque", STLModeSpoof:
		return nil
	default:
		return errors.New("select supported native protected handoff family")
	}
}
func (s HandoffSelection) Resource() string { return "stl:" + s.LinkID }

type HandoffIntent struct {
	HandoffSelection
	Epoch            string `json:"epoch"`
	WriterGeneration string `json:"writer_generation,omitempty"`
	Actor            string `json:"actor"`
	// An explicitly reviewed successor delivery of the same retained
	// generated original. The historical source and receipt are immutable.
	RecoveryOriginalID        string `json:"recovery_original_id,omitempty"`
	RecoverySourceOperation   string `json:"recovery_source_operation,omitempty"`
	RecoverySourceFingerprint string `json:"recovery_source_fingerprint,omitempty"`
	RecoverySourceWriter      string `json:"recovery_source_writer,omitempty"`
}

func (s HandoffIntent) Validate() error {
	if s.HandoffSelection.Validate() != nil || !ValidID(s.Epoch) || !ValidWriterGeneration(s.WriterGeneration) || s.Actor == "" {
		return errors.New("invalid protected handoff intent")
	}
	if s.RecoveryOriginalID != "" {
		if !ValidID(s.RecoveryOriginalID) || s.RecoveryOriginalID == s.ID ||
			!ValidID(s.RecoverySourceOperation) || !ValidDigest(s.RecoverySourceFingerprint) ||
			!ValidWriterGeneration(s.RecoverySourceWriter) || !ValidDigest(s.WriterGeneration) ||
			s.RecoverySourceWriter == s.WriterGeneration {
			return errors.New("invalid successor handoff source binding")
		}
	} else if s.RecoverySourceOperation != "" || s.RecoverySourceFingerprint != "" || s.RecoverySourceWriter != "" {
		return errors.New("unexpected successor handoff source")
	}
	return nil
}

func (s HandoffIntent) OriginalSelection() HandoffSelection {
	out := s.HandoffSelection
	if s.RecoveryOriginalID != "" {
		out.ID = s.RecoveryOriginalID
	}
	return out
}

type HandoffBinding struct {
	Intent             HandoffIntent `json:"intent"`
	RecipientKeySHA256 string        `json:"recipient_key_sha256"`
}

func (b HandoffBinding) Validate() error {
	if b.Intent.Validate() != nil || !ValidDigest(b.RecipientKeySHA256) {
		return errors.New("invalid protected handoff binding")
	}
	return nil
}

// HPKE application context binds every identity and the selected key.
// Controller is the existing trusted directory for authenticated node
// identities; it is not a holder of private payloads or private HPKE keys.
func (b HandoffBinding) Context() ([]byte, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Domain  string
		Binding HandoffBinding
	}{"nodrix/protected-handoff/hpke-v1", b})
}
func ValidHandoffPublicKey(raw []byte) bool {
	_, err := ecdh.X25519().NewPublicKey(raw)
	return err == nil
}

type HandoffEnvelope struct {
	Binding    HandoffBinding `json:"binding"`
	Ciphertext []byte         `json:"ciphertext"`
}

func (v HandoffEnvelope) Validate() error {
	// DHKEM(X25519) encapsulation (32), AES-GCM tag (16), nonempty payload.
	if v.Binding.Validate() != nil || len(v.Ciphertext) <= 48 {
		return errors.New("invalid sealed handoff")
	}
	return nil
}
func (v HandoffEnvelope) Fingerprint() string { raw, _ := json.Marshal(v); return Digest(raw) }

type HandoffReceipt struct {
	Binding        HandoffBinding `json:"binding"`
	EnvelopeSHA256 string         `json:"envelope_sha256"`
}

func (r HandoffReceipt) Validate() error {
	if r.Binding.Validate() != nil || !ValidDigest(r.EnvelopeSHA256) {
		return errors.New("invalid handoff receipt")
	}
	return nil
}

type HandoffPoll struct {
	Version          int    `json:"version"`
	Node             string `json:"node"`
	Epoch            string `json:"epoch"`
	WriterGeneration string `json:"writer_generation,omitempty"`
	PublicKey        []byte `json:"public_key"`
	After            string `json:"after,omitempty"`
	WriterRecovery   bool   `json:"writer_recovery,omitempty"`
}

func (p HandoffPoll) Validate() error {
	if p.Version != Version || !ValidID(p.Node) || !ValidID(p.Epoch) || !ValidWriterGeneration(p.WriterGeneration) || !ValidHandoffPublicKey(p.PublicKey) || p.After != "" && !ValidID(p.After) {
		return errors.New("invalid protected handoff poll")
	}
	return nil
}

// One selected delivery opportunity, not a native Job or a grant.
type HandoffTask struct {
	Intent       HandoffIntent    `json:"intent"`
	RecipientKey []byte           `json:"recipient_key"`
	Envelope     *HandoffEnvelope `json:"envelope,omitempty"`
}

func (t HandoffTask) Validate() error {
	if t.Intent.Validate() != nil || !ValidHandoffPublicKey(t.RecipientKey) {
		return errors.New("invalid protected handoff task")
	}
	if t.Envelope != nil && (t.Envelope.Validate() != nil || t.Envelope.Binding.Intent != t.Intent || t.Envelope.Binding.RecipientKeySHA256 != Digest(t.RecipientKey)) {
		return errors.New("invalid protected handoff task binding")
	}
	return nil
}

type HandoffPollResult struct {
	Version          int          `json:"version"`
	Node             string       `json:"node"`
	Epoch            string       `json:"epoch"`
	WriterGeneration string       `json:"writer_generation,omitempty"`
	Task             *HandoffTask `json:"task,omitempty"`
}
