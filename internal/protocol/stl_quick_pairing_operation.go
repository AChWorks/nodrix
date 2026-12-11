package protocol

import (
	"encoding/json"
	"errors"
	"reflect"
)

const (
	ResourceFeatureSTLQuickPairing = "stl_quick_pairing_v1"
	CommandSTLQuickPairingVersion  = 9
)

// A reviewed native creator/import is an ordinary ensure of a new link.
// The public inputs are known before admission; the actual managed
// Resource is not. A recipient command binds the earlier verified
// sender operation and the exact authenticated delivery receipt.
type STLQuickPairingOperation struct {
	Selection                   STLQuickPairing `json:"selection"`
	SourceOperation             string          `json:"source_operation,omitempty"`
	Sender                      *Resource       `json:"sender,omitempty"`
	Delivery                    *HandoffReceipt `json:"delivery,omitempty"`
	HistoricalSourceFingerprint string          `json:"historical_source_fingerprint,omitempty"`
	HistoricalSourceWriter      string          `json:"historical_source_writer,omitempty"`
	RecoveryDelivery            *HandoffIntent  `json:"recovery_delivery,omitempty"`
}

func (p STLQuickPairing) Reservation(node string) (Resource, error) {
	if err := p.Validate(); err != nil {
		return Resource{}, err
	}
	recipient := node == p.Handoff.Recipient
	if !recipient && node != p.Handoff.Sender {
		return Resource{}, errors.New("select a pairing participant")
	}
	v := Resource{Engine: "stl", Instance: p.Handoff.LinkID}
	if p.WireGuard != nil {
		c := *p.WireGuard
		if recipient {
			c = c.Recipient()
		}
		v.Link = &Link{Backend: STLModeWireGuard, UnderlayLocal: c.UnderlayLocal, UnderlayPeer: c.UnderlayPeer, Local: c.Local, Peer: c.Peer,
			WireGuard: &WireGuardLink{ListenPort: c.ListenPort, PeerPort: c.PeerPort, LocalKeepalive: c.LocalKeepalive,
				PeerKeepalive: c.PeerKeepalive, LocalRoutedPrefixes: c.LocalRoutedPrefixes, PeerRoutedPrefixes: c.PeerRoutedPrefixes}}
	} else if p.Carrier != nil {
		v = p.Carrier.reservation(recipient)
	} else {
		e := p.IPsec.STLIPsecEndpoint
		if recipient {
			e = e.Recipient()
		}
		mode := STLModeIPsecESP
		if e.Encapsulation == "nat-t" {
			mode = STLModeIPsecNATT
		}
		v.Link = &Link{Backend: mode, UnderlayLocal: e.UnderlayLocal, UnderlayPeer: e.UnderlayPeer, Local: e.Local, Peer: e.Peer}
		if !recipient && p.IPsec.MTU != nil {
			v.Link.Native = &STLPlainConfig{MTU: p.IPsec.MTU}
		}
	}
	// The reservation projects only known claims and native inputs.
	// It is not a valid managed Resource until the provider returns its
	// generated public identity; never call a normal Ensure on it.
	return v, nil
}

func (p STLQuickPairing) Equal(q STLQuickPairing) bool {
	a, err := json.Marshal(p)
	b, err2 := json.Marshal(q)
	return err == nil && err2 == nil && string(a) == string(b)
}

// A successor review explicitly selects the immutable earlier creator.
// This is not a change to the old command or its transfer receipt.
func (p STLQuickPairingOperation) UsesHistoricalSource() bool {
	return p.HistoricalSourceFingerprint != ""
}

func (p STLQuickPairingOperation) IsReference() bool {
	return p.SourceOperation != "" && p.Sender == nil && p.Delivery == nil
}

func (c Command) validateQuickPairing(review bool) error {
	p := c.QuickPairing
	if p == nil || (c.Action != "ensure" && c.Action != "reconcile") || c.Path != nil ||
		c.RouteTransition != nil || c.EngineMigration != nil || c.InstanceLifecycle != nil ||
		c.CertificateApplication != nil || c.CertificateRecovery != nil || c.STLTuning != nil || c.ConfigurationTarget() != nil ||
		c.PreviousProbeRevision != "" || c.RepairRevision != "" {
		return errors.New("select a native pairing ensure or exact reconciliation")
	}
	want, err := p.Selection.Reservation(c.Node)
	if err != nil || !reflect.DeepEqual(want, c.Resource) {
		return errors.New("native pairing reservation differs from selected endpoint")
	}
	if c.Node == p.Selection.Handoff.Sender {
		if p.SourceOperation != "" || p.Sender != nil || p.Delivery != nil || p.UsesHistoricalSource() || p.HistoricalSourceWriter != "" || p.RecoveryDelivery != nil {
			return errors.New("unexpected recipient delivery on creator operation")
		}
		return nil
	}
	if !ValidID(p.SourceOperation) || p.SourceOperation == c.ID {
		return errors.New("select earlier native creator operation")
	}
	if p.UsesHistoricalSource() {
		if !ValidDigest(p.HistoricalSourceFingerprint) || !ValidWriterGeneration(p.HistoricalSourceWriter) || !ValidDigest(c.WriterGeneration) || p.HistoricalSourceWriter == c.WriterGeneration {
			return errors.New("invalid historical native creator selection")
		}
		if d := p.RecoveryDelivery; d != nil && (d.Validate() != nil || d.RecoveryOriginalID != p.Selection.Handoff.ID ||
			d.OriginalSelection() != p.Selection.Handoff || d.Epoch != c.Epoch ||
			d.RecoverySourceOperation != p.SourceOperation || d.RecoverySourceFingerprint != p.HistoricalSourceFingerprint ||
			d.RecoverySourceWriter != p.HistoricalSourceWriter) {
			return errors.New("recovery delivery does not bind historical native creator")
		}
	} else if p.HistoricalSourceWriter != "" || p.RecoveryDelivery != nil {
		return errors.New("unexpected historical creator writer")
	}
	if review && c.Action == "ensure" && p.IsReference() {
		return nil
	}
	if p.Sender == nil || p.Delivery == nil || !p.Selection.MatchesCommittedSender(*p.Sender) || p.Delivery.Validate() != nil {
		return errors.New("recipient operation requires exact verified sender and original delivery")
	}
	i := p.Delivery.Binding.Intent
	if p.RecoveryDelivery != nil {
		if i != *p.RecoveryDelivery {
			return errors.New("delivery differs from reviewed successor transfer")
		}
		return nil
	}
	writer := c.WriterGeneration
	if p.UsesHistoricalSource() {
		writer = p.HistoricalSourceWriter
	}
	if i.HandoffSelection != p.Selection.Handoff || i.RecoveryOriginalID != "" ||
		i.Epoch != c.Epoch || i.WriterGeneration != writer {
		return errors.New("delivery does not bind selected native pairing")
	}
	return nil
}

// Validate a future reviewed recipient reference without pretending it
// is an admitted command. Ordinary enqueue, poll and Journal execution
// continue to require Validate, with the concrete delivery and sender.
func (c Command) ValidateReviewedPairing() error {
	if err := c.validateCreationMaterial(); err != nil {
		return err
	}
	if err := c.validateCreationCleanup(); err != nil {
		return err
	}
	if c.QuickPairing == nil || !c.QuickPairing.IsReference() {
		return c.Validate()
	}
	if c.Version != c.WireVersion() || !ValidID(c.ID) || !ValidID(c.Node) || !ValidID(c.Epoch) ||
		c.Fence < 0 || c.Actor == "" || !ValidWriterGeneration(c.WriterGeneration) {
		return errors.New("invalid reviewed operation envelope")
	}
	return c.validateQuickPairing(true)
}

func committedQuickResource(v Resource) bool {
	if v.Validate() != nil || v.Link == nil {
		return false
	}
	if v.Link.IsCarrier() {
		return ValidSTLProviderToken(v.Link.Carrier.ProviderIncarnation, "i1:")
	}
	if v.Link.WireGuard != nil {
		return ValidSTLProviderToken(v.Link.WireGuard.ProviderIncarnation, "i1:")
	}
	return v.Link.IsIPsec()
}

func (p STLQuickPairing) MatchesCommittedSender(v Resource) bool {
	return committedQuickResource(v) && p.MatchesSender(v)
}

func (c Command) MatchesQuickPairingResult(v Resource) bool {
	p := c.QuickPairing
	if p == nil || !committedQuickResource(v) {
		return false
	}
	if c.Node == p.Selection.Handoff.Sender {
		return p.Selection.MatchesCommittedSender(v)
	}
	return p.Sender != nil && p.Selection.MatchesCommittedSender(*p.Sender) && p.Selection.MatchesPair(*p.Sender, v)
}

func (r Receipt) validateQuickPairing(c Command) error {
	if c.QuickPairing != nil && c.Validate() != nil {
		return errors.New("invalid native pairing command")
	}
	if r.QuickPairingResource != nil {
		if c.QuickPairing == nil || c.Action != "ensure" || r.State != "verified" ||
			r.Observed != "present" || !c.MatchesQuickPairingResult(*r.QuickPairingResource) {
			return errors.New("unexpected or mismatched native pairing result")
		}
	} else if c.QuickPairing != nil && c.Action == "ensure" && r.State == "verified" {
		return errors.New("verified native pairing lacks actual managed resource")
	}
	return nil
}

// The receipt, not the initial creator inputs, establishes the exact
// native Resource. Ordinary commands retain their existing projection.
func (r Receipt) VerifiedResource(c Command) (Resource, error) {
	if c.QuickPairing != nil {
		if r.QuickPairingResource == nil || !r.Match(c) || r.validateQuickPairing(c) != nil || r.CurrentFence != c.Fence {
			return Resource{}, errors.New("native pairing has no verified managed result")
		}
		return *r.QuickPairingResource, nil
	}
	return c.VerifiedResource()
}
