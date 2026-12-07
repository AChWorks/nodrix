package protocol

import (
	"errors"
	"slices"
	"strconv"
)

const (
	STLModeGREGue           = "gre-gue"
	STLModeIPIPFou          = "ipip-fou"
	STLModeIPIPGue          = "ipip-gue"
	STLModeL2TPv3           = "l2tpv3"
	ResourceFeatureSTLPlain = "stl_native_plain_v1"
	CommandSTLPlainVersion  = 6
)

// Ordinary structured management modes. The existing guided forms have
// their own legacy subset until the approved operator workflow is completed.
func STLPlainModes() []string {
	return []string{"gre", STLModeGREFou, STLModeGREGue, "ipip", STLModeIPIPFou, STLModeIPIPGue, STLModeL2TPv3}
}

func (l Link) UsesPlainNativeConfig() bool {
	return !l.IsIPsec() && !l.IsCarrier() && (l.Native != nil || slices.Contains([]string{STLModeGREGue, STLModeIPIPFou, STLModeIPIPGue, STLModeL2TPv3}, l.Backend))
}

// GRE options are the public native values in STL's frozen Ensure v1
// request. Zero/false are native defaults, not inferred runtime settings.
type STLGREOptions struct {
	TTL          uint8 `json:"ttl,omitempty"`
	TOS          uint8 `json:"tos,omitempty"`
	DisablePMTUD bool  `json:"disable_pmtud,omitempty"`
	Checksum     bool  `json:"checksum,omitempty"`
	Sequence     bool  `json:"sequence,omitempty"`
}

type STLMTUPolicy struct {
	Mode  string `json:"mode"`
	Bytes int    `json:"bytes,omitempty"`
}

type STLPlainConfig struct {
	GRE     *STLGREOptions    `json:"gre,omitempty"`
	MTU     *STLMTUPolicy     `json:"mtu,omitempty"`
	TXQueue *STLTXQueuePolicy `json:"tx_queue,omitempty"`
}

func (l Link) validatePlain() error {
	backend, encap := l.STLNativeMode()
	if l.Key != nil && backend != "gre" {
		return errors.New("GRE key belongs to GRE")
	}
	if encap == "fou" || encap == "gue" {
		// GRE requires an explicit port; IPIP zero selects the native
		// deterministic Link-ID-derived port.
		if backend == "gre" && l.UDPPort == 0 {
			return errors.New("GRE UDP encapsulation requires its receive port")
		}
	} else if l.UDPPort != 0 {
		return errors.New("UDP receive port belongs to UDP encapsulation")
	}
	if l.Native == nil {
		return nil
	}
	if l.Native.GRE != nil && backend != "gre" {
		return errors.New("GRE options belong to GRE")
	}
	return l.validateNativeTuning()
}

func (l Link) validateNativeTuning() error {
	if l.Native == nil {
		return nil
	}
	if m := l.Native.MTU; m != nil {
		if err := m.Validate(); err != nil {
			return err
		}
	}
	if q := l.Native.TXQueue; q != nil {
		return q.Validate()
	}
	return nil
}

// EffectiveUDPPort projects the frozen native IPIP Link-ID derivation
// solely for manager pre-effect conflict claims. The current provider
// exposes the planned port after commit, not a generic fresh-link plan.
// Prefer a supported native pre-create claim contract when available;
// this does not validate or create native receivers.
func (l Link) EffectiveUDPPort(id string) uint16 {
	backend, encap := l.STLNativeMode()
	if encap != "fou" && encap != "gue" {
		return 0
	}
	if l.UDPPort != 0 || backend != "ipip" {
		return l.UDPPort
	}
	if !ValidSTLLinkID(id) {
		return 0
	}
	n, err := strconv.ParseUint(id[4:8], 16, 16)
	if err != nil {
		return 0
	}
	return uint16(49152 + n%16384)
}

func (l Link) PlainEnsureSchema() int {
	if backend, _ := l.STLNativeMode(); backend == "ipip" && l.UDPPort != 0 {
		return 7
	}
	if l.Native != nil && l.Native.MTU != nil {
		return 2
	}
	return 1
}
