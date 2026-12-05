package protocol

import (
	"encoding/json"
	"errors"
)

// ProbeConfiguration describes the last applied and effective definition
// reported by an Agent. It is advisory, not a health or authority grant.
type ProbeConfiguration struct {
	ID                  string           `json:"id"`
	Revision            string           `json:"revision,omitempty"`
	Fence               int64            `json:"fence"`
	LocalAuthority      bool             `json:"local_authority"`
	State               string           `json:"state"`
	ScheduledCollection bool             `json:"scheduled_collection"`
	Managed             *ProbeDefinition `json:"managed,omitempty"`
	Local               *ProbeDefinition `json:"local,omitempty"`
	Effective           *ProbeDefinition `json:"effective,omitempty"`
}

func (v ProbeConfiguration) EffectiveOrigin() string {
	if v.Effective == nil {
		return ""
	}
	if v.State == "managed" {
		return "managed"
	}
	return "local"
}
func (v ProbeConfiguration) EffectiveRevision() string {
	if v.Effective == nil {
		return ""
	}
	if v.State == "managed" {
		return v.Revision
	}
	return v.Effective.Digest()
}
func (v ProbeConfiguration) Validate() error {
	if !ValidID(v.ID) || v.Fence < 0 || (v.Revision != "" && !ValidDigest(v.Revision)) {
		return errors.New("invalid reported probe identity")
	}
	for _, d := range []*ProbeDefinition{v.Managed, v.Local, v.Effective} {
		if d != nil && (d.Spec.ID != v.ID || d.Validate() != nil) {
			return errors.New("invalid reported probe definition")
		}
	}
	if v.Managed != nil && v.Revision == "" {
		return errors.New("managed definition requires revision")
	}
	if v.ScheduledCollection && (v.Effective == nil || v.Effective.Paused) {
		return errors.New("inconsistent scheduling report")
	}
	matches := func(a, b *ProbeDefinition) bool { return a != nil && b != nil && a.Digest() == b.Digest() }
	switch v.State {
	case "managed":
		if !matches(v.Managed, v.Effective) {
			return errors.New("inconsistent managed report")
		}
	case "local":
		if v.Revision != "" || v.Managed != nil || !matches(v.Local, v.Effective) {
			return errors.New("inconsistent local report")
		}
	case "conflict":
		if (v.Local == nil) != (v.Effective == nil) || (v.Local != nil && !matches(v.Local, v.Effective)) {
			return errors.New("inconsistent conflict report")
		}
	case "retired":
		if v.Revision == "" || v.Managed != nil || v.Effective != nil {
			return errors.New("inconsistent retired report")
		}
	case "absent":
		if v.Revision != "" || v.Managed != nil || v.Effective != nil || v.Local != nil {
			return errors.New("inconsistent absent report")
		}
	case "unavailable":
		if v.Effective != nil || v.Local != nil {
			return errors.New("inconsistent unavailable report")
		}
	default:
		return errors.New("unknown probe configuration state")
	}
	return nil
}

type ProbeCatalog struct {
	Version          int                  `json:"version"`
	Node             string               `json:"node"`
	Epoch            string               `json:"epoch"`
	WriterGeneration string               `json:"writer_generation,omitempty"`
	Known            bool                 `json:"known"`
	Sampling         bool                 `json:"sampling"`
	Definitions      []ProbeConfiguration `json:"definitions"`
}

func (c ProbeCatalog) Validate() error {
	if c.Version != Version || !ValidID(c.Node) || !ValidID(c.Epoch) || !ValidWriterGeneration(c.WriterGeneration) || c.Definitions == nil || (!c.Known && c.Sampling) {
		return errors.New("invalid probe catalog identity")
	}
	prev := ""
	for _, v := range c.Definitions {
		if v.ID <= prev || v.Validate() != nil || (!c.Known && v.State != "unavailable") || (!c.Sampling && v.ScheduledCollection) {
			return errors.New("invalid or duplicate probe catalog definition")
		}
		prev = v.ID
	}
	return nil
}

// UsesFRPDependencies identifies the codec needed for the entire exact
// snapshot, including inactive or unavailable managed definitions. A
// digest confirmation must negotiate the same capability as publication.
func (c ProbeCatalog) UsesFRPDependencies() bool {
	for _, v := range c.Definitions {
		for _, d := range []*ProbeDefinition{v.Managed, v.Local, v.Effective} {
			if d != nil && d.Spec.UsesFRPDependencies() {
				return true
			}
		}
	}
	return false
}

func (c ProbeCatalog) Digest() string { raw, _ := json.Marshal(c); return Digest(raw) }

type ProbeCatalogPublication struct {
	PollSequence int64        `json:"poll_sequence"`
	Catalog      ProbeCatalog `json:"catalog"`
}
