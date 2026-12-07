package protocol

import (
	"errors"
	"slices"
)

const (
	STLTuneAction            = "stl_tune"
	ResourceFeatureSTLTuning = "stl_native_tuning_v1"
	CommandSTLTuningVersion  = 7
)

// Native local queue policy. Managed zero is distinct from unmanaged.
type STLTXQueuePolicy struct {
	Managed bool   `json:"managed"`
	Packets uint32 `json:"packets"`
}

func (p STLTXQueuePolicy) Validate() error {
	if !p.Managed && p.Packets != 0 {
		return errors.New("unmanaged TX queue cannot carry a packet count")
	}
	return nil
}
func (m STLMTUPolicy) Validate() error {
	switch m.Mode {
	case "unmanaged", "auto":
		if m.Bytes != 0 {
			return errors.New("unmanaged/auto MTU must not carry manual bytes")
		}
	case "manual":
		if m.Bytes < 68 || m.Bytes > 65535 {
			return errors.New("invalid manual IPv4 MTU")
		}
	default:
		return errors.New("select native MTU policy")
	}
	return nil
}

func (l Link) UsesSTLTuningConfig() bool {
	return l.Native != nil && (l.Native.TXQueue != nil || l.Backend == STLModeWireGuard)
}

// One native transaction per selected setting. For dependency-impact
// approval, name the exact provider-dependent set selected by the operator.
type STLTuning struct {
	Selection          InstanceLifecycleSelection `json:"selection"`
	Activation         string                     `json:"activation"`
	MTU                *STLMTUPolicy              `json:"mtu,omitempty"`
	TXQueue            *STLTXQueuePolicy          `json:"tx_queue,omitempty"`
	AllowDependent     bool                       `json:"allow_dependent,omitempty"`
	ExpectedDependents []string                   `json:"expected_dependents,omitempty"`
}

func (c Command) STLTuningTarget() (Resource, error) {
	t := c.STLTuning
	v := c.Resource
	if t == nil || v.Engine != "stl" || v.Link == nil || (t.MTU == nil) == (t.TXQueue == nil) {
		return Resource{}, errors.New("select exactly one native STL tuning policy")
	}
	l := *v.Link
	var n STLPlainConfig
	if l.Native != nil {
		n = *l.Native
	}
	if t.MTU != nil {
		m := *t.MTU
		if err := m.Validate(); err != nil {
			return Resource{}, err
		}
		n.MTU = &m
	} else {
		q := *t.TXQueue
		if err := q.Validate(); err != nil {
			return Resource{}, err
		}
		n.TXQueue = &q
	}
	l.Native = &n
	v.Link = &l
	return v, v.Validate()
}

func (c Command) validateSTLTuning() error {
	t := c.STLTuning
	if t == nil {
		if c.Action == STLTuneAction {
			return errors.New("exact selected STL tuning required")
		}
		return nil
	}
	if c.Action != STLTuneAction || c.InstanceLifecycle != nil || c.CertificateApplication != nil || c.CertificateRecovery != nil || c.EngineMigration != nil || c.RouteTransition != nil || c.Path != nil || c.RepairRevision != "" || c.PreviousProbeRevision != "" {
		return errors.New("native STL tuning is a distinct local-endpoint effect")
	}
	if !ValidDigest(t.Selection.Revision) || !ValidDigest(t.Selection.NativeIdentity) || !ValidDigest(t.Selection.NativeRevision) ||
		(t.Activation != InstanceActive && t.Activation != InstanceStopped) || (t.Selection.NativeState != t.Activation && t.Selection.NativeState != InstanceDrifted) {
		return errors.New("select exact managed STL native identity and retained activation")
	}
	if !slices.IsSorted(t.ExpectedDependents) || len(slices.Compact(slices.Clone(t.ExpectedDependents))) != len(t.ExpectedDependents) {
		return errors.New("select canonical provider dependency identities")
	}
	for _, id := range t.ExpectedDependents {
		if !ValidSTLLinkID(id) || id == c.Resource.Instance {
			return errors.New("invalid selected provider dependent Link ID")
		}
	}
	if len(t.ExpectedDependents) > 0 && !t.AllowDependent {
		return errors.New("dependent impact requires explicit selection")
	}
	_, err := c.STLTuningTarget()
	return err
}

func STLTuningFromInspection(inspect Command, r Receipt, id string, request STLTuning) (Command, error) {
	if inspect.Action != "inspect" || inspect.InstanceLifecycle == nil || inspect.Validate() != nil || r.State != "verified" || r.ValidateFor(inspect, "remote") != nil {
		return Command{}, errors.New("select a verified native STL lifecycle inspection")
	}
	c := inspect
	c.ID, c.Action, c.InstanceLifecycle = id, STLTuneAction, nil
	request.Selection = InstanceLifecycleSelection{Revision: r.LifecycleRevision, NativeIdentity: r.NativeInstanceIdentity, NativeRevision: r.NativeInstanceRevision, NativeState: r.NativeLifecycle}
	request.Activation = r.DesiredLifecycle
	c.STLTuning = &request
	c.Version = c.WireVersion()
	return c, c.Validate()
}
