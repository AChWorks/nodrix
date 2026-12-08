package engine

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// The modern provider supplies an exact public saved-intent selection and
// a lease-correlated native status. NODRIX compares its requested public
// configuration with that selection, not with a second implementation of
// the provider's kernel/protocol checks. A native result is local evidence,
// never a claim that the peer or an application is reachable.
func stlProviderActive(v protocol.Resource, i stlSavedIntent, status stlResult) bool {
	return exactSTLLifecycleSpec(v, i) && stlLifecycleWitness(v, i, status) &&
		i.Link.DesiredLifecycle == "active" && status.LocalActivation.State == "up" &&
		stlStatusOK(status) && status.Verified && stlReportedTuning(v.Link, status)
}

func stlStatusOK(status stlResult) bool {
	return status.Error.Code == "" && !status.ReconciliationRequired
}

// Only interpret provider-reported tuning facts. Native configuration
// commits and operation receipts are authoritative; effective MTU, queue
// and counter sampling are separate observations. Known contradictory
// queue state is drift; missing optional telemetry is not a second
// admission requirement.
func stlReportedTuning(l *protocol.Link, status stlResult) bool {
	if l.Native == nil || l.Native.TXQueue == nil || status.TXQueue == nil {
		return true
	}
	q := *l.Native.TXQueue
	observed := status.TXQueue
	return observed.Saved == q && (!q.Managed || observed.State != "drift")
}

// The provider's public interface observation is a resource attachment,
// not a prediction of an interface name or proof of any kernel kind.
func stlStatusAttachment(status stlResult) (string, int) {
	var name string
	var index int
	switch status.Link.Backend {
	case "gre", "ipip", "l2tpv3":
		d := status.Gre
		if status.Link.Backend == "ipip" {
			d = status.IPIP
		}
		if status.Link.Backend == "l2tpv3" {
			d = status.L2TP
		}
		name = d.Interface
		if n := positiveInt(d.IfIndex); n != nil {
			index = *n
		}
	case "wireguard":
		name, index = status.WireGuard.Interface, status.WireGuard.IfIndex
	case protocol.STLModeWSS, protocol.STLModeQUIC, protocol.STLModeMASQUE:
		if status.LocalActivation != nil {
			name, index = status.Link.ThroughputInterface, status.LocalActivation.IfIndex
		}
	case "ipsec":
		if status.IPsec != nil {
			name, index = status.IPsec.Interface, status.IPsec.IfIndex
		}
	}
	if name == "" || strings.ContainsAny(name, "\x00\r\n") || index <= 0 {
		return "", 0
	}
	if status.LocalActivation != nil && (status.LocalActivation.State != "up" || status.LocalActivation.IfIndex != index) {
		return "", 0
	}
	return name, index
}

// Linux telemetry is useful when the provider does not supply lossless
// counters/MTU. Match ONLY the selected attachment's identity; never
// duplicate its key, encapsulation, routes, XFRM or interface-kind checks.
// Loss, absence or ambiguity of metrics must not invalidate the native
// operation. Actual NODRIX route effects use a separate strict attachment
// resolution, because those effects are NODRIX-owned.
func stlAttachmentMetrics(status stlResult, k *kernelLink, digest string) *NativeLinkReading {
	name, index := stlStatusAttachment(status)
	if name == "" || k == nil || k.Name != name ||
		(!(protocol.Link{Backend: status.Link.Backend}).IsCarrier() && k.Alias != "stl:"+status.Link.ID) {
		return nil
	}
	n := positiveInt(k.Index)
	if n == nil || *n != index {
		return nil
	}
	in, out := kernelCounters(k.Stats64)
	return &NativeLinkReading{Source: LinuxStats64Source, ArtifactSHA256: digest, Interface: name, IfIndex: index,
		MTUBytes: positiveInt(k.MTU), AdminUp: nativeAdminUp(k.Flags), OperState: nativeOperState(k.OperState), Ingress: in, Egress: out}
}

func stlProviderObservation(v protocol.Resource, i stlSavedIntent, status stlResult, k *kernelLink, digest string) Observation {
	o := Observation{Present: true, Detail: "selected STL saved intent or native activation not verified"}
	if !exactSTLLifecycleSpec(v, i) || !stlResourceWitness(v, i, status) {
		return o
	}
	// Correlated saved ownership is not active state or adoption evidence.
	// Only an already managed resource can reach guarded repair/removal.
	o.Owned = true
	if !stlProviderActive(v, i, status) {
		o.Detail = "selected STL saved configuration; native activation not verified"
		if status.Error.Code != "" {
			o.Detail += ": " + status.Error.Code + " / " + status.Error.Reason
		}
		return o
	}
	o.Exact, o.Owned = true, true
	o.Detail = "STL provider verified selected local configuration; peer traffic not measured"
	o.PassiveLink = stlAttachmentMetrics(status, k, digest)
	if o.PassiveLink != nil && status.Link.ThroughputInterface == o.PassiveLink.Interface && protocol.ValidSTLThroughputRevision(status.Link.ThroughputRevision) {
		o.ThroughputRevision = status.Link.ThroughputRevision
	}
	return o
}

func (s STL) observeSavedAbsent(ctx context.Context, v protocol.Resource) (Observation, error) {
	// Saved absence is not an assertion that an orphaned resource has been
	// removed. This small manager-side check protects scoped removal and
	// NODRIX route dependencies, not a provider protocol implementation.
	rows, err := s.kernel(ctx, false)
	if err != nil {
		return Observation{}, err
	}
	k, err := selectedResourceKernel(rows, v.Instance, selectedCarrierInterface(v))
	if err != nil {
		return Observation{}, err
	}
	if k != nil {
		return Observation{Present: true, Detail: "unclaimed local STL interface; reconcile provider state"}, nil
	}
	return Observation{Exact: true, Detail: "STL saved intent and local attachment absent"}, nil
}

// Public intent identifies receipt existence, not credential retirement.
// Resource absence is sufficient for manager ownership reconciliation;
// never turn it into proof of native post-commit material cleanup.
func stlProtectedAbsenceDetail(v protocol.Resource, i stlSavedIntent, detail string) string {
	if v.Link == nil || !v.Link.IsProtectedSTL() {
		return detail
	}
	b, _ := v.Link.STLNativeMode()
	if slices.Contains(i.RemovalReceipts, b) || b == "wireguard-quic" && slices.Contains(i.RemovalReceipts, "quic_abandonment") {
		return detail + "; native removal/abandonment receipt retained; protected credential retirement is not established by this readback"
	}
	return detail + "; protected credential retirement is not established by this readback"
}

func (s STL) inspectProviderIntent(ctx context.Context, v protocol.Resource, i stlSavedIntent, observed *stlResult) (Observation, error) {
	if i.State == "absent" && len(i.PendingOperations) == 0 {
		o, err := s.observeSavedAbsent(ctx, v)
		if err == nil && o.Exact && !o.Present {
			o.Detail = stlProtectedAbsenceDetail(v, i, o.Detail)
		}
		return o, err
	}
	if !exactSTLLifecycleSpec(v, i) {
		return Observation{Present: true, Detail: "selected STL public intent differs or has pending native operations"}, nil
	}
	reads := s.nativeReadback()
	var status stlResult
	var err error
	if observed != nil {
		status = *observed
	} else {
		status, err = reads.status(ctx, v.Instance)
		if err != nil && (ctx.Err() != nil || !stlResourceWitness(v, i, status)) {
			return Observation{}, err
		}
		if err != nil {
			status.Verified = false
		}
	}
	if !stlResourceWitness(v, i, status) {
		return Observation{Present: true, Detail: "selected STL saved identity changed or was not correlated with status"}, nil
	}
	if err = s.confirmHistoricalIntent(ctx, i); err != nil {
		return Observation{}, err
	}
	// Metrics are optional. The provider's native consistency contract
	// already binds this local result to the selected committed revision.
	var k *kernelLink
	if stlProviderActive(v, i, status) {
		if rows, e := reads.kernel(ctx, true); e == nil {
			k, _ = selectedResourceKernel(rows, v.Instance, selectedCarrierInterface(v))
		}
	}
	return qualifyGREFouObservation(ctx, v, stlProviderObservation(v, i, status, k, s.Digest), reads.ip)
}

// A historical saved record may not carry a provider incarnation.
// Compare the exact public intent again rather than inventing a lifetime.
// Versioned lifecycle operations still require an actual native revision.
func (s STL) confirmHistoricalIntent(ctx context.Context, i stlSavedIntent) error {
	if i.Link != nil && i.Link.ProviderIdentity != (stlProviderIdentity{}) {
		return nil
	}
	after, err := s.savedIntent(ctx, i.ID)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(after, i) {
		return errors.New("historical STL public intent changed during observation")
	}
	return nil
}

func (s STL) resolveProviderAttachment(ctx context.Context, id string, status stlResult) (string, error) {
	name, index := stlStatusAttachment(status)
	if !stlStatusOK(status) || !status.Verified || status.Link.ID != id || name == "" || status.Link.DesiredLifecycle != "" && status.Link.DesiredLifecycle != "active" {
		return "", ErrForeign
	}
	reads := s.nativeReadback()
	rows, err := reads.kernel(ctx, false)
	if err != nil {
		return "", err
	}
	var selected string
	if (protocol.Link{Backend: status.Link.Backend}).IsCarrier() {
		selected = name
	}
	k, err := selectedResourceKernel(rows, id, selected)
	if err != nil {
		return "", err
	}
	if k == nil || k.Name != name || positiveInt(k.Index) == nil || *positiveInt(k.Index) != index {
		return "", errors.New("selected STL attachment changed before NODRIX route operation")
	}
	if status.Link.Backend == "gre" && status.Link.Encapsulation == "fou" {
		if err := verifyGREFouAttachmentReceiver(ctx, *k, reads.ip); err != nil {
			return "", err
		}
	}
	return name, nil
}
