package protocol

import "errors"

// The independent instance lifecycle is a versioned command shape. The
// native specification and Resource key do not change when activation
// changes. Revision is the Agent's current exact ownership selection.
const ResourceFeatureInstanceLifecycle = "native_instance_lifecycle"
const CommandInstanceLifecycleVersion = 3

const (
	InstanceActive    = "active"
	InstanceStopped   = "stopped"
	InstanceDetached  = "detached"
	InstanceAbsent    = "absent"
	InstanceUnmanaged = "unmanaged"
	InstanceDrifted   = "drifted"
)

type InstanceLifecycleSelection struct {
	Revision       string `json:"revision,omitempty"`
	NativeIdentity string `json:"native_identity,omitempty"`
	NativeRevision string `json:"native_revision,omitempty"`
	NativeState    string `json:"native_state,omitempty"`
}

func (r Resource) IsEngineInstance() bool {
	return r.Engine == "stl" || r.Engine == "backhaul" || r.Engine == "frp"
}
func (c Command) IsInstanceLifecycleMutation() bool {
	return c.Action == "start" || c.Action == "stop" || c.Action == "restart" || c.Action == "detach"
}
func (c Command) validateInstanceLifecycle() error {
	l := c.InstanceLifecycle
	if l == nil {
		if c.IsInstanceLifecycleMutation() {
			return errors.New("exact instance lifecycle selection required")
		}
		return nil
	}
	if !c.Resource.IsEngineInstance() || c.RepairRevision != "" || c.PreviousProbeRevision != "" || c.EngineMigration != nil || c.RouteTransition != nil || c.Path != nil {
		return errors.New("instance lifecycle requires an exact native engine resource")
	}
	if l.Revision != "" && !ValidDigest(l.Revision) {
		return errors.New("invalid instance ownership revision")
	}
	if (l.NativeIdentity == "") != (l.NativeRevision == "") || l.NativeIdentity != "" && (!ValidDigest(l.NativeIdentity) || !ValidDigest(l.NativeRevision)) {
		return errors.New("invalid exact native configuration selection")
	}
	switch c.Action {
	case "inspect":
		if *l != (InstanceLifecycleSelection{}) {
			return errors.New("instance inspection observes the current revision")
		}
	case "adopt":
		if l.NativeIdentity == "" || l.NativeState != InstanceActive && l.NativeState != InstanceStopped {
			return errors.New("select the observed active or stopped native state for adoption")
		}
	case "remove":
		if !ValidDigest(l.Revision) || (l.NativeState == InstanceAbsent && l.NativeIdentity != "") ||
			(l.NativeState != InstanceAbsent && (l.NativeState != "" || l.NativeIdentity == "")) {
			return errors.New("exact managed instance selection or verified absence required")
		}
	case "start", "stop", "restart", "detach", "release":
		if l.NativeState != "" || !ValidDigest(l.Revision) || c.Action != "release" && l.NativeIdentity == "" {
			return errors.New("exact current instance ownership revision required")
		}
	default:
		return errors.New("unexpected instance lifecycle selection")
	}
	return nil
}

// Result separates management intent from native configuration/activation.
// A present stopped configuration is not a deleted instance; a detached
// configuration is not NODRIX-managed even while its native workload runs.
func (r Receipt) validateInstanceLifecycle(c Command) error {
	if c.Action == STLTuneAction && r.State == "verified" {
		t := c.STLTuning
		if t == nil || r.Observed != "present" || r.DesiredLifecycle != t.Activation || r.NativeLifecycle != t.Activation || r.LifecycleRevision != t.Selection.Revision || r.NativeInstanceIdentity != t.Selection.NativeIdentity || !ValidDigest(r.NativeInstanceRevision) {
			return errors.New("verified STL tuning requires exact retained activation and native identity")
		}
		return nil
	}
	if c.IsSnapshotApplication() && r.State == "verified" {
		selection, activation := c.SnapshotSelection()
		if activation == "" || r.Observed != "present" || r.DesiredLifecycle != activation || r.NativeLifecycle != activation ||
			r.LifecycleRevision != selection.Revision || !ValidDigest(r.NativeInstanceIdentity) || !ValidDigest(r.NativeInstanceRevision) {
			return errors.New("verified snapshot application requires exact retained activation and new native identity")
		}
		return nil
	}
	// A selected Remove retains the ordinary exact-absence receipt contract.
	if c.Action == "remove" && c.InstanceLifecycle != nil && r.State == "verified" && r.Observed != "absent" {
		return errors.New("verified selected removal requires exact absent observation")
	}
	if c.InstanceLifecycle == nil || c.Action == "remove" || r.State != "verified" {
		if r.DesiredLifecycle != "" || r.NativeLifecycle != "" || r.LifecycleRevision != "" || r.NativeInstanceIdentity != "" || r.NativeInstanceRevision != "" {
			return errors.New("unexpected lifecycle evidence")
		}
		return nil
	}
	switch r.DesiredLifecycle {
	case InstanceActive, InstanceStopped, InstanceDetached, InstanceAbsent, InstanceUnmanaged:
	default:
		return errors.New("invalid instance management intent")
	}
	switch r.NativeLifecycle {
	case InstanceActive, InstanceStopped, InstanceAbsent, InstanceDrifted:
	default:
		return errors.New("invalid native activation evidence")
	}
	if (r.NativeLifecycle == InstanceAbsent && r.Observed != "absent") || (r.NativeLifecycle != InstanceAbsent && r.Observed != "present") {
		return errors.New("instance configuration and activation evidence disagree")
	}
	if r.NativeLifecycle == InstanceAbsent {
		if r.NativeInstanceIdentity != "" || r.NativeInstanceRevision != "" {
			return errors.New("absent instance has no native configuration identity")
		}
	} else if !ValidDigest(r.NativeInstanceIdentity) || !ValidDigest(r.NativeInstanceRevision) {
		return errors.New("native configuration identity and revision required")
	}
	if c.Action == "inspect" {
		if r.LifecycleRevision != "" && !ValidDigest(r.LifecycleRevision) {
			return errors.New("invalid observed instance revision")
		}
		return nil
	}
	if r.LifecycleRevision != c.InstanceLifecycle.Revision || r.NativeInstanceIdentity != c.InstanceLifecycle.NativeIdentity || !c.IsInstanceLifecycleMutation() && r.NativeInstanceRevision != c.InstanceLifecycle.NativeRevision || c.Action == "detach" && r.NativeInstanceRevision != c.InstanceLifecycle.NativeRevision {
		return errors.New("lifecycle receipt does not bind the selected revision")
	}
	switch c.Action {
	case "start", "restart":
		if r.DesiredLifecycle == InstanceActive && r.NativeLifecycle == InstanceActive {
			return nil
		}
	case "stop":
		if r.DesiredLifecycle == InstanceStopped && r.NativeLifecycle == InstanceStopped {
			return nil
		}
	case "detach":
		if r.DesiredLifecycle == InstanceDetached && (r.NativeLifecycle == InstanceActive || r.NativeLifecycle == InstanceStopped) {
			return nil
		}
	case "adopt":
		if r.DesiredLifecycle == c.InstanceLifecycle.NativeState && r.NativeLifecycle == r.DesiredLifecycle {
			return nil
		}
	case "release":
		if (r.DesiredLifecycle == InstanceActive || r.DesiredLifecycle == InstanceStopped || r.DesiredLifecycle == InstanceAbsent) && r.NativeLifecycle == r.DesiredLifecycle {
			return nil
		}
		if r.DesiredLifecycle == InstanceDetached && (r.NativeLifecycle == InstanceActive || r.NativeLifecycle == InstanceStopped || r.NativeLifecycle == InstanceAbsent) {
			return nil
		}
	}
	return errors.New("verified lifecycle operation lacks its exact native and management outcome")
}

// For stored desired/returned intent, present denotes managed configuration,
// not proof that a process is running or that a detached workload is absent.
func (r Receipt) ManagedConfigurationPresent(c Command) bool {
	if (c.InstanceLifecycle != nil || c.IsSnapshotApplication() || c.STLTuning != nil) && r.DesiredLifecycle != "" {
		return r.DesiredLifecycle == InstanceActive || r.DesiredLifecycle == InstanceStopped
	}
	return r.Observed == "present"
}

// Prepare from an exact retained inspection, never from a guessed
// revision, retyped native specification or a list-row health badge.
// The Agent independently rechecks both selections at execution.
func InstanceActionFromInspection(inspect Command, r Receipt, id, action string) (Command, error) {
	if inspect.Action != "inspect" || inspect.InstanceLifecycle == nil || inspect.Validate() != nil || r.State != "verified" || r.ValidateFor(inspect, "remote") != nil {
		return Command{}, errors.New("select a verified native lifecycle inspection")
	}
	c := inspect
	c.ID, c.Action = id, action
	c.InstanceLifecycle = &InstanceLifecycleSelection{Revision: r.LifecycleRevision, NativeIdentity: r.NativeInstanceIdentity, NativeRevision: r.NativeInstanceRevision}
	if action == "adopt" {
		c.InstanceLifecycle.NativeState = r.NativeLifecycle
	}
	if action == "remove" {
		if r.DesiredLifecycle != InstanceActive && r.DesiredLifecycle != InstanceStopped {
			return Command{}, errors.New("select an exactly observed managed native configuration for removal")
		}
		if r.NativeLifecycle == InstanceAbsent {
			c.InstanceLifecycle.NativeState = InstanceAbsent
		}
	}
	if action != "adopt" && action != "release" && action != "remove" && !c.IsInstanceLifecycleMutation() {
		return Command{}, errors.New("select an explicit instance lifecycle action")
	}
	if err := c.Validate(); err != nil {
		return Command{}, err
	}
	return c, nil
}
