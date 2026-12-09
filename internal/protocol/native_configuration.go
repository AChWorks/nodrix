package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
)

const NativeConfigurationAction = "configuration_apply"
const ResourceFeatureNativeConfiguration = "native_configuration_apply_v1"
const CommandNativeConfigurationVersion = 10

// Target is an exact typed public native specification, never a shell
// command, raw provider file or protected material. The same selected
// instance and retained activation bind the snapshot replacement.
type NativeConfigurationApplication struct {
	Target     Resource                   `json:"target"`
	Selection  InstanceLifecycleSelection `json:"selection"`
	Activation string                     `json:"activation"`
}

type NativeConfigurationRecovery struct {
	CertificateRecovery
	Target Resource `json:"target"`
}

func (c Command) IsSnapshotApplication() bool {
	return c.Action == CertificateApplyAction || c.Action == NativeConfigurationAction
}
func (c Command) SnapshotRecovery() *CertificateRecovery {
	if c.ConfigurationRecovery != nil {
		return &c.ConfigurationRecovery.CertificateRecovery
	}
	return c.CertificateRecovery
}
func (c Command) SnapshotSelection() (InstanceLifecycleSelection, string) {
	if c.ConfigurationApplication != nil {
		return c.ConfigurationApplication.Selection, c.ConfigurationApplication.Activation
	}
	if c.CertificateApplication != nil {
		return c.CertificateApplication.Selection, c.CertificateApplication.Activation
	}
	return InstanceLifecycleSelection{}, ""
}
func (c Command) SnapshotTarget() (Resource, error) {
	if c.ConfigurationApplication != nil {
		return c.ConfigurationApplication.Target, nil
	}
	return c.CertificateTarget()
}
func (c Command) ConfigurationTarget() *Resource {
	if c.ConfigurationApplication != nil {
		return &c.ConfigurationApplication.Target
	}
	if c.ConfigurationRecovery != nil {
		return &c.ConfigurationRecovery.Target
	}
	return nil
}
func validConfigurationTarget(from, to Resource) bool {
	if from.Validate() != nil || to.Validate() != nil || from.Key() != to.Key() || (from.Engine != "backhaul" && from.Engine != "frp") {
		return false
	}
	a, _ := json.Marshal(from)
	b, _ := json.Marshal(to)
	return !bytes.Equal(a, b)
}

func (c Command) validateNativeConfiguration() error {
	a, r := c.ConfigurationApplication, c.ConfigurationRecovery
	if a == nil && r == nil {
		if c.Action == NativeConfigurationAction {
			return errors.New("exact native configuration application required")
		}
		return nil
	}
	if c.InstanceLifecycle != nil || c.CertificateApplication != nil || c.CertificateRecovery != nil || c.STLTuning != nil ||
		c.EngineMigration != nil || c.RouteTransition != nil || c.Path != nil || c.QuickPairing != nil || c.RepairRevision != "" || c.PreviousProbeRevision != "" {
		return errors.New("native configuration application cannot combine independent operations")
	}
	if r != nil {
		if a != nil || c.Action != "reconcile" || !ValidID(r.OperationID) || !ValidDigest(r.Fingerprint) ||
			(r.Source != "remote" && r.Source != "local") || (r.Direction != "resume" && r.Direction != "rollback") ||
			!validConfigurationTarget(c.Resource, r.Target) {
			return errors.New("select exact pending native configuration and recovery direction")
		}
		return nil
	}
	if c.Action != NativeConfigurationAction || !validConfigurationTarget(c.Resource, a.Target) ||
		!ValidDigest(a.Selection.Revision) || !ValidDigest(a.Selection.NativeIdentity) || !ValidDigest(a.Selection.NativeRevision) ||
		(a.Activation != InstanceActive && a.Activation != InstanceStopped) ||
		(a.Selection.NativeState != a.Activation && a.Selection.NativeState != InstanceDrifted) {
		return errors.New("select exact managed native configuration revision and retained activation")
	}
	return nil
}

func ConfigurationActionFromInspection(inspect Command, r Receipt, id string, target Resource) (Command, error) {
	if inspect.Action != "inspect" || inspect.InstanceLifecycle == nil || inspect.Validate() != nil || r.State != "verified" || r.ValidateFor(inspect, "remote") != nil {
		return Command{}, errors.New("select a verified native lifecycle inspection")
	}
	c := inspect
	c.ID, c.Action, c.InstanceLifecycle = id, NativeConfigurationAction, nil
	c.ConfigurationApplication = &NativeConfigurationApplication{Target: target, Activation: r.DesiredLifecycle,
		Selection: InstanceLifecycleSelection{Revision: r.LifecycleRevision, NativeIdentity: r.NativeInstanceIdentity, NativeRevision: r.NativeInstanceRevision, NativeState: r.NativeLifecycle}}
	c.Version = c.WireVersion()
	return c, c.Validate()
}
