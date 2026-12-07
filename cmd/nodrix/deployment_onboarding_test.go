package main

import (
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestOnboardingContactEvidence(t *testing.T) {
	now := time.Now().UTC()
	id := installIdentity([]byte("exact executable"))
	r := deployment.ActivationRecord{Request: deployment.ActivationRequest{ID: "first-install", Role: deployment.AgentRole, Target: id},
		Phase: "verified", PreparedAt: now, RestartRequested: true, VerifiedAt: &now,
		VerifiedProcess: &deployment.ProcessEvidence{PID: 44, BootID: "fixture-boot", StartTicks: "12", State: "observed", File: &deployment.FileEvidence{Identity: id}}}
	gen := protocol.Digest([]byte("writer"))
	runtime := protocol.AgentRuntimeObservation{AgentRuntimeReport: protocol.AgentRuntimeReport{Identity: protocol.AgentRuntimeIdentity{
		Artifact: id, OS: "linux", Arch: "amd64", PID: 44, BootID: "fixture-boot", StartTicks: "12"}}, ReceivedAt: now, WriterGeneration: gen}
	inv := protocol.NodeInventory{Node: "fixture-node", Enrolled: true, LastSeen: &now, LastRuntime: &runtime, WriterGeneration: gen, ControllerWriterGeneration: gen}
	if got := onboardingContactState(inv, r); got != "matching_authenticated_runtime_observed" {
		t.Fatal(got)
	}
	for _, mutate := range []func(*protocol.AgentRuntimeIdentity){
		func(v *protocol.AgentRuntimeIdentity) { v.PID++ },
		func(v *protocol.AgentRuntimeIdentity) { v.BootID = "different-boot" },
		func(v *protocol.AgentRuntimeIdentity) { v.StartTicks = "13" },
		func(v *protocol.AgentRuntimeIdentity) { v.Artifact = installIdentity([]byte("different executable")) },
	} {
		other := runtime
		mutate(&other.Identity)
		changed := inv
		changed.LastRuntime = &other
		if got := onboardingContactState(changed, r); got != "different_runtime_observed" {
			t.Fatal("different incarnation matched", got)
		}
	}
	for _, mutate := range []func(*protocol.NodeInventory){
		func(v *protocol.NodeInventory) { v.Revoked = true },
		func(v *protocol.NodeInventory) { v.Enrolled = false },
		func(v *protocol.NodeInventory) { v.LastRuntime = nil },
		func(v *protocol.NodeInventory) { v.ControllerWriterGeneration = protocol.Digest([]byte("new writer")) },
		func(v *protocol.NodeInventory) { later := now.Add(time.Second); v.LastSeen = &later },
	} {
		changed := inv
		mutate(&changed)
		if got := onboardingContactState(changed, r); got != "waiting_authenticated_runtime" {
			t.Fatal("unqualified contact matched", got)
		}
	}
	r.Phase = "restart_requested"
	if got := onboardingContactState(inv, r); got != "native_activation_unverified" {
		t.Fatal("unverified receipt matched", got)
	}
	if validOnboardingActivation(r) {
		t.Fatal("pending receipt with verified process accepted")
	}
	r.Phase = "invalid"
	if validOnboardingActivation(r) {
		t.Fatal("invalid native phase accepted")
	}
}
