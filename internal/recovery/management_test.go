package recovery

import (
	"reflect"
	"testing"
)

func TestManagementComparison(t *testing.T) {
	op := func(source, id, state, fingerprint, receipt string) ManagementOperation {
		return ManagementOperation{Identity: OperationIdentity{Source: source, ID: id}, Resource: "stl:fixture", State: state, Fingerprint: fingerprint, ReceiptSHA256: receipt}
	}
	c := ManagementEvidence{
		Resources: []ManagementAuthority{
			{Resource: "same", AuthorityKnown: true, Fence: 2},
			{Resource: "different", AuthorityKnown: true, Fence: 2},
			{Resource: "unknown"},
			{Resource: "controller-only", AuthorityKnown: true},
		},
		Operations: []ManagementOperation{
			op("local", "same", "verified", "fp", "local"),
			op("remote", "same", "verified", "fp", "remote"),
			op("remote", "both-pending", "dispatched", "fp", ""),
			op("remote", "lost", "dispatched", "fp", ""),
			op("remote", "older-agent", "verified", "fp", "r"),
			op("remote", "different-command", "verified", "fp", "r"),
			op("remote", "different-receipt", "uncertain", "fp", "r"),
			op("remote", "uncertain", "uncertain", "fp", "r"),
			op("remote", "controller-only", "queued", "fp", ""),
		},
	}
	a := ManagementEvidence{
		Resources: []ManagementAuthority{
			{Resource: "same", AuthorityKnown: true, Fence: 2},
			{Resource: "different", AuthorityKnown: true, Fence: 2, LocalAuthority: true},
			{Resource: "unknown", AuthorityKnown: true},
			{Resource: "agent-only", AuthorityKnown: true},
		},
		Operations: []ManagementOperation{
			op("local", "same", "verified", "fp", "local"),
			op("remote", "same", "verified", "fp", "remote"),
			op("remote", "both-pending", "pending", "fp", ""),
			op("remote", "lost", "verified", "fp", "r"),
			op("remote", "older-agent", "pending", "fp", ""),
			op("remote", "different-command", "verified", "other", "r"),
			op("remote", "different-receipt", "verified", "fp", "other"),
			op("remote", "uncertain", "uncertain", "fp", "r"),
			op("local", "agent-only", "verified", "fp", "r"),
		},
	}
	got := CompareManagement(c, a)
	wantAuthority := map[string]string{"same": "matching_authority", "different": "different_authority", "unknown": "authority_unavailable", "controller-only": "controller_only", "agent-only": "agent_only"}
	for _, r := range got.Authority {
		if wantAuthority[r.Resource] != r.State {
			t.Fatal("incorrect authority observation", r)
		}
		delete(wantAuthority, r.Resource)
	}
	wantOperations := map[string]string{"remote:both-pending": "both_unresolved", "remote:lost": "agent_receipt_only", "remote:older-agent": "controller_receipt_only", "remote:different-command": "different_command", "remote:different-receipt": "different_receipt", "remote:uncertain": "matching_uncertain", "remote:controller-only": "controller_only", "local:agent-only": "agent_only"}
	for _, r := range got.Operations {
		k := r.Identity.Source + ":" + r.Identity.ID
		if wantOperations[k] != r.State {
			t.Fatal("incorrect operation observation", r)
		}
		delete(wantOperations, k)
	}
	if got.MatchingTerminalReceipts != 2 || len(wantAuthority) != 0 || len(wantOperations) != 0 {
		t.Fatal("missing comparison, or source namespaces collapsed", got)
	}
	if !reflect.DeepEqual(got, CompareManagement(c, a)) {
		t.Fatal("comparison order is unstable")
	}
}
