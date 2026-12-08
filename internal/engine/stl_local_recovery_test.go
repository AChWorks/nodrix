package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

func TestNativeQuickHandoffRecovery(t *testing.T) {
	ctx := context.Background()
	const source, dest = "/private/.stl-handoff-original.tmp", "/private/recovered"
	for _, backend := range []string{"wireguard", "ipsec"} {
		t.Run(backend, func(t *testing.T) {
			calls := 0
			raw := `{"schema_version":1,"operation":"link_recover_handoff","link_id":"` + providerFixtureID + `","backend":"` + backend + `","handoff_file":"` + dest + `","recovered":true,"private_key":"DO_NOT_RETAIN"}`
			response := raw
			var failure error
			caller := carrierCallFunc(func(_ context.Context, in io.Reader, args ...string) ([]byte, error) {
				calls++
				if in != nil || !reflect.DeepEqual(args, []string{"link", "recover-handoff", "--source", source, "--output", dest, "--confirm", providerFixtureID}) {
					t.Fatal(args)
				}
				return []byte(response), failure
			})
			r, err := recoverSTLHandoff(ctx, caller, providerFixtureID, source, dest)
			if err != nil || r.Backend != backend || !observedBool(r.Recovered, true) || calls != 1 {
				t.Fatal(r, err, calls)
			}
			b, _ := json.Marshal(r)
			if strings.Contains(string(b), "DO_NOT_RETAIN") {
				t.Fatal("private field retained")
			}
			for _, tc := range [][3]string{{"invalid", source, dest}, {providerFixtureID, "relative", dest}, {providerFixtureID, source, source}} {
				if _, err = recoverSTLHandoff(ctx, caller, tc[0], tc[1], tc[2]); err == nil || calls != 1 {
					t.Fatal("invalid selection invoked native operation", tc, err, calls)
				}
			}
			for _, bad := range []string{
				strings.Replace(raw, providerFixtureID, providerSiblingID, 1),
				strings.Replace(raw, dest, source, 1),
				strings.Replace(raw, backend, "masque", 1),
				strings.Replace(raw, "true", "false", 1),
				strings.Replace(raw, `"recovered":true,`, "", 1),
				strings.TrimSuffix(raw, "}") + `,"error":{"code":"conflict"}}`,
			} {
				response = bad
				before := calls
				if _, err = recoverSTLHandoff(ctx, caller, providerFixtureID, source, dest); err == nil || calls != before+1 {
					t.Fatal("bad receipt accepted or replayed", bad, calls, err)
				}
			}
			failure = errors.New("native publication unconfirmed")
			before := calls
			if _, err = recoverSTLHandoff(ctx, caller, providerFixtureID, source, dest); !errors.Is(err, failure) || calls != before+1 {
				t.Fatal("native failure retried or concealed", err)
			}
		})
	}
}

func TestNativeWireGuardCredentialRetirement(t *testing.T) {
	ctx := context.Background()
	const key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	calls := 0
	raw := `{"schema_version":1,"operation":"credential_retire","link_id":"` + providerFixtureID + `","retired":true,"private_key":"DO_NOT_RETAIN"}`
	response := raw
	caller := carrierCallFunc(func(_ context.Context, in io.Reader, args ...string) ([]byte, error) {
		calls++
		if in != nil || !reflect.DeepEqual(args, []string{"link", "credential", "retire", providerFixtureID, "--confirm", providerFixtureID, "--public-key", key}) {
			t.Fatal(args)
		}
		return []byte(response), nil
	})
	for _, changed := range []bool{true, false} {
		response = raw
		if !changed {
			response = strings.Replace(raw, "true", "false", 1)
		}
		r, err := retireSTLWireGuardCredential(ctx, caller, providerFixtureID, key)
		if err != nil || !observedBool(r.Retired, changed) {
			t.Fatal(r, err)
		}
		b, _ := json.Marshal(r)
		if strings.Contains(string(b), "DO_NOT_RETAIN") {
			t.Fatal("private field retained")
		}
	}
	if calls != 2 {
		t.Fatal(calls)
	}
	for _, k := range []string{"", "invalid", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="} {
		if _, err := retireSTLWireGuardCredential(ctx, caller, providerFixtureID, k); err == nil || calls != 2 {
			t.Fatal("invalid public identity admitted", calls, err)
		}
	}
	for _, bad := range []string{strings.Replace(raw, providerFixtureID, providerSiblingID, 1),
		strings.Replace(raw, "credential_retire", "retire-wss", 1),
		strings.Replace(raw, `"retired":true,`, "", 1),
		strings.TrimSuffix(raw, "}") + `,"outcome":"failed"}`} {
		response = bad
		before := calls
		if _, err := retireSTLWireGuardCredential(ctx, caller, providerFixtureID, key); err == nil || calls != before+1 {
			t.Fatal("invalid native receipt accepted", bad, err)
		}
	}
}

func TestNativeWSSReplacementSelection(t *testing.T) {
	ctx := context.Background()
	plan := `{"schema_version":1,"old_link_id":"` + providerFixtureID + `","recovery_state":"committed_health_unverified","old_link_committed":true,"crash_journal_retained":false,"old_resources_reserved":true,"old_identity_reserved":true,"old_restore_blocked":false,"host_mutated":false,"original_deletion_proven":false,"reboot_performed":false,"steps":["DO_NOT_RETAIN"]}`
	receipt := `{"schema_version":1,"operation":"wss_supersede","outcome":"quarantined_old","old_link_id":"` + providerFixtureID + `","replacement_link_id":"` + providerSiblingID + `","changed":true,"old_restore_blocked":true,"original_deletion_proven":false,"host_mutated":false,"replacement_traffic_verified":false,"reboot_performed":false,"private_key":"DO_NOT_RETAIN"}`
	planResponse, receiptResponse := plan, receipt
	reads, mutations := 0, 0
	caller := carrierCallFunc(func(_ context.Context, in io.Reader, args ...string) ([]byte, error) {
		if in != nil {
			t.Fatal("unexpected stdin")
		}
		switch {
		case reflect.DeepEqual(args, []string{"link", "plan-wss-replacement", providerFixtureID}):
			reads++
			return []byte(planResponse), nil
		case reflect.DeepEqual(args, []string{"link", "supersede-wss", providerFixtureID, "--replacement", providerSiblingID, "--confirm", providerFixtureID}):
			mutations++
			return []byte(receiptResponse), nil
		default:
			t.Fatal(args)
			return nil, nil
		}
	})
	p, err := planSTLWSSReplacement(ctx, caller, providerFixtureID)
	if err != nil || reads != 1 || mutations != 0 {
		t.Fatal(p, err, reads, mutations)
	}
	raw, _ := json.Marshal(p)
	if strings.Contains(string(raw), "DO_NOT_RETAIN") {
		t.Fatal("untyped provider text retained")
	}
	var reviewed STLWSSReplacementPlan
	if err = json.Unmarshal(raw, &reviewed); err != nil {
		t.Fatal(err)
	}
	for _, changed := range []bool{true, false} {
		receiptResponse = receipt
		if !changed {
			receiptResponse = strings.Replace(receipt, `"changed":true`, `"changed":false`, 1)
		}
		r, err := supersedeSTLWSS(ctx, caller, providerFixtureID, providerSiblingID, reviewed)
		if err != nil || !observedBool(r.Changed, changed) || !observedBool(r.ReplacementTrafficVerified, false) {
			t.Fatal(r, err)
		}
		raw, _ = json.Marshal(r)
		if strings.Contains(string(raw), "DO_NOT_RETAIN") {
			t.Fatal("private field retained")
		}
	}
	if reads != 3 || mutations != 2 {
		t.Fatal(reads, mutations)
	}
	planResponse = strings.Replace(plan, `"old_restore_blocked":false`, `"old_restore_blocked":true`, 1)
	if _, err = supersedeSTLWSS(ctx, caller, providerFixtureID, providerSiblingID, reviewed); err == nil || mutations != 2 {
		t.Fatal("stale plan accepted", err)
	}
	if _, err = supersedeSTLWSS(ctx, caller, providerFixtureID, providerFixtureID, reviewed); err == nil || reads != 4 || mutations != 2 {
		t.Fatal("same identity replacement accepted", err)
	}
	planResponse = plan
	for _, bad := range []string{
		strings.Replace(receipt, providerSiblingID, providerFixtureID, 1),
		strings.Replace(receipt, `"old_restore_blocked":true`, `"old_restore_blocked":false`, 1),
		strings.Replace(receipt, `"replacement_traffic_verified":false`, `"replacement_traffic_verified":true`, 1),
		strings.Replace(receipt, `"host_mutated":false`, `"host_mutated":true`, 1),
		strings.Replace(receipt, `"original_deletion_proven":false`, `"original_deletion_proven":true`, 1),
		strings.Replace(receipt, `"reboot_performed":false,`, "", 1),
	} {
		receiptResponse = bad
		before := mutations
		if _, err = supersedeSTLWSS(ctx, caller, providerFixtureID, providerSiblingID, reviewed); err == nil || mutations != before+1 {
			t.Fatal("contradictory receipt accepted or retried", bad, err)
		}
	}
	for _, bad := range []string{strings.Replace(plan, providerFixtureID, providerSiblingID, 1),
		strings.Replace(plan, `"old_identity_reserved":true`, `"old_identity_reserved":false`, 1),
		strings.Replace(plan, `"host_mutated":false`, `"host_mutated":true`, 1),
		strings.Replace(plan, `"original_deletion_proven":false,`, "", 1),
		strings.TrimSuffix(plan, "}") + `,"error":{"code":"state"}}`} {
		planResponse = bad
		before := mutations
		if _, err = supersedeSTLWSS(ctx, caller, providerFixtureID, providerSiblingID, reviewed); err == nil || mutations != before {
			t.Fatal("invalid assessment authorized effect", bad, err)
		}
	}
}
