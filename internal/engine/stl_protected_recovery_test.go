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

func TestProtectedNativeContinuations(t *testing.T) {
	cases := []struct{ mode, action, command, journal, body string }{
		{"wss", "retire", "retire-wss", "wireguard-wss", `"retired":true`},
		{"quic", "retire", "retire-quic", "quic_abandonment", `"retired":true`},
		{"masque", "retire", "retire-masque", "masque", `"retired":true`},
		{"spoof", "retire", "retire-spoof", "spoof", `"retired":true`},
		{"ipsec", "retire", "retire-ipsec", "ipsec", `"operation":"link_retire-ipsec","retired":true`},
		{"ipsec", "activate-staged", "activate-ipsec", "ipsec_pending", `"operation":"link_activate-ipsec","changed":true,"removed":false`},
		{"ipsec", "reconcile", "reconcile-ipsec", "ipsec_remove", `"operation":"link_reconcile-ipsec","changed":true,"removed":true`},
		{"ipsec", "reconcile", "reconcile-ipsec", "ipsec_reapply", `"operation":"link_reconcile-ipsec","changed":false,"removed":false`},
		{"ipsec", "reconcile-xfrm", "reconcile-xfrm-ipsec", "ipsec_xfrm", `"operation":"link_reconcile-xfrm-ipsec","reconciled":true`},
		{"quic", "reconcile-original", "reconcile-quic-original", "quic_recovery", `"operation":"reconcile-quic-original","reconciled":true,"changed":true`},
		{"quic", "reconcile-cold-boot", "reconcile-quic-cold-boot", "quic_recovery", `"operation":"reconcile-quic-cold-boot","reconciled":true,"changed":false`},
		{"masque", "reconcile", "reconcile-masque", "masque_recovery", `"recovery":"abandoned_uncommitted","committed_removed":false,"original_retired":true`},
		{"masque", "reconcile", "reconcile-masque", "masque_recovery", `"recovery":"committed_original_retained","committed_removed":false,"original_retired":false`},
		{"masque", "reconcile", "reconcile-masque", "masque_recovery", `"recovery":"paused_after_verified_absence","committed_removed":false,"original_retired":false`},
		{"masque", "reconcile", "reconcile-masque", "masque_recovery", `"recovery":"completed_remove_after_verified_absence","committed_removed":true,"original_retired":true`},
		{"wss", "reconcile-original", "reconcile-wss-original", "wss_recovery", `"original_object_recovery":true,"journal_cleared":false,"host_vacant_verified":true,"manual_cold_boot_required":true,"scoped_host_compensation_possible":true`},
		{"wss", "reconcile-original", "reconcile-wss-original", "wss_recovery", `"original_object_recovery":true,"journal_cleared":true,"host_vacant_verified":false,"local_activation_verified":true`},
		{"wss", "reconcile-vacant", "reconcile-wss-vacant", "wss_recovery", `"vacant_verified":true,"journal_cleared":true,"host_mutated":false,"removed_committed":false,"retirement_receipt":false,"preserved_committed":false`},
		{"wss", "reconcile-repair-vacant", "reconcile-wss-repair-vacant", "wss_recovery", `"vacant_verified":true,"journal_cleared":true,"host_mutated":false,"removed_committed":false,"retirement_receipt":false,"preserved_committed":true`},
		{"wss", "reconcile-removed", "reconcile-wss-removed", "wss_recovery", `"vacant_verified":true,"journal_cleared":true,"host_mutated":false,"removed_committed":true,"retirement_receipt":true,"preserved_committed":false`},
		{"wss", "arm-cold-boot", "arm-wss-cold-boot", "wss_recovery", `"recovery_method":"owner_approved_cold_boot","checkpoint_persisted":true,"journal_cleared":false,"host_mutated":false,"reboot_performed":false,"kernel_reset_verified":false`},
		{"wss", "reconcile-cold-boot", "reconcile-wss-cold-boot", "wss_recovery", `"recovery_method":"owner_approved_cold_boot","checkpoint_persisted":false,"journal_cleared":true,"host_mutated":false,"reboot_performed":false,"kernel_reset_verified":true`},
	}
	for _, tc := range cases {
		t.Run(tc.mode+"/"+tc.action+"/"+tc.journal, func(t *testing.T) {
			yes := true
			i := stlSavedIntent{Schema: 1, ID: providerFixtureID, State: "pending", RetainedIdentity: &yes, KnownDependents: []string{}, PendingOperations: []string{tc.journal}, RemovalReceipts: []string{}, RecoveryReceipts: []string{}}
			if tc.action == "retire" {
				i.State = "absent"
				i.PendingOperations = []string{}
				i.RemovalReceipts = []string{tc.journal}
			}
			v := STLProtectedIntent{protectedBackend(tc.mode), i}
			raw := []byte(`{"schema_version":1,"link_id":"` + providerFixtureID + `",` + tc.body + `,"private_key":"DO_NOT_RETAIN"}`)
			reads, calls := 0, 0
			current := v
			read := func(_ context.Context, m, id string) (STLProtectedIntent, error) {
				reads++
				if m != tc.mode || id != i.ID {
					t.Fatal(m, id)
				}
				return current, nil
			}
			caller := carrierCallFunc(func(_ context.Context, r io.Reader, a ...string) ([]byte, error) {
				calls++
				if r != nil || !reflect.DeepEqual(a, []string{"link", tc.command, i.ID, "--confirm", i.ID}) {
					t.Fatal(a)
				}
				return raw, nil
			})
			// Review must survive the real CLI JSON round trip.
			b, _ := json.Marshal(v)
			var review STLProtectedIntent
			if err := json.Unmarshal(b, &review); err != nil {
				t.Fatal(err)
			}
			out, err := continueProtected(context.Background(), read, caller, tc.mode, tc.action, i.ID, review)
			if err != nil || reads != 1 || calls != 1 || out.NativeCommand != tc.command || out.ID != i.ID {
				t.Fatal(out, err, reads, calls)
			}
			b, _ = json.Marshal(out)
			if strings.Contains(string(b), "DO_NOT_RETAIN") {
				t.Fatal("private receipt field leaked")
			}
			if tc.action == "reconcile-original" && tc.mode == "wss" && strings.Contains(tc.body, `"journal_cleared":false`) && !observedBool(out.JournalCleared, false) {
				t.Fatal("retained journal promoted to completed")
			}
			current.Intent.KnownDependents = []string{providerSiblingID}
			if _, err = continueProtected(context.Background(), read, caller, tc.mode, tc.action, i.ID, review); err == nil || calls != 1 {
				t.Fatal("stale review executed", err, calls)
			}
			if _, err = continueProtected(context.Background(), read, caller, tc.mode, tc.action, providerSiblingID, review); err == nil || calls != 1 || reads != 2 {
				t.Fatal("wrong ID executed", err, calls, reads)
			}
			c, _ := protectedContinuationFor(tc.mode, tc.action)
			for _, bad := range []string{`{"schema_version":1,"link_id":"` + i.ID + `"}`, strings.Replace(string(raw), i.ID, providerSiblingID, 1), strings.TrimSuffix(string(raw), "}") + `,"error":{"code":"conflict"}}`} {
				if _, err = decodeProtectedContinuation(c, []byte(bad), i.ID); err == nil {
					t.Fatal("invalid receipt accepted", bad)
				}
			}
		})
	}
}

func TestProtectedRetirementAndRecoveryContradictions(t *testing.T) {
	for _, tc := range []struct{ mode, action, body string }{
		{"masque", "retire", `"retired":false`},
		{"wss", "retire", `"retired":true,"operation":"retire-quic"`},
		{"ipsec", "retire", `"retired":true`},
		{"masque", "reconcile", `"recovery":"completed_remove_after_verified_absence","committed_removed":true,"original_retired":false`},
		{"ipsec", "activate-staged", `"operation":"link_activate-ipsec","changed":true,"removed":true`},
		{"wss", "reconcile-original", `"original_object_recovery":true,"journal_cleared":false,"host_vacant_verified":true`},
		{"wss", "arm-cold-boot", `"recovery_method":"owner_approved_cold_boot","checkpoint_persisted":true,"journal_cleared":false,"host_mutated":false,"reboot_performed":true,"kernel_reset_verified":false`},
	} {
		c, _ := protectedContinuationFor(tc.mode, tc.action)
		if _, e := decodeProtectedContinuation(c, []byte(`{"schema_version":1,"link_id":"`+providerFixtureID+`",`+tc.body+`}`), providerFixtureID); e == nil {
			t.Fatal("contradictory receipt", tc)
		}
	}
	if STLProtectedContinuationSupported("spoof", "pause") || STLProtectedContinuationSupported("quic", "activate-staged") || STLProtectedContinuationSupported("masque", "reconcile-cold-boot") {
		t.Fatal("invented provider capability")
	}
}

func TestProtectedPostCommitDiagnostic(t *testing.T) {
	for _, stage := range []string{"credential_retirement", "protected_handoff_cleanup"} {
		raw := []byte(`{"schema_version":1,"error":{"code":"apply_failed","evidence":{"stage":"` + stage + `","desired_state":"committed"},"detail":"DO_NOT_RETAIN"}}`)
		e := pairingNativeFailure(raw, errors.New("DO_NOT_RETAIN"))
		if !strings.Contains(e.Error(), "commit completed") || !strings.Contains(e.Error(), "unconfirmed") || strings.Contains(e.Error(), "DO_NOT_RETAIN") {
			t.Fatal(e)
		}
	}
}
