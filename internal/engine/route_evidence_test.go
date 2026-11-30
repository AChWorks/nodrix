package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestDirectionalRouteSelection(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		name := "forward"
		if reverse {
			name = "reverse"
		}
		t.Run(name, func(t *testing.T) {
			v := routeFixture(100)
			if reverse {
				v.Route.Source, v.Route.Destination = v.Route.Destination, v.Route.Source
				v.Route.LinkID = "lnk_22222222222222222222222222222222"
			}
			b := v.Route
			for _, tc := range []struct {
				name, slotState, selection, reason                                   string
				slotChange, lookupChange                                             func(map[string]any)
				absent, ambiguous, empty, lookupError, linkError, sourceAbsent, zero bool
				wantErr                                                              bool
			}{
				{name: "selected", slotState: "verified", selection: "selected"},
				{name: "different_device", slotState: "verified", selection: "different", reason: "different_table_or_device", lookupChange: func(m map[string]any) { m["dev"] = "alternate" }},
				{name: "different_table", slotState: "verified", selection: "different", reason: "different_table_or_device", lookupChange: func(m map[string]any) { m["table"] = "100" }},
				{name: "same_device_other_metric", slotState: "verified", selection: "different", reason: "different_destination_or_metric", lookupChange: func(m map[string]any) { m["metric"] = 20 }},
				{name: "broader_prefix", slotState: "verified", selection: "different", reason: "different_destination_or_metric", lookupChange: func(m map[string]any) { m["dst"] = "192.0.2.0/24" }},
				{name: "other_attributes", slotState: "verified", selection: "different", reason: "different_route_attributes", lookupChange: func(m map[string]any) { m["protocol"] = "3" }},
				{name: "gateway_unqualified", slotState: "verified", selection: "unknown", reason: "unqualified_route_shape", lookupChange: func(m map[string]any) { m["gateway"] = "192.0.2.9" }},
				{name: "unknown_flags", slotState: "verified", selection: "unknown", reason: "unqualified_route_shape", lookupChange: func(m map[string]any) { m["flags"] = []string{"onlink"} }},
				{name: "missing_table", slotState: "verified", selection: "unknown", reason: "table_unverified", lookupChange: func(m map[string]any) { delete(m, "table") }},
				{name: "malformed_table", slotState: "verified", selection: "unknown", reason: "table_unverified", lookupChange: func(m map[string]any) { m["table"] = "unknown" }},
				{name: "missing_device", slotState: "verified", selection: "unknown", reason: "identity_unverified", lookupChange: func(m map[string]any) { delete(m, "dev") }},
				{name: "malformed_destination", slotState: "verified", selection: "unknown", reason: "destination_unverified", lookupChange: func(m map[string]any) { m["dst"] = "invalid" }},
				{name: "malformed_source", slotState: "verified", selection: "unknown", reason: "identity_unverified", lookupChange: func(m map[string]any) { m["prefsrc"] = "invalid" }},
				{name: "null_metric", slotState: "verified", selection: "unknown", reason: "metric_unverified", lookupChange: func(m map[string]any) { m["metric"] = nil }},
				{name: "malformed_metric", slotState: "verified", selection: "unknown", reason: "invalid_lookup_response", lookupChange: func(m map[string]any) { m["metric"] = "invalid" }, wantErr: true},
				{name: "implicit_metric_zero", slotState: "verified", selection: "selected", zero: true, slotChange: func(m map[string]any) { delete(m, "metric") }, lookupChange: func(m map[string]any) { delete(m, "metric") }},
				{name: "explicit_metric_zero", slotState: "verified", selection: "selected", zero: true},
				{name: "null_slot_metric", slotState: "verified", selection: "unknown", reason: "slot_metric_unverified", zero: true, slotChange: func(m map[string]any) { m["metric"] = nil }},
				{name: "linkdown", slotState: "verified", selection: "selected", lookupChange: func(m map[string]any) { m["flags"] = []string{"linkdown"} }},
				{name: "lookup_ambiguous", slotState: "verified", selection: "unknown", reason: "ambiguous_lookup", ambiguous: true},
				{name: "lookup_empty", slotState: "verified", selection: "unknown", reason: "invalid_lookup_response", empty: true, wantErr: true},
				{name: "lookup_unsupported", slotState: "verified", selection: "unknown", reason: "lookup_failed", lookupError: true, wantErr: true},
				{name: "slot_absent", slotState: "absent", absent: true},
				{name: "slot_drift", slotState: "present_unverified", slotChange: func(m map[string]any) { m["gateway"] = "192.0.2.9" }},
				{name: "source_absent", slotState: "present_unverified", sourceAbsent: true},
				{name: "link_unverified", slotState: "unknown", linkError: true, wantErr: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					metric := uint32(100)
					if tc.zero {
						metric = 0
					}
					b.Metric = &metric
					makeRow := func() map[string]any {
						return map[string]any{"type": "1", "dst": b.Destination, "dev": "stltest", "protocol": "4", "scope": "253", "prefsrc": b.Source, "metric": metric, "flags": []string{}}
					}
					slot := makeRow()
					if tc.slotChange != nil {
						tc.slotChange(slot)
					}
					lookup := makeRow()
					lookup["table"] = "254"
					if tc.lookupChange != nil {
						tc.lookupChange(lookup)
					}
					lookups := 0
					r := RouteBinding{findLink: func(_ context.Context, id string) (string, error) {
						if id != b.LinkID {
							t.Fatal("wrong link identity")
						}
						if tc.linkError {
							return "", errors.New("link not verified")
						}
						return "stltest", nil
					}, runIP: func(_ context.Context, args ...string) ([]byte, error) {
						switch {
						case reflect.DeepEqual(args, []string{"-j", "-d", "-N", "-4", "route", "show", "table", "main", "exact", b.Destination + "/32"}):
							if tc.absent {
								return []byte("[]"), nil
							}
							return json.Marshal([]any{slot})
						case reflect.DeepEqual(args, []string{"-j", "-4", "address", "show"}):
							addrs := []map[string]any{}
							if !tc.sourceAbsent {
								addrs = append(addrs, map[string]any{"family": "inet", "local": b.Source, "prefixlen": 32})
							}
							return json.Marshal([]any{map[string]any{"ifname": "lo", "flags": []string{"LOOPBACK"}, "addr_info": addrs}})
						case reflect.DeepEqual(args, []string{"-j", "-d", "-N", "-4", "route", "get", "fibmatch", b.Destination, "from", b.Source, "uid", strconv.Itoa(os.Geteuid())}):
							lookups++
							if tc.lookupError {
								return nil, errors.New("unsupported")
							}
							if tc.empty {
								return []byte("[]"), nil
							}
							rows := []any{lookup}
							if tc.ambiguous {
								rows = append(rows, lookup)
							}
							return json.Marshal(rows)
						default:
							t.Fatalf("unexpected native action %v", args)
							return nil, nil
						}
					}}
					// Existing effect inspection must not run lookup or change
					// its exact predicate because optional selection is unavailable.
					o, err := r.Inspect(context.Background(), v)
					if lookups != 0 || (o.Exact && o.Present) != (tc.slotState == "verified") || (err != nil) != tc.linkError {
						t.Fatalf("admission observation %+v %v", o, err)
					}
					got, err := r.ObserveRouteSelection(context.Background(), v)
					if got.SlotState != tc.slotState || (err != nil) != tc.wantErr {
						t.Fatalf("evidence %+v %v", got, err)
					}
					if tc.selection == "" {
						if got.Selection != nil || lookups != 0 {
							t.Fatal("lookup without verified slot")
						}
						return
					}
					s := got.Selection
					wantReads := 1
					if tc.name == "null_slot_metric" {
						wantReads = 0
					}
					if s == nil || s.State != tc.selection || s.Reason != tc.reason || s.Source != b.Source || s.Destination != b.Destination || s.UID != os.Geteuid() || lookups != wantReads {
						t.Fatalf("selection %+v calls=%d", s, lookups)
					}
					if s.LinkDown != (tc.name == "linkdown") {
						t.Fatal("incorrect linkdown evidence")
					}
					if tc.name == "implicit_metric_zero" && (s.Metric == nil || *s.Metric != 0 || !s.MetricImplicit) {
						t.Fatal("implicit route default lost")
					}
					if tc.name == "explicit_metric_zero" && (s.Metric == nil || *s.Metric != 0 || s.MetricImplicit) {
						t.Fatal("explicit zero lost")
					}
				})
			}
		})
	}
}

// Read-only candidate-bound native qualification. Existing exact routes
// only; no new routes, service changes, packets or journal adoption.
func TestNativeDirectedRouteEvidence(t *testing.T) {
	if os.Getenv("NODRIX_TEST_NATIVE_ROUTE_EVIDENCE") != "1" {
		t.Skip("requires authorized native route fixture")
	}
	var specs []struct {
		Resource  protocol.Resource `json:"resource"`
		Slot      string            `json:"slot"`
		Selection string            `json:"selection"`
	}
	if err := json.Unmarshal([]byte(os.Getenv("NODRIX_TEST_NATIVE_ROUTE_EVIDENCE_SPECS")), &specs); err != nil || len(specs) == 0 {
		t.Fatal("explicit expected route fixtures required", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r := RouteBinding{STL: STL{Binary: os.Getenv("NODRIX_TEST_STL_BINARY"), IP: os.Getenv("NODRIX_TEST_STL_IP"), Digest: os.Getenv("NODRIX_TEST_STL_DIGEST")}}
	for _, spec := range specs {
		got, err := r.ObserveRouteSelection(ctx, spec.Resource)
		if err != nil || got.SlotState != spec.Slot {
			t.Fatalf("%s slot %+v err=%v", spec.Resource.Key(), got, err)
		}
		if spec.Selection == "" {
			if got.Selection != nil {
				t.Fatal("unverified slot yielded lookup")
			}
		} else if got.Selection == nil || got.Selection.State != spec.Selection {
			t.Fatalf("%s lookup %+v", spec.Resource.Key(), got.Selection)
		}
		raw, _ := json.Marshal(got)
		t.Logf("%s %s", spec.Resource.Key(), raw)
	}
}
