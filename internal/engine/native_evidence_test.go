package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func nativeEvidenceFixture(t *testing.T, backend, stats string) (stlResult, kernelLink, protocol.Resource) {
	t.Helper()
	// Legacy STL v0.1.37 serializes missing counters as zero. The
	// projection must never consume those values, even if nonzero.
	raw := `{"schema_version":1,"interface_verified":true,"link":{"id":"lnk_11111111111111111111111111111111","backend":"BACKEND","encapsulation":"native","local_address":"10.0.0.1/30","peer_address":"10.0.0.2/30"},"BACKEND_state":{"interface":"stl_test","ifindex":6,"encapsulation":"native","rx_bytes":0,"rx_packets":1234,"rx_errors":0,"tx_bytes":999,"tx_packets":0,"tx_errors":0}}`
	var status stlResult
	if err := json.Unmarshal([]byte(strings.ReplaceAll(raw, "BACKEND", backend)), &status); err != nil {
		t.Fatal(err)
	}
	var k kernelLink
	row := `{"ifname":"stl_test","ifindex":6,"ifalias":"stl:lnk_11111111111111111111111111111111","mtu":1472,"linkinfo":{"info_kind":"BACKEND","info_data":{"local":"192.0.2.1","remote":"192.0.2.2"}}`
	if stats != "" {
		row += `,"stats64":` + stats
	}
	if err := json.Unmarshal([]byte(strings.ReplaceAll(row+"}", "BACKEND", backend)), &k); err != nil {
		t.Fatal(err)
	}
	v := protocol.Resource{Engine: "stl", Instance: "lnk_11111111111111111111111111111111", Link: &protocol.Link{Backend: backend, Local: "10.0.0.1/30", Peer: "10.0.0.2/30", UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2"}}
	return status, k, v
}

func TestNativePassiveReading(t *testing.T) {
	for _, backend := range []string{"gre", "ipip"} {
		t.Run(backend, func(t *testing.T) {
			status, k, v := nativeEvidenceFixture(t, backend, `{"rx":{"bytes":18446744073709551615,"packets":2,"errors":0},"tx":{"bytes":75244992,"packets":null,"errors":-1}}`)
			o := nativeLinkObservation(status, &k, v, "digest")
			r := o.PassiveLink
			if !o.Exact || !o.Owned || !o.Present || r == nil || r.Source != "linux_ip_link_stats64" || r.ArtifactSHA256 != "digest" || r.IfIndex != 6 || r.Interface != "stl_test" || r.MTUBytes == nil || *r.MTUBytes != 1472 || r.Ingress.Bytes == nil || *r.Ingress.Bytes != ^uint64(0) || r.Ingress.Packets == nil || *r.Ingress.Packets != 2 || r.Ingress.Errors == nil || *r.Ingress.Errors != 0 || r.Egress.Bytes == nil || *r.Egress.Bytes != 75244992 || r.Egress.Packets != nil || r.Egress.Errors != nil {
				t.Fatalf("incorrect projection: %+v", o)
			}
			for _, tc := range []struct {
				name   string
				change func(*stlResult, *kernelLink)
				exact  bool
			}{
				{"unverified", func(s *stlResult, k *kernelLink) { s.Verified = false }, false},
				{"non-native", func(s *stlResult, k *kernelLink) { s.Link.Encapsulation = "other" }, false},
				{"index missing", func(s *stlResult, k *kernelLink) { k.Index = nil }, true},
				{"index mismatch", func(s *stlResult, k *kernelLink) { k.Index = json.RawMessage("7") }, true},
				{"name mismatch", func(s *stlResult, k *kernelLink) { k.Name = "other" }, true},
				{"kind mismatch", func(s *stlResult, k *kernelLink) { k.Info.Kind = "other" }, false},
				{"underlay mismatch", func(s *stlResult, k *kernelLink) { k.Info.Data.Local = "192.0.2.3" }, false},
				{"wrong resource", func(s *stlResult, k *kernelLink) { s.Link.ID = "lnk_22222222222222222222222222222222" }, false},
				{"missing status identity", func(s *stlResult, k *kernelLink) { s.Gre = stlNativeStatus{}; s.IPIP = stlNativeStatus{} }, true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					s, c := status, k
					tc.change(&s, &c)
					o := nativeLinkObservation(s, &c, v, "digest")
					if o.PassiveLink != nil || o.Exact != tc.exact || o.Owned != tc.exact {
						t.Fatalf("identity/receipt regression: %+v", o)
					}
				})
			}
			k.MTU = json.RawMessage(`"unknown"`)
			if r := passiveNativeLink(status, k, ""); r == nil || r.MTUBytes != nil {
				t.Fatal("unknown MTU must not discard valid counters")
			}
		})
	}
}

func TestNativeCounterAvailability(t *testing.T) {
	// Compare exact serialized direction projections: missing counters
	// must stay absent rather than become zero after crossing the full
	// STL identity + kernel inventory observation boundary.
	for _, backend := range []string{"gre", "ipip"} {
		for _, tc := range []struct {
			name, stats, ingress, egress string
		}{
			{"missing stats", "", "{}", "{}"},
			{"null stats", "null", "{}", "{}"},
			{"empty stats", "{}", "{}", "{}"},
			{"malformed stats", `[]`, "{}", "{}"},
			{"missing directions", `{"rx":{"bytes":0}}`, `{"bytes":0}`, "{}"},
			{"null directions", `{"rx":null,"tx":null}`, "{}", "{}"},
			{"malformed direction", `{"rx":"invalid","tx":{"packets":7}}`, "{}", `{"packets":7}`},
			{"null fields", `{"rx":{"bytes":null,"packets":0,"errors":null},"tx":{"bytes":17,"packets":null}}`, `{"packets":0}`, `{"bytes":17}`},
			{"malformed fields", `{"rx":{"bytes":{},"packets":3,"errors":-1},"tx":{"bytes":18446744073709551616,"packets":1.5,"errors":"0"}}`, `{"packets":3}`, "{}"},
			{"observed zeros", `{"rx":{"bytes":0,"packets":0,"errors":0},"tx":{"bytes":0,"packets":0,"errors":0}}`, `{"bytes":0,"packets":0,"errors":0}`, `{"bytes":0,"packets":0,"errors":0}`},
			{"nonzero", `{"rx":{"bytes":41,"packets":2,"errors":3},"tx":{"bytes":42,"packets":4,"errors":5}}`, `{"bytes":41,"packets":2,"errors":3}`, `{"bytes":42,"packets":4,"errors":5}`},
		} {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				s, k, v := nativeEvidenceFixture(t, backend, tc.stats)
				o := nativeLinkObservation(s, &k, v, "digest")
				if !o.Exact || !o.Owned || !o.Present || o.PassiveLink == nil {
					t.Fatalf("optional metrics altered effect admission: %+v", o)
				}
				r := o.PassiveLink
				rx, _ := json.Marshal(r.Ingress)
				tx, _ := json.Marshal(r.Egress)
				if string(rx) != tc.ingress || string(tx) != tc.egress {
					t.Fatalf("counter availability lost: rx=%s tx=%s", rx, tx)
				}
			})
		}
	}
}

func TestOptionalTelemetryDecoding(t *testing.T) {
	var s stlResult
	if err := json.Unmarshal([]byte(`{"schema_version":1,"gre_state":{"interface":"x","ifindex":"unknown","rx_bytes":{},"rx_packets":0}}`), &s); err != nil {
		t.Fatal(err)
	}
	if positiveInt(s.Gre.IfIndex) != nil {
		t.Fatal("invalid optional upstream identity")
	}
	if err := json.Unmarshal([]byte(`{"gre_state":{"interface":123}}`), &s); err == nil {
		t.Fatal("original interface decoding contract changed")
	}
	var k kernelLink
	if err := json.Unmarshal([]byte(`{"ifname":"x","ifindex":"unknown","mtu":{},"stats64":false}`), &k); err != nil {
		t.Fatal(err)
	}
	if positiveInt(k.Index) != nil || positiveInt(k.MTU) != nil {
		t.Fatal("invalid optional kernel values")
	}
}

func TestKernelInventoryOptionalStats(t *testing.T) {
	for _, tc := range []struct {
		name          string
		withStats     bool
		statsResponse string
		statsError    error
		wantCalls     int
		wantCounter   bool
	}{
		{"single inventory with stats", true, `[{"ifname":"x","stats64":{"rx":{"bytes":0}}}]`, nil, 1, true},
		{"missing stats is not a failure", true, `[{"ifname":"x"}]`, nil, 1, false},
		{"malformed optional stats is not a failure", true, `[{"ifname":"x","stats64":false}]`, nil, 1, false},
		{"unsupported stats fallback", true, "", errors.New("unsupported"), 2, false},
		{"invalid inventory fallback", true, "invalid", nil, 2, false},
		{"ordinary route/removal inventory", false, "", nil, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			rows, err := readKernelLinks(context.Background(), func(_ context.Context, args ...string) ([]byte, error) {
				calls++
				if slices.Equal(args, []string{"-j", "-d", "-s", "link", "show"}) {
					return []byte(tc.statsResponse), tc.statsError
				}
				if !slices.Equal(args, []string{"-j", "-d", "link", "show"}) {
					t.Fatalf("unexpected args %v", args)
				}
				return []byte(`[{"ifname":"x"}]`), nil
			}, tc.withStats)
			if err != nil || calls != tc.wantCalls || len(rows) != 1 || rows[0].Name != "x" {
				t.Fatalf("inventory=%+v calls=%d err=%v", rows, calls, err)
			}
			rx, _ := kernelCounters(rows[0].Stats64)
			if (rx.Bytes != nil) != tc.wantCounter {
				t.Fatal("unexpected availability")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	_, err := readKernelLinks(ctx, func(_ context.Context, _ ...string) ([]byte, error) {
		calls++
		cancel()
		return nil, errors.New("canceled")
	}, true)
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("canceled inventory retried: %v %d", err, calls)
	}
}

// Explicit opt-in, read-only native integration. Specs identify existing
// authorized test resources; never create, adopt, remove or send traffic.
func TestNativeSTLPassiveEvidence(t *testing.T) {
	if os.Getenv("NODRIX_TEST_NATIVE_LINK_EVIDENCE") != "1" {
		t.Skip("requires existing authorized native STL test links")
	}
	var specs []protocol.Resource
	if err := json.Unmarshal([]byte(os.Getenv("NODRIX_TEST_NATIVE_EVIDENCE_SPECS")), &specs); err != nil || len(specs) == 0 {
		t.Fatal("provide existing test resource specs")
	}
	s := STL{Binary: os.Getenv("NODRIX_TEST_STL_BINARY"), IP: os.Getenv("NODRIX_TEST_STL_IP"), Digest: os.Getenv("NODRIX_TEST_STL_DIGEST")}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, v := range specs {
		if v.Validate() != nil || v.Engine != "stl" {
			t.Fatal("invalid native test resource")
		}
		o, err := s.Inspect(ctx, v)
		if err != nil || !o.Exact || !o.Present || !o.Owned || o.PassiveLink == nil {
			t.Fatalf("expected verified local native evidence for %s: %+v %v", v.Key(), o, err)
		}
		r := o.PassiveLink
		if r.Source != "linux_ip_link_stats64" || r.Ingress.Bytes == nil || r.Egress.Bytes == nil || r.Ingress.Packets == nil || r.Egress.Packets == nil || r.Ingress.Errors == nil || r.Egress.Errors == nil || r.MTUBytes == nil {
			t.Fatal("installed test binary did not report expected native counters")
		}
		t.Logf("%s interface=%s index=%d mtu=%d ingress_bytes=%d egress_bytes=%d", v.Link.Backend, r.Interface, r.IfIndex, *r.MTUBytes, *r.Ingress.Bytes, *r.Egress.Bytes)
		wrong := v
		l := *v.Link
		l.Local = l.Peer
		wrong.Link = &l
		o, err = s.Inspect(ctx, wrong)
		if err != nil || o.Exact || o.PassiveLink != nil {
			t.Fatalf("mismatched intent attributed evidence: %+v %v", o, err)
		}
	}
}

// Optional local state is decoded alongside counters from the same
// identity-verified native row; malformed/missing fields do not
// fabricate administrative down or change effect/lineage predicates.
func TestNativeLinkOperationalState(t *testing.T) {
	for _, backend := range []string{"gre", "ipip"} {
		for _, tc := range []struct {
			name, flags, oper string
			wantAdmin         *bool
			wantOper          string
		}{
			{"up and unknown", `["UP","LOWER_UP"]`, `"UNKNOWN"`, boolPtrForNativeTest(true), "UNKNOWN"},
			{"down", `["NOARP"]`, `"DOWN"`, boolPtrForNativeTest(false), "DOWN"},
			{"observed empty flags", `[]`, `"DORMANT"`, boolPtrForNativeTest(false), "DORMANT"},
			{"missing", "", "", nil, ""},
			{"null", `null`, `null`, nil, ""},
			{"malformed flag", `["UP",null]`, `"UP"`, nil, "UP"},
			{"malformed flags", `false`, `42`, nil, ""},
			{"future state", `["UP","FUTURE_FLAG"]`, `"FUTURE_STATE"`, boolPtrForNativeTest(true), "FUTURE_STATE"},
		} {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				status, k, v := nativeEvidenceFixture(t, backend, `{"rx":{"bytes":0}}`)
				k.Flags, k.OperState = json.RawMessage(tc.flags), json.RawMessage(tc.oper)
				o := nativeLinkObservation(status, &k, v, "digest")
				r := o.PassiveLink
				if !o.Present || !o.Owned || !o.Exact || r == nil || r.Ingress.Bytes == nil || *r.Ingress.Bytes != 0 ||
					(r.AdminUp == nil) != (tc.wantAdmin == nil) || (r.AdminUp != nil && *r.AdminUp != *tc.wantAdmin) || r.OperState != tc.wantOper {
					t.Fatalf("invalid optional local state projection: %+v", r)
				}
				raw, err := json.Marshal(r)
				if err != nil {
					t.Fatal(err)
				}
				var round NativeLinkReading
				if err = json.Unmarshal(raw, &round); err != nil || (round.AdminUp == nil) != (tc.wantAdmin == nil) ||
					(round.AdminUp != nil && *round.AdminUp != *tc.wantAdmin) || round.OperState != tc.wantOper {
					t.Fatal("optional state lost across JSON", string(raw), err)
				}
				k.Index = json.RawMessage("7")
				if o = nativeLinkObservation(status, &k, v, "digest"); !o.Exact || o.PassiveLink != nil {
					t.Fatal("local state attributed to mismatched native identity", o)
				}
			})
		}
	}
}

func boolPtrForNativeTest(v bool) *bool { return &v }
