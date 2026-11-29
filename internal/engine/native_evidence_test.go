package engine

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestNativePassiveReading(t *testing.T) {
	// Matches the installed STL v0.1.37 machine status contract.
	for _, backend := range []string{"gre", "ipip"} {
		t.Run(backend, func(t *testing.T) {
			raw := `{"schema_version":1,"interface_verified":true,"link":{"backend":"BACKEND","encapsulation":"native"},"BACKEND_state":{"interface":"stl_test","ifindex":6,"encapsulation":"native","rx_bytes":18446744073709551615,"rx_packets":2,"rx_errors":0,"tx_bytes":75244992,"tx_packets":null,"tx_errors":-1}}`
			var status stlResult
			if err := json.Unmarshal([]byte(strings.ReplaceAll(raw, "BACKEND", backend)), &status); err != nil {
				t.Fatal(err)
			}
			var k kernelLink
			if err := json.Unmarshal([]byte(`{"ifname":"stl_test","ifindex":6,"mtu":1472,"linkinfo":{"info_kind":"`+backend+`"}}`), &k); err != nil {
				t.Fatal(err)
			}
			r := passiveNativeLink(status, k, "digest")
			if r == nil || r.Source != "stl_link_status" || r.ArtifactSHA256 != "digest" || r.IfIndex != 6 || r.Interface != "stl_test" || r.MTUBytes == nil || *r.MTUBytes != 1472 || r.Ingress.Bytes == nil || *r.Ingress.Bytes != ^uint64(0) || r.Ingress.Packets == nil || *r.Ingress.Packets != 2 || r.Ingress.Errors == nil || *r.Ingress.Errors != 0 || r.Egress.Bytes == nil || *r.Egress.Bytes != 75244992 || r.Egress.Packets != nil || r.Egress.Errors != nil {
				t.Fatalf("incorrect projection: %+v", r)
			}
			for _, tc := range []struct {
				name   string
				change func(*stlResult, *kernelLink)
			}{
				{"unverified", func(s *stlResult, k *kernelLink) { s.Verified = false }},
				{"non-native", func(s *stlResult, k *kernelLink) { s.Link.Encapsulation = "other" }},
				{"index missing", func(s *stlResult, k *kernelLink) { k.Index = nil }},
				{"index mismatch", func(s *stlResult, k *kernelLink) { k.Index = json.RawMessage("7") }},
				{"name mismatch", func(s *stlResult, k *kernelLink) { k.Name = "other" }},
				{"kind mismatch", func(s *stlResult, k *kernelLink) { k.Info.Kind = "other" }},
				{"missing status", func(s *stlResult, k *kernelLink) { s.Gre = stlNativeStatus{}; s.IPIP = stlNativeStatus{} }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					s, c := status, k
					tc.change(&s, &c)
					if passiveNativeLink(s, c, "") != nil {
						t.Fatal("unattributable reading")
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

func TestOptionalTelemetryDecoding(t *testing.T) {
	var s stlResult
	if err := json.Unmarshal([]byte(`{"schema_version":1,"gre_state":{"interface":"x","ifindex":"unknown","rx_bytes":{},"rx_packets":0}}`), &s); err != nil {
		t.Fatal(err)
	}
	if observedCounter(s.Gre.RXBytes) != nil || observedCounter(s.Gre.RXErrors) != nil || observedCounter(s.Gre.RXPackets) == nil || *observedCounter(s.Gre.RXPackets) != 0 {
		t.Fatal("optional value semantics")
	}
	if err := json.Unmarshal([]byte(`{"gre_state":{"interface":123}}`), &s); err == nil {
		t.Fatal("original interface decoding contract changed")
	}
	var k kernelLink
	if err := json.Unmarshal([]byte(`{"ifname":"x","ifindex":"unknown","mtu":{}}`), &k); err != nil {
		t.Fatal(err)
	}
	if positiveInt(k.Index) != nil || positiveInt(k.MTU) != nil {
		t.Fatal("invalid optional kernel values")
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
		if r.Ingress.Bytes == nil || r.Egress.Bytes == nil || r.Ingress.Packets == nil || r.Egress.Packets == nil || r.Ingress.Errors == nil || r.Egress.Errors == nil || r.MTUBytes == nil {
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
