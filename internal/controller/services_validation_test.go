package controller

import (
	"context"
	"testing"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

func TestServiceValidationFields(t *testing.T) {
	valid := func() ServiceChange {
		return ServiceChange{
			ID: "service-one", Name: "One",
			Endpoints:  []ServiceEndpoint{{ID: "entry", Address: "example.test", Protocol: "tcp", Port: 443}},
			Bindings:   []ServiceBindingSelection{{Selection: InspectSelection{Node: "node-a", Resource: "address:one", Source: "central", OperationID: "one"}, Endpoints: []string{"entry"}}},
			PathRunIDs: []string{"run-one"},
		}
	}
	for _, tc := range []struct {
		field  string
		mutate func(*ServiceChange)
	}{
		{"revision", func(v *ServiceChange) { v.ExpectedRevision = -1 }},
		{"id", func(v *ServiceChange) { v.ID = "" }},
		{"name", func(v *ServiceChange) { v.Name = " " }},
		{"collections", func(v *ServiceChange) { v.Bindings = nil }},
		{"endpoint_role", func(v *ServiceChange) { v.Endpoints[0].Role = "other" }},
		{"endpoint_id", func(v *ServiceChange) { v.Endpoints = append(v.Endpoints, v.Endpoints[0]) }},
		{"endpoint_address", func(v *ServiceChange) { v.Endpoints[0].Address = "" }},
		{"endpoint_protocol", func(v *ServiceChange) { v.Endpoints[0].Protocol = "" }},
		{"endpoint_port", func(v *ServiceChange) { v.Endpoints[0].Port = 0 }},
		{"binding", func(v *ServiceChange) { v.Bindings = append(v.Bindings, v.Bindings[0]) }},
		{"binding_endpoint", func(v *ServiceChange) { v.Bindings[0].Endpoints = []string{"unknown"} }},
		{"path", func(v *ServiceChange) { v.PathRunIDs = append(v.PathRunIDs, "run-one") }},
	} {
		t.Run(tc.field, func(t *testing.T) {
			v := valid()
			tc.mutate(&v)
			// Invalid input must be rejected before any storage access; the
			// specific field failure must survive the actual public save.
			_, err := (&Store{}).SaveService(context.Background(), v, "fixture-owner")
			d := diagnostic.Describe(err)
			if d.Class != "validation" || d.Stage != "service.validation."+tc.field || d.Cause == "" {
				t.Fatal("wrong service field diagnostic", d)
			}
		})
	}
	v := valid()
	v.Endpoints[0].Protocol, v.Endpoints[0].Port = "custom-protocol", 0
	v.Bindings[0].Endpoints = []string{"entry", "entry"}
	got, err := normalizeServiceChange(v)
	if err != nil || len(got.Bindings[0].Endpoints) != 1 {
		t.Fatal("existing permissive normalization changed", err)
	}
	v.Endpoints, v.Bindings, v.PathRunIDs = []ServiceEndpoint{}, []ServiceBindingSelection{}, []string{}
	if _, err := normalizeServiceChange(v); err != nil {
		t.Fatal("empty catalog selections remain valid", err)
	}
}
