package recovery

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

func fixtureCluster() *ClusterObservation {
	owner := "fixture"
	yes := true
	return &ClusterObservation{
		State: "observed", CatalogBasis: "repeatable_read_snapshot", PrivilegeBasis: "native_evaluation_not_snapshot_bound",
		Roles: []ClusterRole{
			{Name: "fixture", Requested: true, Attributes: &RoleAttributes{Login: true, Inherit: true}},
			{Name: "parent", Attributes: &RoleAttributes{Inherit: true}},
		},
		Memberships: []ClusterMembership{{Member: "fixture", Role: "parent", Grantor: "admin", Inherit: &yes, Set: &yes}},
		Tablespaces: []ClusterSpace{{Name: "pg_default", Present: true, Owner: &owner, LoginCreate: &yes, RoleCreate: &yes}},
	}
}

func TestSourceClusterFormatAndReferenceRoundtrip(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		refs    []ExternalReference
		cluster func() *ClusterObservation
	}{
		{"absent", nil, fixtureCluster},
		{"empty", []ExternalReference{}, fixtureCluster},
		{"declared", []ExternalReference{{Scope: ReferenceDatabaseCluster, Locator: "opaque:fixture"}}, fixtureCluster},
		{"partial", nil, func() *ClusterObservation {
			c := fixtureCluster()
			c.State = "partial"
			c.Tablespaces[0].RoleCreate = nil
			return c
		}},
		{"unavailable", nil, func() *ClusterObservation {
			return &ClusterObservation{State: "unavailable", Unavailable: &InventoryFailure{Class: "database_authorization", SQLState: "42501"}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			s, m := fixtureMaterial(t)
			s.Dependencies.Cluster = tc.cluster()
			m.References = tc.refs
			archive := filepath.Join(dir, "bundle.zip")
			manifest, err := Create(ctx, archive, s, m, fixtureDump)
			if err != nil || manifest.Version != ClusterFormatVersion || manifest.hasExternalReferences() != (tc.refs != nil) {
				t.Fatal("V4 creation", err)
			}
			actual, material, err := InspectMaterial(ctx, archive)
			if err != nil || !reflect.DeepEqual(actual, manifest) || !reflect.DeepEqual(material.References, tc.refs) {
				t.Fatal("V4 verified roundtrip", err)
			}
			staged, err := Stage(ctx, archive, filepath.Join(dir, "stage"), nil)
			if err != nil || !reflect.DeepEqual(staged, manifest) {
				t.Fatal("V4 offline stage", err)
			}
			var selection []LocalReferenceSelection
			if len(tc.refs) > 0 {
				file := filepath.Join(dir, "selected")
				if err := os.WriteFile(file, []byte("fixture"), 0600); err != nil {
					t.Fatal(err)
				}
				selection = []LocalReferenceSelection{{Index: 0, Path: file}}
			}
			dest := filepath.Join(dir, "materials")
			receipt, err := StageExternalMaterial(ctx, archive, dest, manifest, selection)
			if err != nil || receipt.ReferencesDeclared != (tc.refs != nil) || len(receipt.Entries) != len(tc.refs) {
				t.Fatal("V4 receipt creation", err)
			}
			reopened, err := ReadExternalMaterialReceipt(ctx, dest, manifest)
			if err != nil || !reflect.DeepEqual(receipt, reopened) {
				t.Fatal("V4 receipt reopen", err)
			}
			if len(tc.refs) > 0 {
				if err := os.Remove(filepath.Join(dest, ReferencesMember)); err != nil {
					t.Fatal(err)
				}
				if _, err := ReadExternalMaterialReceipt(ctx, dest, manifest); err == nil {
					t.Fatal("missing V4 declaration accepted")
				}
			}
			// Exact version and metadata combinations, without changing the
			// historical V1/V2/V3 contracts.
			bad := manifest
			bad.Version = FormatVersion
			if tc.refs != nil {
				bad.Version = ReferenceFormatVersion
			}
			if err := ValidateManifest(bad); err == nil {
				t.Fatal("old format with new cluster metadata accepted")
			}
			bad = manifest
			deps := *bad.Snapshot.Dependencies
			deps.Cluster = nil
			bad.Snapshot.Dependencies = &deps
			if err := ValidateManifest(bad); err == nil {
				t.Fatal("V4 without cluster metadata accepted")
			}
		})
	}
}

func TestSourceClusterStructuralEvidence(t *testing.T) {
	s, _ := fixtureMaterial(t)
	for _, tc := range []struct {
		name   string
		change func(*ClusterObservation)
	}{
		{"missing_root", func(o *ClusterObservation) { o.Roles = o.Roles[1:] }},
		{"duplicate", func(o *ClusterObservation) { o.Roles = append(o.Roles, o.Roles[0]) }},
		{"unexpected_scope", func(o *ClusterObservation) { o.Tablespaces[0].Name = "other" }},
		{"unknown_labeled_observed", func(o *ClusterObservation) { o.Tablespaces[0].RoleCreate = nil }},
		{"inconsistent_grant", func(o *ClusterObservation) { o.Memberships[0].Role = "other" }},
		{"disconnected_ancestor", func(o *ClusterObservation) {
			o.Roles = append(o.Roles, ClusterRole{Name: "disconnected", Attributes: &RoleAttributes{}})
		}},
		{"incomplete_arrays", func(o *ClusterObservation) { o.Memberships = nil }},
		{"unavailable_with_rows", func(o *ClusterObservation) {
			o.State = "unavailable"
			o.Unavailable = &InventoryFailure{Class: "database_error"}
		}},
		{"wrong_basis", func(o *ClusterObservation) { o.PrivilegeBasis = "snapshot" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.Dependencies.Cluster = fixtureCluster()
			tc.change(s.Dependencies.Cluster)
			if err := validateDependencies(s.Dependencies); err == nil {
				t.Fatal("invalid source evidence accepted")
			}
		})
	}
}

func TestCompareScopedSourceCluster(t *testing.T) {
	s, _ := fixtureMaterial(t)
	s.Dependencies.Cluster = fixtureCluster()
	target := fixtureCluster()
	no := false
	// Native ACL values are intentionally not compared. Identical catalog
	// values still do not authorize restoring or activating a writer.
	target.Tablespaces[0].RoleCreate = &no
	if got := CompareCluster(s.Dependencies, target); got.State != "observed_match" {
		t.Fatal("ACL values incorrectly compared", got)
	}
	target.Roles[0].Attributes.Login = false
	target.Roles[1].Attributes = nil
	target.Memberships[0].Inherit = &no
	target.Tablespaces[0].Owner = nil
	target.Memberships = append(target.Memberships, ClusterMembership{Member: "fixture", Role: "extra", Grantor: "admin"}, ClusterMembership{Member: "independent", Role: "extra", Grantor: "admin"})
	got := CompareCluster(s.Dependencies, target)
	if got.State != "different" {
		t.Fatal(got)
	}
	for _, want := range []ClusterComparisonEntry{
		{Kind: "role", Name: "fixture", State: "different"},
		{Kind: "role", Name: "parent", State: "missing"},
		{Kind: "membership", Name: "fixture", Role: "parent", Grantor: "admin", State: "different"},
		{Kind: "membership", Name: "fixture", Role: "extra", Grantor: "admin", State: "target_only"},
		{Kind: "tablespace_owner", Name: "pg_default", State: "unknown"},
	} {
		if !slices.Contains(got.Entries, want) {
			t.Fatal("missing comparison", want, got)
		}
	}
	if len(got.Entries) != 5 {
		t.Fatal("unrelated target membership compared", got)
	}
	target = fixtureCluster()
	target.Memberships[0].Inherit = nil
	target.Memberships[0].Set = nil
	if got := CompareCluster(s.Dependencies, target); got.State != "partial" {
		t.Fatal("old grant options invented", got)
	}
	target = fixtureCluster()
	target.Memberships = nil
	if got := CompareCluster(s.Dependencies, target); got.State != "different" || !slices.Contains(got.Entries, ClusterComparisonEntry{Kind: "membership", Name: "fixture", Role: "parent", Grantor: "admin", State: "missing"}) {
		t.Fatal("missing direct membership hidden", got)
	}
	target = &ClusterObservation{State: "unavailable"}
	if got := CompareCluster(s.Dependencies, target); got.State != "unknown" || got.TargetState != "unavailable" || got.Entries != nil {
		t.Fatal("unavailable target treated as empty", got)
	}
	s.Dependencies.Cluster = nil
	if got := CompareCluster(s.Dependencies, fixtureCluster()); got.State != "unknown" || got.SourceState != "legacy_unobserved" {
		t.Fatal("historical source treated as empty", got)
	}
	s.Dependencies.Catalog = nil
	if got := CompareCluster(s.Dependencies, fixtureCluster()); got.SourceState != "catalog_unavailable" || got.State != "unknown" {
		t.Fatal(got)
	}
	// JSON must preserve null vs false and the separate catalog/ACL bases.
	o := fixtureCluster()
	o.State = "partial"
	o.Tablespaces[0].LoginCreate = nil
	o.Tablespaces[0].RoleCreate = &no
	b, err := json.Marshal(o)
	var round ClusterObservation
	if err != nil || json.Unmarshal(b, &round) != nil || !reflect.DeepEqual(o, &round) {
		t.Fatal("evidence serialization failed", err)
	}
}
