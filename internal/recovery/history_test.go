package recovery

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"
)

func TestRecoveryHistoryScopeFormats(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name          string
		rows          int64
		refs, cluster bool
	}{
		{"empty", 0, false, false},
		{"populated", 123, true, true},
		{"restricted_catalog", 17, true, false},
		{"cluster_without_references", 4, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, m := fixtureMaterial(t)
			s.OmittedTelemetryObservations = &tc.rows
			if tc.cluster {
				s.Dependencies.Cluster = fixtureCluster()
			}
			if tc.refs {
				m.References = []ExternalReference{{Scope: ReferenceDatabaseConnection, Locator: "fixture-private"}}
			}
			dir := t.TempDir()
			path := filepath.Join(dir, "compact.zip")
			manifest, err := Create(ctx, path, s, m, fixtureDump)
			if err != nil || manifest.Version != HistoryFormatVersion || manifest.DatabaseScope != string(WithoutTelemetryHistory) ||
				manifest.Snapshot.OmittedTelemetryObservations == nil || *manifest.Snapshot.OmittedTelemetryObservations != tc.rows {
				t.Fatal("compact archive creation", err)
			}
			actual, material, err := InspectMaterial(ctx, path)
			if err != nil || !reflect.DeepEqual(actual, manifest) || !reflect.DeepEqual(material.References, m.References) {
				t.Fatal("compact inspection", err)
			}
			staged, err := Stage(ctx, path, filepath.Join(dir, "stage"), nil)
			if err != nil || !reflect.DeepEqual(staged, manifest) {
				t.Fatal("compact staging", err)
			}
			for _, bad := range []Manifest{func() Manifest { v := manifest; v.Version = ClusterFormatVersion; return v }(),
				func() Manifest { v := manifest; v.DatabaseScope = string(FullDatabase); return v }(),
				func() Manifest { v := manifest; v.Snapshot.OmittedTelemetryObservations = nil; return v }(),
				func() Manifest { v := manifest; n := int64(-1); v.Snapshot.OmittedTelemetryObservations = &n; return v }()} {
				if err := ValidateManifest(bad); err == nil {
					t.Fatal("inconsistent scope admitted")
				}
			}
		})
	}
	s, m := fixtureMaterial(t)
	path := filepath.Join(t.TempDir(), "full.zip")
	full, err := Create(ctx, path, s, m, fixtureDump)
	if err != nil || full.Version != FormatVersion || full.DatabaseScope != string(FullDatabase) || full.Snapshot.OmittedTelemetryObservations != nil {
		t.Fatal("default full format changed", err)
	}
	bad := full
	bad.Version = HistoryFormatVersion
	if err := ValidateManifest(bad); err == nil {
		t.Fatal("compact version without omission accepted")
	}
}
