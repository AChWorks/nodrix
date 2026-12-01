package recovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestExternalReferenceBundleVersionsAndStaging(t *testing.T) {
	ctx := context.Background()
	s, m := fixtureMaterial(t)
	dir := t.TempDir()
	const secret = "private-fixture-locator-do-not-report"
	for _, tc := range []struct {
		name    string
		refs    []ExternalReference
		version int
	}{
		{"absent", nil, FormatVersion},
		{"explicit_empty", []ExternalReference{}, ReferenceFormatVersion},
		{"declared", []ExternalReference{
			{Scope: ReferenceDatabaseConnection, Locator: "vault://" + secret},
			{Scope: ReferenceCASigning, Locator: "offline-signer:fixture"},
			{Scope: "operator-defined", Locator: "file:/does/not/exist"},
		}, ReferenceFormatVersion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m.References = tc.refs
			path := filepath.Join(dir, tc.name+".zip")
			want, err := Create(ctx, path, s, m, fixtureDump)
			if err != nil || want.Version != tc.version {
				t.Fatal("reference bundle creation", err)
			}
			inspected, material, err := InspectMaterial(ctx, path)
			if err != nil || !reflect.DeepEqual(inspected, want) || !reflect.DeepEqual(material, m) {
				t.Fatal("verified private material differs", err)
			}
			raw, err := json.Marshal(inspected)
			if err != nil || bytes.Contains(raw, []byte(secret)) {
				t.Fatal("private locator leaked to manifest")
			}
			dest := filepath.Join(dir, tc.name)
			got, err := Stage(ctx, path, dest, nil)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatal("staging references", err)
			}
			assertStage(t, dest, want, nil)
			if tc.refs != nil {
				data, err := os.ReadFile(filepath.Join(dest, ReferencesMember))
				refs, decode := decodeExternalReferences(data)
				if err != nil || decode != nil || !reflect.DeepEqual(refs, tc.refs) {
					t.Fatal("staged private reference file differs")
				}
			} else if _, err := os.Lstat(filepath.Join(dest, ReferencesMember)); !os.IsNotExist(err) {
				t.Fatal("legacy reference declaration invented")
			}
		})
	}
}

func TestExternalReferenceIntegrityAndSemantics(t *testing.T) {
	ctx := context.Background()
	s, m := fixtureMaterial(t)
	dir := t.TempDir()
	for _, refs := range [][]ExternalReference{
		{{Scope: "", Locator: "fixture"}},
		{{Scope: ReferenceDeployment, Locator: " "}},
		{{Scope: ReferenceDeployment, Locator: string([]byte{0xff})}},
	} {
		m.References = refs
		called := false
		if _, err := Create(ctx, filepath.Join(dir, "invalid.zip"), s, m, func(context.Context, io.Writer) error { called = true; return nil }); err == nil || called {
			t.Fatal("invalid declaration reached native dump")
		}
	}
	m.References = []ExternalReference{{Scope: ReferenceDeployment, Locator: "fixture"}}
	source := filepath.Join(dir, "source.zip")
	if _, err := Create(ctx, source, s, m, fixtureDump); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		data        []byte
		validDigest bool
	}{
		{"corrupt", []byte("damage"), false},
		{"null", []byte("null"), true},
		{"unknown_field", []byte(`[{"scope":"deployment","locator":"fixture","unknown":true}]`), true},
		{"missing_locator", []byte(`[{"scope":"deployment"}]`), true},
		{"trailing", []byte(`[]{}`), true},
		{"invalid_utf8", []byte{'[', '"', 0xff, '"', ']'}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name+".zip")
			rewriteFixture(t, source, path, func(name string, b []byte) (string, []byte, bool) {
				if name == ReferencesMember {
					b = tc.data
				}
				if name == ManifestMember && tc.validDigest {
					var manifest Manifest
					if err := json.Unmarshal(b, &manifest); err != nil {
						t.Fatal(err)
					}
					c := &manifest.Components[len(manifest.Components)-1]
					hash := sha256.Sum256(tc.data)
					c.Bytes, c.SHA256 = uint64(len(tc.data)), hex.EncodeToString(hash[:])
					b, _ = json.Marshal(manifest)
				}
				return name, b, true
			}, "")
			if got, material, err := InspectMaterial(ctx, path); err == nil || got.Version != 0 || material.References != nil {
				t.Fatal("invalid references returned as verified")
			}
			dest := filepath.Join(dir, tc.name+"-stage")
			if _, err := Stage(ctx, path, dest, nil); err == nil {
				t.Fatal("invalid references staged")
			}
			if _, err := os.Lstat(dest); !os.IsNotExist(err) {
				t.Fatal("invalid archive published")
			}
		})
	}
	// Exact format/member pairing: a V2 manifest cannot carry a V3
	// member, and a V3 archive cannot silently omit its declaration.
	for _, tc := range []struct {
		name  string
		alter func(string, []byte) (string, []byte, bool)
	}{
		{"missing", func(n string, b []byte) (string, []byte, bool) { return n, b, n != ReferencesMember }},
		{"downgrade", func(n string, b []byte) (string, []byte, bool) {
			if n == ManifestMember {
				var m Manifest
				if err := json.Unmarshal(b, &m); err != nil {
					t.Fatal(err)
				}
				m.Version = FormatVersion
				m.Components = m.Components[:len(m.Components)-1]
				b, _ = json.Marshal(m)
			}
			return n, b, true
		}},
	} {
		path := filepath.Join(dir, tc.name+".zip")
		rewriteFixture(t, source, path, tc.alter, "")
		if _, err := Inspect(ctx, path); err == nil {
			t.Fatal("version/member mismatch accepted", tc.name)
		}
	}
}
