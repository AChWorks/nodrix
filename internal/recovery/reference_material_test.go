package recovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

func materialFixture(t *testing.T, dir string, refs []ExternalReference) (string, Manifest) {
	t.Helper()
	s, m := fixtureMaterial(t)
	m.References = refs
	path := filepath.Join(dir, "source.zip")
	manifest, err := Create(context.Background(), path, s, m, fixtureDump)
	if err != nil {
		t.Fatal(err)
	}
	return path, manifest
}

func TestExternalMaterialRecoveryAndReopen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	// This opaque locator names an existing private FIFO. The caller
	// independently selects an ordinary file instead; locator access
	// would be observable or fail, never necessary for recovery.
	forbidden := filepath.Join(dir, "archive-private-locator")
	if err := syscall.Mkfifo(forbidden, 0600); err != nil {
		t.Fatal(err)
	}
	refs := []ExternalReference{
		{Scope: ReferenceDatabaseConnection, Locator: forbidden},
		{Scope: ReferenceDatabaseConnection, Locator: forbidden}, // exact duplicate is another ordinal
		{Scope: "private-custom-scope", Locator: "opaque://private-locator"},
		{Scope: ReferenceCASigning, Locator: "offline-signer:unavailable"},
	}
	archive, manifest := materialFixture(t, dir, refs)
	payload := bytes.Repeat([]byte("private-credential-material\n"), 40000)
	input := filepath.Join(dir, "explicit-private-input")
	if err := os.WriteFile(input, payload, 0600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "explicit-symlink")
	if err := os.Symlink(input, link); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	dest := filepath.Join(dir, "recovered")
	receipt, err := StageExternalMaterial(ctx, archive, dest, manifest, []LocalReferenceSelection{
		{Index: 2, Path: empty},
		{Index: 0, Path: link, ExpectedSHA256: hex.EncodeToString(sum[:])},
	})
	if err != nil || !receipt.ReferencesDeclared || !reflect.DeepEqual(receipt.Source, manifest) || len(receipt.Entries) != 4 {
		t.Fatal("external stage failed", err)
	}
	if receipt.Entries[0].State != ReferenceRecovered || receipt.Entries[0].Bytes != uint64(len(payload)) ||
		receipt.Entries[0].SHA256 != hex.EncodeToString(sum[:]) || receipt.Entries[1].State != ReferenceNotSelected ||
		receipt.Entries[2].State != ReferenceRecovered || receipt.Entries[2].Bytes != 0 || receipt.Entries[3].State != ReferenceNotSelected {
		t.Fatal("reference ordinal, empty material or omitted scope lost")
	}
	assertOnly(t, dest, ExternalMaterialReceiptMember, ReferencesMember, "reference-0.material", "reference-2.material")
	for _, name := range []string{".", ExternalMaterialReceiptMember, ReferencesMember, "reference-0.material", "reference-2.material"} {
		st, err := os.Lstat(filepath.Join(dest, name))
		if err != nil {
			t.Fatal(err)
		}
		if name == "." {
			if !st.IsDir() || st.Mode().Perm() != 0700 {
				t.Fatal("unprotected directory")
			}
		} else if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
			t.Fatal("unprotected member")
		}
	}
	raw, err := os.ReadFile(filepath.Join(dest, ExternalMaterialReceiptMember))
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := ReadExternalMaterialReceipt(ctx, dest, manifest)
	if err != nil || !reflect.DeepEqual(reopened, receipt) {
		t.Fatal("receipt did not roundtrip")
	}
	for _, sentinel := range []string{forbidden, "private-custom-scope", "opaque://private-locator", "private-credential-material", input, link} {
		if bytes.Contains(raw, []byte(sentinel)) {
			t.Fatal("private locator, source path or material bytes in receipt")
		}
	}
	original, err := os.ReadFile(input)
	if err != nil || !bytes.Equal(original, payload) {
		t.Fatal("source mutated", err)
	}
	if err := os.Remove(input); err != nil {
		t.Fatal(err)
	}
	// The descriptor remains usable after the original source vanishes.
	for _, i := range []int{0, 2} {
		f, err := OpenRecoveredExternalMaterial(ctx, dest, manifest, i)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(f)
		f.Close()
		want := payload
		if i == 2 {
			want = nil
		}
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("reopened verified material differs", err)
		}
	}
	for _, i := range []int{-1, 1, 3, 4} {
		if f, err := OpenRecoveredExternalMaterial(ctx, dest, manifest, i); err == nil || f != nil {
			t.Fatal("unselected or invalid ordinal opened")
		}
	}
	changed := manifest
	changed.Snapshot.Epoch = "different"
	if f, err := OpenRecoveredExternalMaterial(ctx, dest, changed, 0); err == nil || f != nil {
		t.Fatal("different accepted source opened")
	}
	// A damaged recovered member must not be handed to the consumer.
	if err := os.WriteFile(filepath.Join(dest, "reference-0.material"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenRecoveredExternalMaterial(ctx, dest, manifest, 0); err == nil || f != nil {
		t.Fatal("changed member accepted")
	}
	// Existing destination is preserved even on a second selection.
	if _, err := StageExternalMaterial(ctx, archive, dest, manifest, nil); !errors.Is(err, os.ErrExist) {
		t.Fatal("destination overwritten", err)
	}
	preserved, err := os.ReadFile(filepath.Join(dest, ExternalMaterialReceiptMember))
	if err != nil || !bytes.Equal(preserved, raw) {
		t.Fatal("receipt overwritten", err)
	}
}

func TestExternalMaterialFailuresAreNotPublished(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	archive, manifest := materialFixture(t, dir, []ExternalReference{{Scope: ReferenceDeployment, Locator: "private-original"}, {Scope: ReferenceProvider, Locator: "private-provider"}})
	good := filepath.Join(dir, "good")
	if err := os.WriteFile(good, []byte("private content"), 0600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "private-missing-file")
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "corrupt.zip")
	rewriteFixture(t, archive, bad, func(n string, b []byte) (string, []byte, bool) {
		if n == DatabaseMember {
			b[0] ^= 1
		}
		return n, b, true
	}, "")
	changed := manifest
	changed.Snapshot.Epoch = "other-epoch"
	dest := filepath.Join(dir, "recovered")
	for _, tc := range []struct {
		name, source, stage string
		expected            Manifest
		selection           []LocalReferenceSelection
		cause               error
	}{
		{"corrupt-before-access", bad, "recovery.component_digest", manifest, []LocalReferenceSelection{{Index: 0, Path: missing}}, nil},
		{"changed-before-access", archive, "recovery.external_material.source_changed", changed, []LocalReferenceSelection{{Index: 0, Path: missing}}, nil},
		{"duplicate-before-access", archive, "recovery.external_material.selection", manifest, []LocalReferenceSelection{{Index: 0, Path: missing}, {Index: 0, Path: good}}, nil},
		{"invalid-index-before-access", archive, "recovery.external_material.selection", manifest, []LocalReferenceSelection{{Index: 0, Path: missing}, {Index: 2, Path: good}}, nil},
		{"invalid-digest-before-access", archive, "recovery.external_material.selection", manifest, []LocalReferenceSelection{{Index: 0, Path: missing}, {Index: 1, Path: good, ExpectedSHA256: "invalid"}}, nil},
		{"missing-second", archive, "recovery.external_material.stat_source", manifest, []LocalReferenceSelection{{Index: 0, Path: good}, {Index: 1, Path: missing}}, os.ErrNotExist},
		{"wrong-digest", archive, "recovery.external_material.digest", manifest, []LocalReferenceSelection{{Index: 0, Path: good, ExpectedSHA256: strings.Repeat("0", 64)}}, nil},
		{"fifo", archive, "recovery.external_material.source_type", manifest, []LocalReferenceSelection{{Index: 0, Path: fifo}}, nil},
		{"directory", archive, "recovery.external_material.source_type", manifest, []LocalReferenceSelection{{Index: 0, Path: dir}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			receipt, err := StageExternalMaterial(ctx, tc.source, dest, tc.expected, tc.selection)
			if err == nil || receipt.Version != 0 || diagnostic.Describe(err).Stage != tc.stage ||
				(tc.cause != nil && !errors.Is(err, tc.cause)) {
				t.Fatal("unexpected failure boundary", err)
			}
			if tc.cause == os.ErrNotExist && diagnostic.Describe(err).Class != "system" {
				t.Fatal("missing input lost actionable system classification", err)
			}
			if strings.Contains(err.Error(), missing) || strings.Contains(err.Error(), "private content") {
				t.Fatal("raw path or material in diagnostic")
			}
			assertOnly(t, dir, "corrupt.zip", "fifo", "good", "source.zip")
		})
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := StageExternalMaterial(canceled, archive, dest, manifest, []LocalReferenceSelection{{Index: 0, Path: missing}}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation not retained", err)
	}
	assertOnly(t, dir, "corrupt.zip", "fifo", "good", "source.zip")
	// A selected set fails as a unit; the caller can choose an explicit
	// smaller subset rather than automatically discarding a failed member.
	r, err := StageExternalMaterial(ctx, archive, dest, manifest, []LocalReferenceSelection{{Index: 0, Path: good}})
	if err != nil || r.Entries[1].State != ReferenceNotSelected {
		t.Fatal("explicit subset could not be staged", err)
	}
}

func TestExternalMaterialDeclarationAndReceiptValidation(t *testing.T) {
	ctx := context.Background()
	for _, version := range []int{LegacyFormatVersion, FormatVersion, ReferenceFormatVersion} {
		dir := t.TempDir()
		var refs []ExternalReference
		declared := version == ReferenceFormatVersion
		if declared {
			refs = []ExternalReference{}
		}
		archive, manifest := materialFixture(t, dir, refs)
		if version == LegacyFormatVersion {
			legacy := filepath.Join(dir, "legacy.zip")
			manifest.Version = LegacyFormatVersion
			manifest.Snapshot.Dependencies = nil
			rewriteFixture(t, archive, legacy, func(n string, b []byte) (string, []byte, bool) {
				if n == ManifestMember {
					var err error
					b, err = json.Marshal(manifest)
					if err != nil {
						t.Fatal(err)
					}
				}
				return n, b, true
			}, "")
			archive = legacy
		}
		dest := filepath.Join(dir, "recovered")
		receipt, err := StageExternalMaterial(ctx, archive, dest, manifest, nil)
		if err != nil || receipt.ReferencesDeclared != declared || receipt.Entries == nil || len(receipt.Entries) != 0 {
			t.Fatal("absent/empty declarations conflated", err)
		}
		if declared {
			assertOnly(t, dest, ExternalMaterialReceiptMember, ReferencesMember)
		} else {
			assertOnly(t, dest, ExternalMaterialReceiptMember)
		}
		if got, err := ReadExternalMaterialReceipt(ctx, dest, manifest); err != nil || !reflect.DeepEqual(got, receipt) {
			t.Fatal("absent/empty declaration did not reopen", err)
		}
		if _, err := StageExternalMaterial(ctx, archive, filepath.Join(dir, "invalid-selection"), manifest, []LocalReferenceSelection{{Index: 0, Path: "unused"}}); err == nil {
			t.Fatal("reference invented")
		}
	}
	dir := t.TempDir()
	archive, manifest := materialFixture(t, dir, []ExternalReference{{Scope: ReferenceDeployment, Locator: "private"}})
	source := filepath.Join(dir, "source")
	if err := os.WriteFile(source, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "recovered")
	receipt, err := StageExternalMaterial(ctx, archive, dest, manifest, []LocalReferenceSelection{{Index: 0, Path: source}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dest, ExternalMaterialReceiptMember)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*ExternalMaterialReceipt){
		func(r *ExternalMaterialReceipt) { r.Version++ },
		func(r *ExternalMaterialReceipt) { r.ReferencesDeclared = false },
		func(r *ExternalMaterialReceipt) { r.Entries[0].Index = 1 },
		func(r *ExternalMaterialReceipt) { r.Entries[0].State = ReferenceNotSelected },
		func(r *ExternalMaterialReceipt) { r.Entries[0].SHA256 = "wrong" },
		func(r *ExternalMaterialReceipt) { r.Entries = nil },
	} {
		changed := receipt
		changed.Entries = append([]ExternalMaterialEntry(nil), receipt.Entries...)
		mutate(&changed)
		body, err := json.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
		if f, err := OpenRecoveredExternalMaterial(ctx, dest, manifest, 0); err == nil || f != nil {
			t.Fatal("invalid receipt opened material")
		}
	}
	if err := os.WriteFile(path, append(append([]byte(nil), raw...), []byte("{}")...), 0600); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenRecoveredExternalMaterial(ctx, dest, manifest, 0); err == nil || f != nil {
		t.Fatal("trailing receipt accepted")
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	member := filepath.Join(dest, "reference-0.material")
	if err := os.Remove(member); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(source, member); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenRecoveredExternalMaterial(ctx, dest, manifest, 0); err == nil || f != nil {
		t.Fatal("replacement symlink accepted")
	}
}

// A receipt must not define its own ordinal universe: even individually
// valid entries must cover exactly the independently verified declaration.
func TestExternalMaterialReceiptCardinality(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		declared int
		change   func([]ExternalMaterialEntry, ExternalMaterialEntry) []ExternalMaterialEntry
	}{
		{"missing_trailing_unresolved", 2, func(entries []ExternalMaterialEntry, _ ExternalMaterialEntry) []ExternalMaterialEntry {
			return entries[:1]
		}},
		{"additional_consecutive", 2, func(entries []ExternalMaterialEntry, _ ExternalMaterialEntry) []ExternalMaterialEntry {
			return append(entries, ExternalMaterialEntry{Index: 2, State: ReferenceNotSelected})
		}},
		{"empty_declaration_nonempty_receipt", 0, func(_ []ExternalMaterialEntry, recovered ExternalMaterialEntry) []ExternalMaterialEntry {
			return []ExternalMaterialEntry{recovered}
		}},
		{"nonempty_declaration_empty_receipt", 2, func(entries []ExternalMaterialEntry, _ ExternalMaterialEntry) []ExternalMaterialEntry {
			return entries[:0]
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			refs := make([]ExternalReference, tc.declared)
			for i := range refs {
				refs[i] = ExternalReference{Scope: ReferenceDeployment, Locator: "private-duplicate"}
			}
			archive, manifest := materialFixture(t, dir, refs)
			payload := []byte("private-material")
			source := filepath.Join(dir, "selected")
			if err := os.WriteFile(source, payload, 0600); err != nil {
				t.Fatal(err)
			}
			var selections []LocalReferenceSelection
			if tc.declared != 0 {
				selections = []LocalReferenceSelection{{Index: 0, Path: source}}
			}
			dest := filepath.Join(dir, "recovered")
			receipt, err := StageExternalMaterial(ctx, archive, dest, manifest, selections)
			if err != nil {
				t.Fatal(err)
			}
			// Make a forged extra selected ordinal viable, not merely a
			// receipt whose material file is missing.
			sum := sha256.Sum256(payload)
			fake := ExternalMaterialEntry{Index: 0, State: ReferenceRecovered, Bytes: uint64(len(payload)), SHA256: hex.EncodeToString(sum[:])}
			if tc.declared == 0 {
				if err := os.WriteFile(filepath.Join(dest, externalMaterialMember(0)), payload, 0600); err != nil {
					t.Fatal(err)
				}
			}
			receipt.Entries = tc.change(receipt.Entries, fake)
			raw, err := json.Marshal(receipt)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dest, ExternalMaterialReceiptMember), raw, 0600); err != nil {
				t.Fatal(err)
			}
			const wantStage = "recovery.external_material.receipt_cardinality"
			if got, err := ReadExternalMaterialReceipt(ctx, dest, manifest); err == nil || got.Version != 0 || diagnostic.Describe(err).Stage != wantStage {
				t.Errorf("receipt reader did not reject inconsistent cardinality: %v", err)
			}
			f, err := OpenRecoveredExternalMaterial(ctx, dest, manifest, 0)
			if f != nil {
				f.Close()
			}
			if err == nil || f != nil || diagnostic.Describe(err).Stage != wantStage {
				t.Errorf("material opener did not reject inconsistent cardinality: %v", err)
			}
		})
	}
}

// Preserve byte identity, not just a semantically equivalent declaration.
// Valid JSON need not have the encoder's formatting or property order.
func TestExternalMaterialExactDeclarationEvidence(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	refs := []ExternalReference{{Scope: ReferenceDeployment, Locator: "private-locator"}, {Scope: ReferenceDeployment, Locator: "private-locator"}}
	original, manifest := materialFixture(t, dir, refs)
	declaration := []byte(" [\n  {\"locator\":\"private-locator\", \"scope\":\"deployment\"},\n  {\"scope\":\"deployment\",\"locator\":\"private-locator\"}\n ] \n")
	sum := sha256.Sum256(declaration)
	component := &manifest.Components[len(manifest.Components)-1]
	component.Bytes, component.SHA256 = uint64(len(declaration)), hex.EncodeToString(sum[:])
	archive := filepath.Join(dir, "noncanonical.zip")
	rewriteFixture(t, original, archive, func(n string, b []byte) (string, []byte, bool) {
		if n == ReferencesMember {
			b = declaration
		}
		if n == ManifestMember {
			var err error
			b, err = json.Marshal(manifest)
			if err != nil {
				t.Fatal(err)
			}
		}
		return n, b, true
	}, "")
	accepted, err := Inspect(ctx, archive)
	if err != nil || !reflect.DeepEqual(accepted, manifest) {
		t.Fatal("valid noncanonical declaration rejected", err)
	}
	source := filepath.Join(dir, "selected")
	payload := []byte("private payload")
	if err := os.WriteFile(source, payload, 0600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "recovered")
	receipt, err := StageExternalMaterial(ctx, archive, dest, accepted, []LocalReferenceSelection{{Index: 0, Path: source}})
	if err != nil || len(receipt.Entries) != 2 || receipt.Entries[1].State != ReferenceNotSelected {
		t.Fatal("stage failed", err)
	}
	declPath := filepath.Join(dest, ReferencesMember)
	stored, err := os.ReadFile(declPath)
	if err != nil || !bytes.Equal(stored, declaration) {
		t.Fatal("declaration not preserved byte for byte", err)
	}
	// The accepted manifest plus exact private declaration suffice to
	// reopen offline; neither the archive nor the original selected
	// local material is needed anymore.
	for _, p := range []string{archive, original, source} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	reopened, err := ReadExternalMaterialReceipt(ctx, dest, accepted)
	if err != nil || !reflect.DeepEqual(reopened, receipt) {
		t.Fatal("offline receipt reopen", err)
	}
	f, err := OpenRecoveredExternalMaterial(ctx, dest, accepted, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(f)
	f.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatal("offline material reopen", err)
	}
	// Change a locator without changing the reference count or byte
	// length. Both consumers must reject the altered evidence before
	// admitting material, even though the receipt itself is unchanged.
	altered := bytes.Replace(declaration, []byte("private-locator"), []byte("changed-locator"), 1)
	if len(altered) != len(declaration) || bytes.Equal(altered, declaration) {
		t.Fatal("invalid same-length mutation")
	}
	for _, tc := range []struct {
		name, stage string
		prepare     func() error
	}{
		{"different_same_length", "recovery.external_material.declaration_digest", func() error { return os.WriteFile(declPath, altered, 0600) }},
		{"truncated", "recovery.external_material.declaration_digest", func() error { return os.WriteFile(declPath, declaration[:len(declaration)-1], 0600) }},
		{"missing", "recovery.external_material.open_declaration", func() error { return os.Remove(declPath) }},
		{"symlink", "recovery.external_material.open_declaration/recovery.external_material.member", func() error {
			other := filepath.Join(dir, "other-declaration")
			if err := os.WriteFile(other, declaration, 0600); err != nil {
				return err
			}
			if err := os.Remove(declPath); err != nil {
				return err
			}
			return os.Symlink(other, declPath)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.prepare(); err != nil {
				t.Fatal(err)
			}
			if got, err := ReadExternalMaterialReceipt(ctx, dest, accepted); err == nil || got.Version != 0 || diagnostic.Describe(err).Stage != tc.stage {
				t.Fatal("receipt accepted invalid declaration evidence", err)
			}
			f, err := OpenRecoveredExternalMaterial(ctx, dest, accepted, 0)
			if f != nil {
				f.Close()
			}
			if err == nil || f != nil || diagnostic.Describe(err).Stage != tc.stage {
				t.Fatal("material opener accepted invalid declaration evidence", err)
			}
			if err := os.Remove(declPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if err := os.WriteFile(declPath, declaration, 0600); err != nil {
				t.Fatal(err)
			}
		})
	}
}
