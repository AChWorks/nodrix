package recovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strconv"
	"syscall"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

const (
	ExternalMaterialReceiptMember  = "external-material.json"
	externalMaterialReceiptVersion = 1
	ReferenceNotSelected           = "not_selected"
	ReferenceRecovered             = "recovered"
)

// LocalReferenceSelection binds an independently chosen local file to
// an ordinal in the exact accepted private declaration. Paths are never
// obtained by parsing archive locators. ExpectedSHA256 is optional
// independent content evidence, not an assertion supplied by the archive.
// A caller must establish source trust and a stable file generation.
type LocalReferenceSelection struct {
	Index          int
	Path           string
	ExpectedSHA256 string
}

// The receipt is protected local metadata. In particular, a digest of
// low-entropy credential material must not enter public reports or logs.
// The record contains no selected file paths, raw locators or material
// bytes; the embedded source manifest retains its existing metadata.
type ExternalMaterialEntry struct {
	Index  int    `json:"index"`
	State  string `json:"state"`
	Bytes  uint64 `json:"bytes,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

type ExternalMaterialReceipt struct {
	Version            int                     `json:"version"`
	Source             Manifest                `json:"source"`
	ReferencesDeclared bool                    `json:"references_declared"`
	Entries            []ExternalMaterialEntry `json:"entries"`
}

// Names are generated solely from the ordinal, never from scope, locator
// or local source path. The namespace is private to the new directory.
func externalMaterialMember(index int) string {
	return "reference-" + strconv.Itoa(index) + ".material"
}

func materialFailure(index int, stage, class, detail string, err error) error {
	// Preserve actionable system/cancellation classification without
	// copying a value-bearing os.PathError or other upstream message.
	if class == "local_material" {
		d := diagnostic.Describe(err)
		if d.Class != "internal_error" {
			class = d.Class
			detail += ": " + d.Cause
		}
	}
	return diagnostic.WithDetail("recovery.external_material."+stage, class,
		fmt.Sprintf("reference index %d: %s", index, detail), err)
}

// StageExternalMaterial verifies the entire archive once and compares
// its manifest to the accepted identity before any selected file access.
// It preserves the exact private reference declaration for offline
// receipt reopening and copies independently selected regular local files,
// not the whole database archive. Unselected references remain unresolved; any
// failed selected copy/digest check aborts publication of this selected
// set. Callers may choose another explicit subset. No reference is
// automatically resolved, credential used, or provider contacted.
// Empty files are allowed; the consumer owns semantic validation.
//
// A returned receipt is private. A parent sync failure can return the
// published receipt with publication_uncertain, as for archive staging.
func StageExternalMaterial(ctx context.Context, archive, destination string, expected Manifest, selections []LocalReferenceSelection) (receipt ExternalMaterialReceipt, err error) {
	var result ExternalMaterialReceipt
	published, err := publishPrivateStage(ctx, destination, func(stage *os.Root, _ string) error {
		// Retain the actual bytes checked by the full verifier, not a
		// re-encoded declaration or a second opening of the source archive.
		m, material, err := verifyArchive(ctx, archive, stage, ReferencesMember)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(m, expected) {
			return diagnostic.Known("recovery.external_material.source_changed", "conflict", errors.New("verified source differs from accepted manifest"))
		}
		result = ExternalMaterialReceipt{Version: externalMaterialReceiptVersion, Source: m,
			ReferencesDeclared: material.References != nil, Entries: make([]ExternalMaterialEntry, len(material.References))}
		for i := range result.Entries {
			result.Entries[i] = ExternalMaterialEntry{Index: i, State: ReferenceNotSelected}
		}
		// Validate the entire mapping before opening a selected source.
		chosen := make(map[int]LocalReferenceSelection, len(selections))
		for _, selection := range selections {
			if selection.Index < 0 || selection.Index >= len(result.Entries) || selection.Path == "" ||
				(selection.ExpectedSHA256 != "" && !protocol.ValidDigest(selection.ExpectedSHA256)) {
				return invalid("external_material.selection", "selected reference index, local path or expected digest is invalid")
			}
			if _, duplicate := chosen[selection.Index]; duplicate {
				return invalid("external_material.selection", "duplicate selection for a reference index")
			}
			chosen[selection.Index] = selection
		}
		for i := range result.Entries {
			selection, selected := chosen[i]
			if !selected {
				continue
			}
			entry, err := copySelectedMaterial(ctx, stage, selection)
			if err != nil {
				return err
			}
			result.Entries[i] = entry
		}
		if err := writeStageFile(stage, ExternalMaterialReceiptMember, func(w io.Writer) error {
			return json.NewEncoder(&ctxWriter{ctx: ctx, w: w}).Encode(result)
		}); err != nil {
			return diagnostic.Wrap("recovery.external_material.receipt", err)
		}
		return nil
	})
	if !published {
		return ExternalMaterialReceipt{}, err
	}
	return result, err
}

func copySelectedMaterial(ctx context.Context, stage *os.Root, selection LocalReferenceSelection) (entry ExternalMaterialEntry, err error) {
	i := selection.Index
	if err := ctx.Err(); err != nil {
		return entry, diagnostic.Wrap("recovery.external_material.canceled", err)
	}
	// Check shape before opening, then recheck the actual opened file.
	// The trusted local caller may explicitly select a symlink to a
	// regular file; no archive text is passed to the filesystem.
	info, err := os.Stat(selection.Path)
	if err != nil {
		return entry, materialFailure(i, "stat_source", "local_material", "cannot inspect selected local material", err)
	}
	if !info.Mode().IsRegular() {
		return entry, materialFailure(i, "source_type", "validation", "selected material is not a regular file", errors.New("nonregular source"))
	}
	f, err := os.OpenFile(selection.Path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return entry, materialFailure(i, "open_source", "local_material", "cannot open selected local material", err)
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			err = errors.Join(err, materialFailure(i, "close_source", "local_material", "cannot close selected local material", closeErr))
		}
	}()
	opened, err := f.Stat()
	if err != nil {
		return entry, materialFailure(i, "stat_open_source", "local_material", "cannot inspect opened material", err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return entry, materialFailure(i, "source_changed", "conflict", "selected source identity changed before opening", errors.New("changed source identity"))
	}
	digest := sha256.New()
	var n int64
	if err := writeStageFile(stage, externalMaterialMember(i), func(w io.Writer) error {
		var err error
		n, err = io.Copy(&ctxWriter{ctx: ctx, w: io.MultiWriter(w, digest)}, &contextReader{ctx: ctx, reader: f})
		return err
	}); err != nil {
		return entry, materialFailure(i, "copy_source", "local_material", "cannot copy and synchronize selected material", err)
	}
	after, err := f.Stat()
	if err != nil {
		return entry, materialFailure(i, "restat_source", "local_material", "cannot recheck selected local material", err)
	}
	if opened.Size() != n || after.Size() != n || !after.ModTime().Equal(opened.ModTime()) {
		return entry, materialFailure(i, "source_changed", "conflict", "selected material changed during copy", errors.New("unstable source"))
	}
	sum := hex.EncodeToString(digest.Sum(nil))
	if selection.ExpectedSHA256 != "" && sum != selection.ExpectedSHA256 {
		return entry, materialFailure(i, "digest", "validation", "selected material differs from independently supplied digest", errors.New("external material digest mismatch"))
	}
	return ExternalMaterialEntry{Index: i, State: ReferenceRecovered, Bytes: uint64(n), SHA256: sum}, nil
}

// ReadExternalMaterialReceipt reopens the protected selection metadata
// against the accepted manifest and its exact private declaration
// without reading recovered material bytes. Recorded recovery status
// is historical evidence, not current member integrity;
// use OpenRecoveredExternalMaterial before consumption.
func ReadExternalMaterialReceipt(ctx context.Context, directory string, expected Manifest) (ExternalMaterialReceipt, error) {
	if err := ctx.Err(); err != nil {
		return ExternalMaterialReceipt{}, diagnostic.Wrap("recovery.external_material.read_receipt", err)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return ExternalMaterialReceipt{}, diagnostic.Wrap("recovery.external_material.open_directory", err)
	}
	defer root.Close()
	return readExternalMaterialReceipt(ctx, root, expected)
}

func readExternalMaterialReceipt(ctx context.Context, root *os.Root, expected Manifest) (ExternalMaterialReceipt, error) {
	var r ExternalMaterialReceipt
	f, err := openRegularStageMember(root, ExternalMaterialReceiptMember)
	if err != nil {
		return r, diagnostic.Wrap("recovery.external_material.open_receipt", err)
	}
	defer f.Close()
	d := json.NewDecoder(&contextReader{ctx: ctx, reader: f})
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return ExternalMaterialReceipt{}, diagnostic.Wrap("recovery.external_material.decode_receipt", err)
	}
	var extra any
	if err := d.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return ExternalMaterialReceipt{}, diagnostic.Wrap("recovery.external_material.decode_receipt", err)
		}
		return ExternalMaterialReceipt{}, invalid("external_material.receipt", "trailing receipt data")
	}
	if r.Version != externalMaterialReceiptVersion || !reflect.DeepEqual(r.Source, expected) ||
		r.ReferencesDeclared != r.Source.hasExternalReferences() || r.Entries == nil {
		return ExternalMaterialReceipt{}, invalid("external_material.receipt", "receipt version, source or declaration state differs")
	}
	if err := ValidateManifest(expected); err != nil {
		return ExternalMaterialReceipt{}, err
	}
	count, err := verifiedReferenceCount(ctx, root, expected)
	if err != nil {
		return ExternalMaterialReceipt{}, err
	}
	if len(r.Entries) != count {
		return ExternalMaterialReceipt{}, invalid("external_material.receipt_cardinality", "receipt inventory differs from the verified source declaration")
	}
	for i, e := range r.Entries {
		if e.Index != i || (e.State == ReferenceNotSelected && (e.Bytes != 0 || e.SHA256 != "")) ||
			(e.State == ReferenceRecovered && !protocol.ValidDigest(e.SHA256)) ||
			(e.State != ReferenceRecovered && e.State != ReferenceNotSelected) {
			return ExternalMaterialReceipt{}, invalid("external_material.receipt", "inconsistent recovered reference entry")
		}
	}
	return r, nil
}

// expected has already passed ValidateManifest. V1/V2 have no
// declaration. V3 and optional V4 declarations store the original bytes;
// their size and digest are bound by the accepted manifest, not the receipt.
// Derive the count by the same decoder used at archive verification.
func verifiedReferenceCount(ctx context.Context, root *os.Root, expected Manifest) (int, error) {
	refs, err := verifiedReferences(ctx, root, expected)
	return len(refs), err
}

func verifiedReferences(ctx context.Context, root *os.Root, expected Manifest) ([]ExternalReference, error) {
	if !expected.hasExternalReferences() {
		return nil, nil
	}
	component := expected.Components[len(expected.Components)-1] // validated declaration inventory
	f, err := openRegularStageMember(root, ReferencesMember)
	if err != nil {
		return nil, diagnostic.Wrap("recovery.external_material.open_declaration", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, diagnostic.Wrap("recovery.external_material.stat_declaration", err)
	}
	if uint64(info.Size()) != component.Bytes {
		return nil, invalid("external_material.declaration_digest", "private declaration no longer matches the accepted source")
	}
	raw, err := io.ReadAll(&contextReader{ctx: ctx, reader: f})
	if err != nil {
		return nil, diagnostic.Wrap("recovery.external_material.read_declaration", err)
	}
	sum := sha256.Sum256(raw)
	if uint64(len(raw)) != component.Bytes || hex.EncodeToString(sum[:]) != component.SHA256 {
		return nil, invalid("external_material.declaration_digest", "private declaration no longer matches the accepted source")
	}
	refs, err := decodeExternalReferences(raw)
	if err != nil {
		return nil, err
	}
	return refs, nil
}

func openRegularStageMember(root *os.Root, name string) (*os.File, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, invalid("external_material.member", "expected a regular staged member")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		f.Close()
		if err != nil {
			return nil, err
		}
		return nil, invalid("external_material.member", "staged member identity changed before opening")
	}
	return f, nil
}

// OpenRecoveredExternalMaterial rechecks a selected member against the
// protected receipt, exact source declaration and independently
// accepted source manifest. It returns the same verified descriptor at
// offset zero. The caller owns
// close and any semantic use; neither this receipt nor its unkeyed
// digest authenticates the recovered file's authorship or authorization.
// The directory must remain trusted and stable while material is used.
func OpenRecoveredExternalMaterial(ctx context.Context, directory string, expected Manifest, index int) (*os.File, error) {
	return openRecoveredExternalMaterial(ctx, directory, expected, index, "")
}

// OpenRecoveredExternalMaterialForScope additionally verifies the selected
// ordinal's declared scope against the same accepted source manifest.
func OpenRecoveredExternalMaterialForScope(ctx context.Context, directory string, expected Manifest, index int, scope string) (*os.File, error) {
	if scope == "" {
		return nil, invalid("external_material.scope", "expected reference scope required")
	}
	return openRecoveredExternalMaterial(ctx, directory, expected, index, scope)
}

func openRecoveredExternalMaterial(ctx context.Context, directory string, expected Manifest, index int, scope string) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, diagnostic.Wrap("recovery.external_material.open", err)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, diagnostic.Wrap("recovery.external_material.open_directory", err)
	}
	defer root.Close()
	r, err := readExternalMaterialReceipt(ctx, root, expected)
	if err != nil {
		return nil, err
	}
	if index < 0 || index >= len(r.Entries) || r.Entries[index].State != ReferenceRecovered {
		return nil, invalid("external_material.unresolved", "requested reference has no recovered material")
	}
	if scope != "" {
		refs, err := verifiedReferences(ctx, root, expected)
		if err != nil {
			return nil, err
		}
		if index >= len(refs) || refs[index].Scope != scope {
			return nil, invalid("external_material.scope", "selected recovered reference has a different declared scope")
		}
	}
	e := r.Entries[index]
	f, err := openRegularStageMember(root, externalMaterialMember(index))
	if err != nil {
		return nil, diagnostic.Wrap("recovery.external_material.open_member", err)
	}
	digest := sha256.New()
	n, err := io.Copy(digest, &contextReader{ctx: ctx, reader: f})
	if err != nil {
		f.Close()
		return nil, diagnostic.Wrap("recovery.external_material.verify_member", err)
	}
	if uint64(n) != e.Bytes || hex.EncodeToString(digest.Sum(nil)) != e.SHA256 {
		f.Close()
		return nil, invalid("external_material.member_digest", "recovered material no longer matches its private receipt")
	}
	if err := ctx.Err(); err != nil {
		f.Close()
		return nil, diagnostic.Wrap("recovery.external_material.open", err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, diagnostic.Wrap("recovery.external_material.rewind_member", err)
	}
	return f, nil
}
