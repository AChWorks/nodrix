package recovery

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

func multipartFixture(t *testing.T, dir, name string, seed int64) (string, ArchiveReceipt) {
	t.Helper()
	s, m := fixtureMaterial(t)
	path := filepath.Join(dir, name)
	r := rand.New(rand.NewSource(seed))
	a, err := CreateWithReceipt(context.Background(), path, s, m, func(_ context.Context, w io.Writer) error {
		_, err := io.CopyN(w, r, 300_000)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return path, a
}

func writeFixtureParts(t *testing.T, path string, receipt ArchiveReceipt, dir, prefix string, limit uint64) (PartPlan, []string) {
	t.Helper()
	ctx := context.Background()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, err := PlanParts(ctx, f, receipt.Bytes, receipt.SHA256, limit)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for i := uint64(0); i < p.Set.Count(); i++ {
		o, err := os.CreateTemp(dir, prefix+"-*.zip")
		if err != nil {
			t.Fatal(err)
		}
		want, err := WritePart(ctx, f, o, p, i)
		if err != nil {
			t.Fatal(err)
		}
		if err = o.Close(); err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(o.Name())
		if err != nil || uint64(st.Size()) != *want.Bytes || *want.Bytes > limit {
			t.Fatal("part envelope size", err)
		}
		z, err := zip.OpenReader(o.Name())
		if err != nil || len(z.File) != 2 {
			t.Fatal("not an ordinary ZIP", err)
		}
		z.Close()
		paths = append(paths, o.Name())
	}
	return p, paths
}

func TestMultipartOfflineMerge(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	source, a := multipartFixture(t, dir, "original.zip", 1)
	plan, paths := writeFixtureParts(t, source, a, dir, "part", 130_000)
	if len(paths) < 3 || !plan.Valid() {
		t.Fatal("expected multipart plan")
	}
	want, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(source); err != nil {
		t.Fatal(err)
	}
	// Renamed, reversed and repeated files do not depend on filenames,
	// provider message ordering, original catalog or original archive.
	renamed := filepath.Join(dir, "downloaded-any-name.zip")
	if err = os.Rename(paths[0], renamed); err != nil {
		t.Fatal(err)
	}
	paths[0] = renamed
	selected := append([]string{}, paths...)
	for l, r := 0, len(selected)-1; l < r; l, r = l+1, r-1 {
		selected[l], selected[r] = selected[r], selected[l]
	}
	selected = append(selected, selected[0])
	out := filepath.Join(dir, "merged.zip")
	got, err := MergeParts(ctx, out, selected, ArchiveExpectation{})
	if err != nil || got.Bytes != a.Bytes || got.SHA256 != a.SHA256 {
		t.Fatal("independent merge", err)
	}
	raw, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(raw, want) {
		t.Fatal("native archive bytes changed", err)
	}
	st, err := os.Stat(out)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("private output", err)
	}
	if _, err = MergeParts(ctx, out, paths, ArchiveExpectation{}); !errors.Is(err, os.ErrExist) {
		t.Fatal("existing archive was not preserved", err)
	}
	missing := filepath.Join(dir, "missing.zip")
	if _, err = MergeParts(ctx, missing, paths[1:], ArchiveExpectation{}); err == nil || !strings.Contains(diagnostic.Describe(err).Cause, "missing part 1") {
		t.Fatal("missing part diagnosis", err)
	}
	if _, err = os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial output published")
	}
	if _, err = MergeParts(ctx, missing, paths, ArchiveExpectation{SHA256: strings.Repeat("0", 64)}); err == nil {
		t.Fatal("independent identity mismatch accepted")
	}
	if _, err = os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("mismatched output published")
	}
	other, b := multipartFixture(t, dir, "other.zip", 2)
	_, otherParts := writeFixtureParts(t, other, b, dir, "other", 130_000)
	mixed := append(append([]string{}, paths[1:]...), otherParts[0])
	if _, err = MergeParts(ctx, missing, mixed, ArchiveExpectation{}); err == nil {
		t.Fatal("mixed backup sets accepted")
	}
	// Corrupt payload bytes without updating the envelope CRC or digest.
	raw, err = os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	off, err := z.File[0].DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	raw[off+10] ^= 1
	corrupt := filepath.Join(dir, "corrupt.zip")
	if err = os.WriteFile(corrupt, raw, 0600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]string{append([]string{corrupt}, paths[1:]...), append(append([]string{}, paths...), corrupt)} {
		if _, err = MergeParts(ctx, missing, bad, ArchiveExpectation{}); err == nil {
			t.Fatal("corrupt part or duplicate accepted")
		}
		if _, err = os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("corrupt output published")
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = MergeParts(cancelled, missing, paths, ArchiveExpectation{}); err == nil {
		t.Fatal("cancellation ignored")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), archiveStagingPrefix) {
			t.Fatal("staging leak")
		}
	}
}

func TestMultipartPlanRejectsChangedSource(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path, a := multipartFixture(t, dir, "original.zip", 1)
	f, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	plan, err := PlanParts(ctx, f, a.Bytes, a.SHA256, 130_000)
	if err != nil {
		t.Fatal(err)
	}
	var before [1]byte
	if _, err = f.ReadAt(before[:], 50); err != nil {
		t.Fatal(err)
	}
	before[0] ^= 1
	if _, err = f.WriteAt(before[:], 50); err != nil {
		t.Fatal(err)
	}
	if _, err = WritePart(ctx, f, io.Discard, plan, 0); err == nil {
		t.Fatal("changed range was accepted")
	}
	if _, err = PlanParts(ctx, f, a.Bytes, a.SHA256, 130_000); err == nil {
		t.Fatal("changed full archive accepted")
	}
}

func TestInvalidZIPDiagnostics(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.zip")
	if err := os.WriteFile(path, []byte("private non-ZIP content"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	_, ordinary := Inspect(ctx, path)
	out := filepath.Join(dir, "merged.zip")
	_, multipart := MergeParts(ctx, out, []string{path}, ArchiveExpectation{})
	for stage, err := range map[string]error{"recovery.read_archive": ordinary, "recovery.multipart.selected_file_1": multipart} {
		d := diagnostic.Describe(err)
		if !errors.Is(err, zip.ErrFormat) || d.Stage != stage || d.Class != "validation" || !strings.Contains(d.Cause, "ZIP") || strings.Contains(d.Cause, "private") {
			t.Errorf("%s: %+v", stage, d)
		}
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid part published an archive", err)
	}
}
