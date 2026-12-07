package deployment

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"syscall"
	"testing"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func member(name string, data []byte, executable bool) Member {
	return Member{Name: name, Identity: artifact.Identity{Bytes: int64(len(data)), SHA256: protocol.Digest(data)}, Executable: executable}
}
func file(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}
func noPartial(t *testing.T, root string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(root, ".nodrix-artifact-*.partial"))
	if err != nil || len(matches) != 0 {
		t.Fatal("partial staging leaked", matches, err)
	}
}
func TestStageSelectedArtifacts(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	raw := bytes.Repeat([]byte("exact selected candidate"), 20000)
	source := filepath.Join(root, "source")
	file(t, source, raw)
	alias := filepath.Join(root, "source-alias")
	if err := os.Symlink(source, alias); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(root, "empty")
	file(t, empty, nil)
	selection := Selection{Component: "nodrix-agent", Version: "fixture-version", Members: []Member{member("nodrix", raw, true), member("notice", nil, false)}}
	sources := map[string]string{"nodrix": alias, "notice": empty}
	dest := filepath.Join(root, "candidate")
	out, err := Stage(ctx, dest, selection, sources)
	if err != nil || !out.Published || !out.Durable || !reflect.DeepEqual(out.Selection, selection) || out.Directory != dest {
		t.Fatal(out, err)
	}
	if err = InspectStage(ctx, dest, selection); err != nil {
		t.Fatal(err)
	}
	for _, m := range selection.Members {
		st, err := os.Stat(filepath.Join(dest, m.Name))
		want := os.FileMode(0600)
		if m.Executable {
			want = 0700
		}
		if err != nil || st.Mode().Perm() != want {
			t.Fatal("unexpected mode", st, err)
		}
	}
	file(t, source, bytes.Repeat([]byte("x"), len(raw)))
	// Source change cannot change independently prepared artifact bytes.
	if err = InspectStage(ctx, dest, selection); err != nil {
		t.Fatal(err)
	}
	if _, err = Stage(ctx, dest, selection, sources); !errors.Is(err, os.ErrExist) {
		t.Fatal("overwrite attempted", err)
	}
	if err = InspectStage(ctx, dest, selection); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dest, "notice"), []byte("tamper"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = InspectStage(ctx, dest, selection); err == nil {
		t.Fatal("tampered stage accepted")
	}
	noPartial(t, root)
}

func TestStageFailurePreservesExistingAndUnpublished(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	raw := []byte("expected")
	good := filepath.Join(root, "good")
	file(t, good, raw)
	bad := filepath.Join(root, "bad")
	file(t, bad, []byte("tampered"))
	fifo := filepath.Join(root, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	selection := Selection{Component: "fixture", Version: "v1", Members: []Member{member("first", raw, true), member("last", raw, false)}}
	dest := filepath.Join(root, "candidate")
	for _, last := range []string{bad, fifo, root, filepath.Join(root, "missing")} {
		out, err := Stage(ctx, dest, selection, map[string]string{"first": good, "last": last})
		if err == nil || out.Published {
			t.Fatal("invalid source published", out, err)
		}
		if _, err = os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("partial destination", err)
		}
		noPartial(t, root)
	}
	// Same size but wrong bytes reached digest check. First member must not
	// be published independently of a later failed member.
	file(t, bad, []byte("changed!"))
	if _, err := Stage(ctx, dest, selection, map[string]string{"first": good, "last": bad}); err == nil {
		t.Fatal("mismatch accepted")
	}
	noPartial(t, root)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := Stage(canceled, dest, selection, map[string]string{"first": good, "last": good}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, name := range []string{"../escape", "/abs", ".", "first"} {
		s := selection
		s.Members = append([]Member(nil), s.Members...)
		s.Members[1].Name = name
		if _, err := Stage(ctx, dest, s, map[string]string{"first": good, name: good}); err == nil {
			t.Fatal("invalid manifest-derived name admitted", name)
		}
	}
	if err := os.Symlink(good, dest); err != nil {
		t.Fatal(err)
	}
	if _, err := Stage(ctx, dest, selection, map[string]string{"first": good, "last": good}); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if raw2, err := os.ReadFile(good); err != nil || !bytes.Equal(raw2, raw) {
		t.Fatal("preexisting target affected", err)
	}
	noPartial(t, root)
}
func TestStageConcurrentPublicationAndReinspection(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dest := filepath.Join(root, "selected")
	versions := [][]byte{[]byte("one"), []byte("two")}
	selections := make([]Selection, len(versions))
	var wg sync.WaitGroup
	errs := make([]error, len(versions))
	for i, raw := range versions {
		name := filepath.Join(root, string(raw))
		file(t, name, raw)
		selections[i] = Selection{Component: "fixture", Version: string(raw), Members: []Member{member("binary", raw, true)}}
		wg.Go(func() { _, errs[i] = Stage(ctx, dest, selections[i], map[string]string{"binary": name}) })
	}
	wg.Wait()
	winner := -1
	for i, err := range errs {
		if err == nil {
			if winner != -1 {
				t.Fatal("double publication")
			}
			winner = i
		} else if !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
	}
	if winner < 0 {
		t.Fatal(errs)
	}
	selected := selections[winner]
	if err := InspectStage(ctx, dest, selected); err != nil {
		t.Fatal(err)
	}
	if err := InspectStage(ctx, dest, selections[1-winner]); err == nil {
		t.Fatal("other selection accepted")
	}
	extra := filepath.Join(dest, "extra")
	file(t, extra, nil)
	if err := InspectStage(ctx, dest, selected); err == nil {
		t.Fatal("extra member accepted")
	}
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dest, "binary"), 0777); err != nil {
		t.Fatal(err)
	}
	if err := InspectStage(ctx, dest, selected); err == nil {
		t.Fatal("public member accepted")
	}
	if err := os.Remove(filepath.Join(dest, "binary")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, selected.Version), filepath.Join(dest, "binary")); err != nil {
		t.Fatal(err)
	}
	if err := InspectStage(ctx, dest, selected); err == nil {
		t.Fatal("symlink member accepted")
	}
	noPartial(t, root)
}
