package recovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"
)

func assertStage(t *testing.T, dir string, want Manifest, candidate []byte) {
	t.Helper()
	names := []string{".", "tls", ManifestMember}
	for _, c := range want.Components {
		names = append(names, c.Name)
		p := filepath.Join(dir, c.Name)
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal("staged member unavailable", err)
		}
		digest := sha256.Sum256(raw)
		if uint64(len(raw)) != c.Bytes || hex.EncodeToString(digest[:]) != c.SHA256 {
			t.Fatal("staged payload differs", c.Name)
		}
	}
	if candidate != nil {
		names = append(names, CandidateConfigMember)
		raw, err := os.ReadFile(filepath.Join(dir, CandidateConfigMember))
		if err != nil || !bytes.Equal(raw, candidate) {
			t.Fatal("proposed configuration differs")
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, ManifestMember))
	var got Manifest
	if err != nil || json.Unmarshal(raw, &got) != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("staged manifest differs")
	}
	for _, name := range names {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if name == "." || name == "tls" {
			if !info.IsDir() || info.Mode().Perm() != 0700 {
				t.Fatal("staging directory is not private", name)
			}
		} else if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatal("staged file is not private", name)
		}
	}
}

func TestStageVerifiedPayloadAndPreparation(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	path := filepath.Join(root, "source.zip")
	s, m := fixtureMaterial(t)
	want, err := Create(ctx, path, s, m, fixtureDump)
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(root, "staged")
	candidate := []byte("private fixture proposed configuration")
	called := false
	got, err := Stage(ctx, path, dest, func(original []byte, final string) ([]byte, error) {
		called = true
		if !bytes.Equal(original, m.Config) || final != dest {
			t.Fatal("preparation input did not match verified source or destination")
		}
		if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("premature final publication", err)
		}
		return candidate, nil
	})
	if err != nil || !called || !reflect.DeepEqual(got, want) {
		t.Fatal("verified staging failed", err)
	}
	assertStage(t, dest, want, candidate)
	called = false
	if _, err := Stage(ctx, path, dest, func([]byte, string) ([]byte, error) {
		called = true
		return nil, nil
	}); !errors.Is(err, os.ErrExist) || called {
		t.Fatal("existing destination not preserved", err)
	}
	assertStage(t, dest, want, candidate)
	assertOnly(t, root, "source.zip", "staged")
}

func TestStageFailuresDoNotPublish(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	src := filepath.Join(root, "source.zip")
	s, m := fixtureMaterial(t)
	if _, err := Create(ctx, src, s, m, fixtureDump); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(root, "bad.zip")
	rewriteFixture(t, src, bad, func(n string, b []byte) (string, []byte, bool) {
		if n == DatabaseMember {
			b[0] ^= 1
		}
		return n, b, true
	}, "")
	dest := filepath.Join(root, "staged")
	called := false
	if _, err := Stage(ctx, bad, dest, func([]byte, string) ([]byte, error) {
		called = true
		return []byte("candidate"), nil
	}); err == nil || called {
		t.Fatal("corrupt database payload accepted or reached preparation")
	}
	assertOnly(t, root, "bad.zip", "source.zip")
	prepareErr := errors.New("fixture preparation failure")
	if _, err := Stage(ctx, src, dest, func([]byte, string) ([]byte, error) {
		return nil, prepareErr
	}); !errors.Is(err, prepareErr) {
		t.Fatal("preparation failure not preserved", err)
	}
	assertOnly(t, root, "bad.zip", "source.zip")
	cancelCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if _, err := Stage(cancelCtx, src, dest, func([]byte, string) ([]byte, error) {
		cancel()
		return []byte("candidate"), nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled preparation was published", err)
	}
	assertOnly(t, root, "bad.zip", "source.zip")
	if err := os.Symlink("source.zip", dest); err != nil {
		t.Fatal(err)
	}
	if _, err := Stage(ctx, src, dest, nil); !errors.Is(err, os.ErrExist) {
		t.Fatal("existing destination symlink accepted", err)
	}
	if target, err := os.Readlink(dest); err != nil || target != "source.zip" {
		t.Fatal("destination symlink altered", err)
	}
}

func TestStageConcurrentPublication(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	src, dest := filepath.Join(root, "source.zip"), filepath.Join(root, "staged")
	s, m := fixtureMaterial(t)
	want, err := Create(ctx, src, s, m, fixtureDump)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	ready := make(chan struct{}, 2)
	release := make(chan struct{})
	results := make(chan error, 2)
	for _, candidate := range []string{"first", "second"} {
		wg.Go(func() {
			_, err := Stage(ctx, src, dest, func([]byte, string) ([]byte, error) {
				ready <- struct{}{}
				<-release
				return []byte(candidate), nil
			})
			results <- err
		})
	}
	// A stage that fails before preparation also terminates the test
	// rather than deadlocking the other stage's preparation callback.
	for range 2 {
		select {
		case <-ready:
		case err := <-results:
			close(release)
			wg.Wait()
			t.Fatal("concurrent staging failed before publication", err)
		case <-time.After(5 * time.Second):
			close(release)
			wg.Wait()
			t.Fatal("concurrent staging did not reach preparation")
		}
	}
	close(release)
	wg.Wait()
	a, b := <-results, <-results
	if (a == nil) == (b == nil) || (a != nil && !errors.Is(a, os.ErrExist)) ||
		(b != nil && !errors.Is(b, os.ErrExist)) {
		t.Fatal("concurrent publication did not preserve one winner", a, b)
	}
	got, err := os.ReadFile(filepath.Join(dest, CandidateConfigMember))
	if err != nil || (string(got) != "first" && string(got) != "second") {
		t.Fatal("unexpected published candidate")
	}
	assertStage(t, dest, want, got)
	assertOnly(t, root, "source.zip", "staged")
}

func TestStageLegacyManifestAndTraversalRejection(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	src := filepath.Join(root, "source.zip")
	s, m := fixtureMaterial(t)
	want, err := Create(ctx, src, s, m, fixtureDump)
	if err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(root, "legacy.zip")
	want.Version = LegacyFormatVersion
	want.Snapshot.Dependencies = nil
	rewriteFixture(t, src, legacy, func(n string, b []byte) (string, []byte, bool) {
		if n == ManifestMember {
			data, err := json.Marshal(want)
			if err != nil {
				t.Fatal(err)
			}
			b = data
		}
		return n, b, true
	}, "")
	dest := filepath.Join(root, "legacy-stage")
	got, err := Stage(ctx, legacy, dest, nil)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("legacy stage failed", err)
	}
	assertStage(t, dest, want, nil)
	if _, err := os.Lstat(filepath.Join(dest, CandidateConfigMember)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unrequested proposal created")
	}
	bad := filepath.Join(root, "traversal.zip")
	rewriteFixture(t, src, bad, func(n string, b []byte) (string, []byte, bool) {
		if n == KeyMember {
			n = "../outside"
		}
		return n, b, true
	}, "")
	if _, err := Stage(ctx, bad, filepath.Join(root, "bad-stage"), nil); err == nil {
		t.Fatal("unexpected member accepted")
	}
	assertOnly(t, root, "legacy-stage", "legacy.zip", "source.zip", "traversal.zip")
}
