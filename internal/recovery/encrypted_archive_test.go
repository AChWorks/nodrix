package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"filippo.io/age"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func encryptedFixture(t *testing.T, dir string) (string, Manifest, []byte) {
	t.Helper()
	s, m := fixtureMaterial(t)
	s.Dependencies.Cluster = fixtureCluster()
	m.References = []ExternalReference{{Scope: ReferenceDatabaseCluster, Locator: "opaque:private-reference-fixture"}}
	path := filepath.Join(dir, "original.zip")
	manifest, err := Create(context.Background(), path, s, m, fixtureDump)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, manifest, raw
}

func testAgeIdentity(t *testing.T) *age.X25519Identity {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal("generate fixture identity")
	}
	return id
}

func assertPrivateFile(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("artifact not private regular file", err)
	}
}

func TestEncryptedArchiveNativeAgeRoundTrip(t *testing.T) {
	ctx := context.Background()
	for _, hybrid := range []bool{false, true} {
		name := "x25519"
		if hybrid {
			name = "hybrid"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			source, expected, raw := encryptedFixture(t, dir)
			var keyA, keyB, recipientA, recipientB string
			if hybrid {
				a, err := age.GenerateHybridIdentity()
				if err != nil {
					t.Fatal("generate fixture hybrid identity")
				}
				b, err := age.GenerateHybridIdentity()
				if err != nil {
					t.Fatal("generate fixture hybrid identity")
				}
				keyA, keyB, recipientA, recipientB = a.String(), b.String(), a.Recipient().String(), b.Recipient().String()
			} else {
				a, b := testAgeIdentity(t), testAgeIdentity(t)
				keyA, keyB, recipientA, recipientB = a.String(), b.String(), a.Recipient().String(), b.Recipient().String()
			}
			recipients, err := age.ParseRecipients(strings.NewReader("# independently selected\n" + recipientA + "\n" + recipientB + "\n"))
			if err != nil {
				t.Fatal("parse fixture recipients")
			}
			encrypted := filepath.Join(dir, "backup.age")
			ev, err := EncryptArchive(ctx, source, encrypted, &expected, recipients...)
			if err != nil || !reflect.DeepEqual(ev.Source, expected) {
				t.Fatal("encrypted export failed", err)
			}
			assertPrivateFile(t, encrypted)
			cipher, err := os.ReadFile(encrypted)
			if err != nil || uint64(len(cipher)) != ev.Bytes || protocol.Digest(cipher) != ev.SHA256 ||
				!bytes.HasPrefix(cipher, []byte("age-encryption.org/v1\n")) ||
				bytes.Contains(cipher, []byte("PRIVATE KEY")) || bytes.Contains(cipher, []byte("opaque:private-reference-fixture")) ||
				bytes.Contains(cipher, []byte("fixture-only")) {
				t.Fatal("encrypted artifact evidence, format or private metadata mismatch", err)
			}
			evidenceJSON, err := json.Marshal(ev)
			if err != nil || bytes.Contains(evidenceJSON, []byte("recovery-fixture")) || bytes.Contains(evidenceJSON, []byte("manifest")) ||
				!bytes.Contains(evidenceJSON, []byte(ev.SHA256)) {
				t.Fatal("ciphertext evidence exposed source metadata")
			}
			unchanged, err := os.ReadFile(source)
			if err != nil || !bytes.Equal(unchanged, raw) {
				t.Fatal("local source backup changed", err)
			}
			// The exported file is an ordinary age v1 ciphertext, not a
			// product-private wrapper. Each selected recipient can decrypt
			// with the upstream parser and stream API alone.
			for _, key := range []string{keyA, keyB} {
				identities, err := age.ParseIdentities(strings.NewReader("# offline identity\n" + key + "\n"))
				if err != nil {
					t.Fatal("parse offline fixture identity")
				}
				r, err := age.Decrypt(bytes.NewReader(cipher), identities...)
				if err != nil {
					t.Fatal("upstream age cannot open exported archive")
				}
				got, err := io.ReadAll(r)
				if err != nil || !bytes.Equal(got, raw) {
					t.Fatal("upstream age payload differs")
				}
			}
			// Discard only the test's source backup. The import must use
			// only encrypted bytes and the independently selected identity.
			if err := os.Remove(source); err != nil {
				t.Fatal(err)
			}
			identities, err := age.ParseIdentities(strings.NewReader(keyB + "\n"))
			if err != nil {
				t.Fatal("parse offline fixture identity")
			}
			restored := filepath.Join(dir, "recovered.zip")
			got, err := DecryptArchive(ctx, encrypted, restored, ev.SHA256, identities...)
			if err != nil || !reflect.DeepEqual(got, expected) {
				t.Fatal("offline decrypted archive failed verification", err)
			}
			assertPrivateFile(t, restored)
			actual, err := os.ReadFile(restored)
			if err != nil || !bytes.Equal(actual, raw) {
				t.Fatal("recovered exact ZIP differs", err)
			}
			stage, err := Stage(ctx, restored, filepath.Join(dir, "stage"), nil)
			if err != nil || !reflect.DeepEqual(stage, expected) {
				t.Fatal("offline staging of recovered archive", err)
			}
			assertOnly(t, dir, "backup.age", "recovered.zip", "stage")
		})
	}
}

func TestEncryptedArchiveFailureBoundaries(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	source, expected, raw := encryptedFixture(t, dir)
	id := testAgeIdentity(t)
	encrypted := filepath.Join(dir, "valid.age")
	ev, err := EncryptArchive(ctx, source, encrypted, &expected, id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := os.ReadFile(encrypted)
	if err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "output")
	if err := os.Mkdir(outDir, 0700); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(outDir, "result")
	bad := filepath.Join(dir, "invalid.age")
	// Corruption before/after a chunk, truncation and trailing data must
	// all fail, even if some private plaintext was already written.
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"invalid_header", append([]byte("not age\n"), cipher...)},
		{"middle_chunk", func() []byte { b := bytes.Clone(cipher); b[len(b)/2] ^= 1; return b }()},
		{"final_tag", func() []byte { b := bytes.Clone(cipher); b[len(b)-1] ^= 1; return b }()},
		{"truncated", cipher[:len(cipher)-1]},
		{"trailing", append(bytes.Clone(cipher), 0x42)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(bad, tc.body, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := DecryptArchive(ctx, bad, dst, "", id); err == nil {
				t.Fatal("corrupt/incomplete ciphertext published")
			}
			assertOnly(t, outDir)
		})
	}
	// A valid encrypted but invalid inner ZIP is not a recovery bundle.
	badInner := filepath.Join(dir, "bad-inner.zip")
	rewriteFixture(t, source, badInner, func(name string, body []byte) (string, []byte, bool) {
		if name == DatabaseMember {
			body[0] ^= 1
		}
		return name, body, true
	}, "")
	inner, err := os.ReadFile(badInner)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	w, err := age.Encrypt(&b, id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(inner); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, b.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptArchive(ctx, bad, dst, "", id); err == nil {
		t.Fatal("invalid authenticated inner archive published")
	}
	assertOnly(t, outDir)
	if _, err := EncryptArchive(ctx, badInner, dst, nil, id.Recipient()); err == nil {
		t.Fatal("invalid source exported")
	}
	assertOnly(t, outDir)
	wrong := testAgeIdentity(t)
	if _, err := DecryptArchive(ctx, encrypted, dst, "", wrong); err == nil || diagnostic.Describe(err).Class != "encryption_identity" {
		t.Fatal("wrong identity diagnostic", err)
	}
	assertOnly(t, outDir)
	if _, err := DecryptArchive(ctx, encrypted, dst, strings.Repeat("0", 64), id); err == nil || diagnostic.Describe(err).Stage != "recovery.decrypt_digest" {
		t.Fatal("trusted ciphertext digest mismatch accepted", err)
	}
	assertOnly(t, outDir)
	changed := expected
	changed.Snapshot.Epoch = "other"
	if _, err := EncryptArchive(ctx, source, dst, &changed, id.Recipient()); err == nil || diagnostic.Describe(err).Class != "conflict" {
		t.Fatal("changed accepted manifest exported", err)
	}
	assertOnly(t, outDir)
	if _, err := EncryptArchive(ctx, source, dst, nil); err == nil {
		t.Fatal("missing recipient accepted")
	}
	if _, err := DecryptArchive(ctx, encrypted, dst, ""); err == nil {
		t.Fatal("missing identity accepted")
	}
	if _, err := DecryptArchive(ctx, encrypted, dst, "invalid", id); err == nil {
		t.Fatal("malformed digest accepted")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := EncryptArchive(ctx, fifo, dst, nil, id.Recipient()); err == nil {
		t.Fatal("nonregular source exported")
	}
	if _, err := DecryptArchive(ctx, fifo, dst, "", id); err == nil {
		t.Fatal("nonregular ciphertext imported")
	}
	assertOnly(t, outDir)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := EncryptArchive(canceled, source, dst, nil, id.Recipient()); !errors.Is(err, context.Canceled) {
		t.Fatal("export cancellation", err)
	}
	if _, err := DecryptArchive(canceled, encrypted, dst, "", id); !errors.Is(err, context.Canceled) {
		t.Fatal("import cancellation", err)
	}
	assertOnly(t, outDir)
	// Existing artifacts (including symlinks) cannot be replaced.
	if err := os.Symlink(source, dst); err != nil {
		t.Fatal(err)
	}
	if _, err := EncryptArchive(ctx, source, dst, nil, id.Recipient()); !errors.Is(err, os.ErrExist) {
		t.Fatal("export overwrote symlink", err)
	}
	if _, err := DecryptArchive(ctx, encrypted, dst, "", id); !errors.Is(err, os.ErrExist) {
		t.Fatal("import overwrote symlink", err)
	}
	if link, err := os.Readlink(dst); err != nil || link != source {
		t.Fatal("destination link altered", err)
	}
	if err := os.Remove(dst); err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptArchive(ctx, encrypted, dst, ev.SHA256, id); err != nil {
		t.Fatal(err)
	}
	if _, err := EncryptArchive(ctx, source, dst, nil, id.Recipient()); !errors.Is(err, os.ErrExist) {
		t.Fatal("export overwrote existing file", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("existing plaintext altered")
	}
	assertOnly(t, outDir, "result")
}

// A caller-supplied recipient may block/fail/cancel or reveal a source
// mutation between verification and streaming. No output is published.
type testRecipient struct {
	age.Recipient
	before func() error
}

func (r testRecipient) Wrap(key []byte) ([]*age.Stanza, error) {
	if err := r.before(); err != nil {
		return nil, err
	}
	return r.Recipient.Wrap(key)
}

func TestEncryptedArchiveSourceGenerationAndCancellation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	source, expected, raw := encryptedFixture(t, dir)
	id := testAgeIdentity(t)
	dst := filepath.Join(dir, "output.age")
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	r := testRecipient{Recipient: id.Recipient(), before: func() error { cancel(); return nil }}
	if _, err := EncryptArchive(canceled, source, dst, &expected, r); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation after verification published output", err)
	}
	assertOnly(t, dir, "original.zip")
	// Changing the path to another inode after verification cannot change
	// the actual open source. The output still contains the original bytes.
	moved := filepath.Join(dir, "moved.zip")
	r = testRecipient{Recipient: id.Recipient(), before: func() error {
		if err := os.Rename(source, moved); err != nil {
			return err
		}
		return os.WriteFile(source, []byte("replacement"), 0600)
	}}
	ev, err := EncryptArchive(ctx, source, dst, &expected, r)
	if err != nil {
		t.Fatal("same opened source generation not preserved", err)
	}
	cipher, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := age.Decrypt(bytes.NewReader(cipher), id)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(plain)
	if err != nil || !bytes.Equal(data, raw) || ev.SHA256 != protocol.Digest(cipher) {
		t.Fatal("encrypted replacement rather than opened source", err)
	}
	if err := os.Remove(dst); err != nil {
		t.Fatal(err)
	}
	// Ordinary in-place source change is detected, not treated as
	// a consistent backup or retried against a different generation.
	r = testRecipient{Recipient: id.Recipient(), before: func() error { return os.Truncate(moved, int64(len(raw)-1)) }}
	if _, err := EncryptArchive(ctx, moved, dst, &expected, r); err == nil || diagnostic.Describe(err).Class != "conflict" {
		t.Fatal("changed opened archive exported", err)
	}
	assertOnly(t, dir, "moved.zip", "original.zip")
	// A library/recipient failure must not expose arbitrary upstream text.
	// Restore the test's valid bytes so the recipient is actually reached.
	if err := os.WriteFile(moved, raw, 0600); err != nil {
		t.Fatal(err)
	}
	r = testRecipient{Recipient: id.Recipient(), before: func() error { return errors.New("private-fixture-secret") }}
	if _, err := EncryptArchive(ctx, moved, dst, &expected, r); err == nil || diagnostic.Describe(err).Stage != "recovery.encrypt_header" || strings.Contains(err.Error(), "private-fixture-secret") {
		t.Fatal("unsafe error or unexpected success", err)
	}
	assertOnly(t, dir, "moved.zip", "original.zip")
}

func TestEncryptedArchiveConcurrentPublication(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	source, expected, raw := encryptedFixture(t, dir)
	id := testAgeIdentity(t)
	cipher := filepath.Join(dir, "result.age")
	recovered := filepath.Join(dir, "result.zip")
	for _, run := range []func() error{
		func() error { _, err := EncryptArchive(ctx, source, cipher, &expected, id.Recipient()); return err },
		func() error { _, err := DecryptArchive(ctx, cipher, recovered, "", id); return err },
	} {
		var wg sync.WaitGroup
		out := make(chan error, 2)
		for range 2 {
			wg.Go(func() { out <- run() })
		}
		wg.Wait()
		a, b := <-out, <-out
		if (a == nil) == (b == nil) || a != nil && !errors.Is(a, os.ErrExist) || b != nil && !errors.Is(b, os.ErrExist) {
			t.Fatal("exactly one publication must win", a, b)
		}
	}
	got, err := os.ReadFile(recovered)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("concurrent output invalid", err)
	}
	assertOnly(t, dir, "original.zip", "result.age", "result.zip")
}

type cancelAgeIdentity struct {
	age.Identity
	cancel context.CancelFunc
}

func (i cancelAgeIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	key, err := i.Identity.Unwrap(stanzas)
	i.cancel()
	return key, err
}

func TestEncryptedArchiveHeaderBoundsAndInterruptedImport(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	source, expected, _ := encryptedFixture(t, dir)
	id := testAgeIdentity(t)
	cipher := filepath.Join(dir, "result.age")
	// Upstream age v1.3.2 parsing allows at most 1024 stanzas. It is
	// possible to construct a larger header via the writer; verify the
	// export refuses an unreadable result using the upstream parser,
	// not a new application recipient-count policy.
	recipients := make([]age.Recipient, 1025)
	for i := range recipients {
		recipients[i] = id.Recipient()
	}
	if _, err := EncryptArchive(ctx, source, cipher, &expected, recipients...); err == nil {
		t.Fatal("unreadable age header published")
	}
	assertOnly(t, dir, "original.zip")
	ev, err := EncryptArchive(ctx, source, cipher, &expected, id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	if _, err := DecryptArchive(canceled, cipher, filepath.Join(dir, "recovered.zip"), ev.SHA256, cancelAgeIdentity{Identity: id, cancel: cancel}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation after encrypted header admission", err)
	}
	assertOnly(t, dir, "original.zip", "result.age")
}

func TestEncryptedArchiveLegacyFormats(t *testing.T) {
	ctx := context.Background()
	id := testAgeIdentity(t)
	for _, version := range []int{LegacyFormatVersion, FormatVersion, ReferenceFormatVersion, ClusterFormatVersion} {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			dir := t.TempDir()
			s, m := fixtureMaterial(t)
			if version == ReferenceFormatVersion {
				m.References = []ExternalReference{}
			}
			if version == ClusterFormatVersion {
				s.Dependencies.Cluster = fixtureCluster()
			}
			source := filepath.Join(dir, "source.zip")
			if _, err := Create(ctx, source, s, m, fixtureDump); err != nil {
				t.Fatal(err)
			}
			if version == LegacyFormatVersion {
				legacy := filepath.Join(dir, "legacy.zip")
				rewriteFixture(t, source, legacy, func(n string, b []byte) (string, []byte, bool) {
					if n == ManifestMember {
						var manifest Manifest
						if err := json.Unmarshal(b, &manifest); err != nil {
							t.Fatal(err)
						}
						manifest.Version = LegacyFormatVersion
						manifest.Snapshot.Dependencies = nil
						b, _ = json.Marshal(manifest)
					}
					return n, b, true
				}, "")
				source = legacy
			}
			expected, err := Inspect(ctx, source)
			if err != nil || expected.Version != version {
				t.Fatal("source format", err)
			}
			raw, err := os.ReadFile(source)
			if err != nil {
				t.Fatal(err)
			}
			encrypted := filepath.Join(dir, "backup.age")
			ev, err := EncryptArchive(ctx, source, encrypted, &expected, id.Recipient())
			if err != nil {
				t.Fatal(err)
			}
			output := filepath.Join(dir, "recovered.zip")
			got, err := DecryptArchive(ctx, encrypted, output, ev.SHA256, id)
			if err != nil || !reflect.DeepEqual(got, expected) {
				t.Fatal("legacy recovery contract changed", err)
			}
			actual, err := os.ReadFile(output)
			if err != nil || !bytes.Equal(actual, raw) {
				t.Fatal("original format bytes changed", err)
			}
		})
	}
}
