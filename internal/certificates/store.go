package certificates

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/privatefs"
)

// A generation is content-addressed by its canonical public certificate
// chain. Its key must match the leaf; the key is never part of an external
// identifier, result, log or public command. A renewed chain selects a new
// generation. Existing consumers retain their exact private snapshots.
const generationPrefix = "cert-"

func GenerationID(id string) bool {
	s, ok := strings.CutPrefix(id, generationPrefix)
	raw, err := hex.DecodeString(s)
	return ok && err == nil && len(raw) == sha256.Size && s == strings.ToLower(s)
}
func generationID(cert []byte) string {
	h := sha256.Sum256(cert)
	return generationPrefix + hex.EncodeToString(h[:])
}

// A shared generation is selected explicitly by equal certificate and key
// references in the optional locally configured certificate store. Existing
// independent flat-file references retain their native meaning.
func Selected(root, certRef, keyRef string) bool {
	return root != "" && certRef == keyRef && GenerationID(certRef)
}

type Metadata struct {
	Generation      string    `json:"generation"`
	CertificatePath string    `json:"certificate_path"`
	KeyPath         string    `json:"key_path"`
	Subject         string    `json:"subject"`
	Issuer          string    `json:"issuer"`
	DNSNames        []string  `json:"dns_names,omitempty"`
	IPAddresses     []string  `json:"ip_addresses,omitempty"`
	NotBefore       time.Time `json:"not_before"`
	NotAfter        time.Time `json:"not_after"`
	// Identity/trust of an external CA is deliberately not inferred.
	CurrentlyValid bool `json:"currently_valid"`
}

func metadata(root, id string, leaf *x509.Certificate, now time.Time) Metadata {
	out := Metadata{Generation: id, CertificatePath: filepath.Join(root, id, CertificateFile), KeyPath: filepath.Join(root, id, KeyFile),
		Subject: leaf.Subject.String(), Issuer: leaf.Issuer.String(), DNSNames: append([]string(nil), leaf.DNSNames...),
		NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(), CurrentlyValid: !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)}
	for _, ip := range leaf.IPAddresses {
		out.IPAddresses = append(out.IPAddresses, ip.String())
	}
	return out
}

// The selected store and its generation directories are private to the
// local provisioning account; protect all ancestor path entries using the
// same shared directory boundary as other local installation material.
func privateDirectory(path string, uid uint32) error {
	if err := privatefs.TrustedDirectory(path, uid); err != nil {
		if errors.Is(err, privatefs.ErrUntrustedDirectory) || errors.Is(err, privatefs.ErrUnresolvedDirectory) {
			return invalid("directory", "select a resolved locally owned certificate store with trusted ancestors", err)
		}
		return err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0077 != 0 {
		return invalid("directory", "certificate store directory must be private", nil)
	}
	return nil
}
func privateMember(root *os.Root, name string, uid uint32) ([]byte, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	info, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || info.Uid != uid || info.Nlink != 1 || st.Mode().Perm()&0077 != 0 {
		return nil, invalid("member", "untrusted protected certificate member", nil)
	}
	return io.ReadAll(f)
}

// Load selects immutable material without requiring it to be currently
// valid (expired material may need inspection or recovery). Consumers may
// qualify their specific identities separately. Never fallback to another
// generation or to a flat-file interpretation of an explicit selection.
func Load(root, id string, uid uint32) (cert, key []byte, result Metadata, err error) {
	defer func() {
		if err != nil {
			clear(key)
			cert, key = nil, nil
		}
	}()
	if !GenerationID(id) {
		err = invalid("generation", "invalid certificate generation selection", nil)
		return
	}
	if err = privateDirectory(root, uid); err != nil {
		return
	}
	dir := filepath.Join(root, id)
	if err = privateDirectory(dir, uid); err != nil {
		return
	}
	r, e := os.OpenRoot(dir)
	if e != nil {
		err = e
		return
	}
	defer r.Close()
	entries, e := r.Open(".")
	if e != nil {
		err = e
		return
	}
	names, e := entries.Readdirnames(-1)
	entries.Close()
	if e != nil || len(names) != 2 {
		err = invalid("member", "unexpected certificate generation contents", nil)
		return
	}
	if cert, err = privateMember(r, CertificateFile, uid); err != nil {
		return
	}
	if key, err = privateMember(r, KeyFile, uid); err != nil {
		return
	}
	if generationID(cert) != id {
		err = invalid("generation", "certificate generation content changed", nil)
		return
	}
	pair, e := ParsePair(cert, key)
	if e != nil {
		err = e
		return
	}
	result = metadata(root, id, pair.Leaf, time.Now())
	return
}

// Import reads explicitly selected local files. A native Certbot lineage
// can use symlinks: qualify the opened target, not the mutable name.
// No remote filesystem path, shell command or private PEM is accepted in
// a public management command or returned in the result.
func ReadSelected(path string, private bool) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, invalid("import", "select an absolute certificate material path", nil)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	info, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || (info.Uid != 0 && info.Uid != uint32(os.Geteuid())) || st.Mode().Perm()&0022 != 0 || private && st.Mode().Perm()&0004 != 0 {
		return nil, invalid("import", "untrusted selected certificate material", nil)
	}
	return io.ReadAll(f)
}

func ensureRoot(path string) error {
	uid := uint32(os.Geteuid())
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return invalid("directory", "select an absolute private certificate store", nil)
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		parent := filepath.Dir(path)
		if err = privatefs.TrustedDirectory(parent, uid); err != nil {
			return err
		}
		if err = os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		r, e := os.OpenRoot(parent)
		if e != nil {
			return e
		}
		defer r.Close()
		if err = privatefs.SyncDirectory(r, "."); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	return privateDirectory(path, uid)
}

// Publish stages a complete validated pair at once, never replacing an
// old generation. Equivalent existing material is an idempotent success.
// Keep the previous generation for explicit consumer selection/rollback.
func Publish(ctx context.Context, root string, cert, key []byte, names []string) (Metadata, error) {
	return publish(ctx, root, cert, key, names, true)
}

// PairGeneration returns the same canonical public-chain identity used by
// the store, after validating the actual key match. It does not publish.
func PairGeneration(cert, key []byte) (string, error) {
	chain, err := canonicalChain(cert)
	if err != nil {
		return "", err
	}
	if _, err = ParsePair(chain, key); err != nil {
		return "", err
	}
	return generationID(chain), nil
}

// RetainOwnedPair preserves an already admitted consumer's previous pair,
// including expired material needed to recover or diagnose that consumer.
// This is not a new issuance or public import path. New selection still
// uses the ordinary validity/identity qualification.
func RetainOwnedPair(ctx context.Context, root string, cert, key []byte) (Metadata, error) {
	return publish(ctx, root, cert, key, nil, false)
}

func publish(ctx context.Context, root string, cert, key []byte, names []string, qualify bool) (Metadata, error) {
	cert, err := canonicalChain(cert)
	if err != nil {
		return Metadata{}, err
	}
	pair, err := ParsePair(cert, key)
	if err != nil {
		return Metadata{}, err
	}
	if qualify {
		if err = CheckIdentity(pair, names, time.Now()); err != nil {
			return Metadata{}, err
		}
	}
	// Canonicalize key encoding and store only the matched private key.
	// Avoid copying unrelated text or additional keys into the store.
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return Metadata{}, invalid("key", "unsupported certificate private key", nil)
	}
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return Metadata{}, invalid("key", "cannot encode selected TLS private key", nil)
	}
	defer clear(der)
	key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	defer clear(key)
	if err = ctx.Err(); err != nil {
		return Metadata{}, err
	}
	if err = ensureRoot(root); err != nil {
		return Metadata{}, err
	}
	id := generationID(cert)
	result := metadata(root, id, pair.Leaf, time.Now())
	uid := uint32(os.Geteuid())
	published, err := privatefs.Publish(ctx, filepath.Join(root, id), "certificates.generation", ".certificate-", func(stage *os.Root, _ string) error {
		for _, f := range []struct {
			name string
			raw  []byte
		}{{CertificateFile, cert}, {KeyFile, key}} {
			if err := privatefs.WriteFile(stage, f.name, 0600, func(w io.Writer) error {
				n, e := w.Write(f.raw)
				if e == nil && n != len(f.raw) {
					e = io.ErrShortWrite
				}
				return e
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil && !published && !errors.Is(err, os.ErrExist) {
		return Metadata{}, err
	}
	// Exact readback and parent sync also reconcile a concurrent identical
	// import. Return the selected location if publication durability was
	// uncertain; never generate a replacement for an ambiguous write.
	got, gotKey, observed, readErr := Load(root, id, uid)
	defer clear(gotKey)
	if readErr != nil || !bytes.Equal(got, cert) || !bytes.Equal(gotKey, key) {
		return result, errors.Join(err, readErr, invalid("generation", "certificate generation readback differs", nil))
	}
	r, e := os.OpenRoot(root)
	if e != nil {
		return result, errors.Join(err, e)
	}
	defer r.Close()
	if e = privatefs.SyncDirectory(r, "."); e != nil {
		return result, errors.Join(err, e)
	}
	return observed, nil
}

func SelfSigned(names []string, validity time.Duration, now time.Time) ([]byte, []byte, error) {
	if validity <= 0 {
		return nil, nil, invalid("self_signed", "select positive certificate validity", nil)
	}
	if len(names) == 0 {
		names = []string{"localhost"}
	}
	t := x509.Certificate{Subject: pkix.Name{CommonName: names[0]}, NotBefore: now.UTC().Truncate(time.Second), NotAfter: now.Add(validity).UTC().Truncate(time.Second),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	if !t.NotAfter.After(t.NotBefore) {
		return nil, nil, invalid("self_signed", "certificate validity must span a representable second", nil)
	}
	for _, name := range names {
		if ip := net.ParseIP(name); ip != nil {
			t.IPAddresses = append(t.IPAddresses, ip)
			continue
		}
		// x509.VerifyHostname performs the selected name comparison; do
		// not impose a deployment-specific DNS suffix or public domain.
		if name == "" || strings.ContainsAny(name, " \t\r\n/") {
			return nil, nil, invalid("self_signed", "invalid certificate DNS identity", nil)
		}
		t.DNSNames = append(t.DNSNames, name)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	t.SerialNumber, err = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	if t.SerialNumber.Sign() == 0 {
		t.SerialNumber.SetInt64(1)
	}
	raw, err := x509.CreateCertificate(rand.Reader, &t, &t, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	defer clear(der)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// InventoryEntry distinguishes a selectable, validated generation from a
// retained directory whose files cannot currently be qualified. A broken
// entry does not hide other generations. No private material is returned.
type InventoryEntry struct {
	Generation string    `json:"generation"`
	Metadata   *Metadata `json:"metadata,omitempty"`
	Error      string    `json:"error,omitempty"`
}

// Inventory is an explicit local read-only operation; it does not repair,
// retire or issue any certificate. In-flight staging names are not selected.
func Inventory(ctx context.Context, root string, uid uint32) ([]InventoryEntry, error) {
	if err := privateDirectory(root, uid); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	out := make([]InventoryEntry, 0)
	for _, entry := range entries {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		id := entry.Name()
		if !GenerationID(id) {
			continue
		}
		item := InventoryEntry{Generation: id}
		_, key, m, e := Load(root, id, uid)
		clear(key)
		if e != nil {
			item.Error = e.Error()
		} else {
			item.Metadata = &m
		}
		out = append(out, item)
	}
	return out, nil
}
