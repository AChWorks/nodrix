package agent

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Keep private keys out of the SQLite journal, its recovery exports and
// the Controller. The journal's exclusive lock owns these replacements.
// Never rewrite the originally selected enrollment files.
type clientMaterial struct {
	Key   []byte   `json:"key_pkcs8"`
	Chain [][]byte `json:"chain_der,omitempty"`
}

type clientCredential struct {
	Node    string                      `json:"node"`
	Epoch   string                      `json:"epoch"`
	Base    string                      `json:"base_sha256"`
	Active  *clientMaterial             `json:"active,omitempty"`
	Pending *clientMaterial             `json:"pending,omitempty"`
	Request *protocol.CredentialRequest `json:"request,omitempty"`
	path    string
	dirty   bool
	leaf    *x509.Certificate
}

var errCredential = errors.New("Agent credential does not match the selected identity or key; reconcile protected credential state")

func (m *clientMaterial) pair() (tls.Certificate, error) {
	if len(m.Chain) == 0 {
		return tls.Certificate{}, errCredential
	}
	for _, der := range m.Chain[1:] {
		if _, err := x509.ParseCertificate(der); err != nil {
			return tls.Certificate{}, errCredential
		}
	}
	leaf, err := x509.ParseCertificate(m.Chain[0])
	if err != nil || leaf.IsCA {
		return tls.Certificate{}, errCredential
	}
	signer, err := m.signer(leaf.RawSubjectPublicKeyInfo)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: m.Chain, PrivateKey: signer, Leaf: leaf}, nil
}

func loadCredential(journal, node, epoch string, base tls.Certificate) (*clientCredential, tls.Certificate, error) {
	if len(base.Certificate) == 0 {
		return nil, base, errCredential
	}
	digest := protocol.Digest(base.Certificate[0])
	leaf, err := x509.ParseCertificate(base.Certificate[0])
	if err != nil {
		return nil, base, errCredential
	}
	c := &clientCredential{Node: node, Epoch: epoch, Base: digest, path: journal + ".credential-" + digest + ".json", leaf: leaf}
	stat, err := os.Lstat(c.path)
	if errors.Is(err, os.ErrNotExist) {
		return c, base, nil
	}
	if err != nil {
		return nil, base, err
	}
	owner, ok := stat.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || owner.Nlink != 1 || !stat.Mode().IsRegular() || stat.Mode().Perm()&0077 != 0 {
		return nil, base, errCredential
	}
	raw, err := os.ReadFile(c.path)
	if err != nil {
		return nil, base, err
	}
	defer clear(raw)
	var state clientCredential
	if json.Unmarshal(raw, &state) != nil || state.Node != node || state.Epoch != epoch || state.Base != digest ||
		(state.Active == nil && state.Pending == nil) || (state.Pending == nil) != (state.Request == nil) {
		return nil, base, errCredential
	}
	state.path, state.leaf = c.path, c.leaf
	if state.Active != nil {
		base, err = state.Active.pair()
		if err != nil {
			return nil, base, err
		}
		state.leaf = base.Leaf
	}
	if p := state.Request; p != nil {
		state.dirty = true
		if !state.matches(p.WriterGeneration) {
			return nil, base, errCredential
		}
		if len(p.CSR) > 0 {
			csr, err := x509.ParseCertificateRequest(p.CSR)
			if err != nil || csr.CheckSignature() != nil || csr.Subject.CommonName != node {
				return nil, base, errCredential
			}
			if _, err := state.Pending.signer(csr.RawSubjectPublicKeyInfo); err != nil {
				return nil, base, err
			}
		}
		if len(state.Pending.Chain) > 0 {
			if _, err = state.Pending.pair(); err != nil {
				return nil, base, err
			}
		} else if len(p.CSR) == 0 {
			return nil, base, errCredential
		}
	}
	return &state, base, nil
}

func (c *clientCredential) revision(writer string) protocol.CredentialRevision {
	return protocol.CredentialRevision{Version: protocol.Version, Node: c.Node, Epoch: c.Epoch, WriterGeneration: writer, Previous: protocol.Digest(c.leaf.Raw)}
}

// Publish complete versions only. A failed fsync after rename leaves an
// ambiguous result; retry with identical bytes before any network effect.
func (c *clientCredential) save() error {
	dir := filepath.Dir(c.path)
	f, err := os.CreateTemp(dir, ".agent-credential-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(c); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), c.path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (c *clientCredential) prepare(writer string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: c.Node}}, key)
	if err != nil {
		return err
	}
	c.Pending = &clientMaterial{Key: raw}
	c.Request = &protocol.CredentialRequest{CredentialRevision: c.revision(writer), CSR: csr}
	return nil
}

// EffectiveClientChain selects only the active public chain for an
// explicit recovered-writer trust review. Registration always uses base.
func EffectiveClientChain(journal, node, epoch string, base tls.Certificate) ([][]byte, error) {
	_, pair, err := loadCredential(journal, node, epoch, base)
	if err != nil {
		return nil, err
	}
	for _, der := range pair.Certificate {
		if _, err := x509.ParseCertificate(der); err != nil {
			return nil, errCredential
		}
	}
	return pair.Certificate, nil
}

func (c *clientCredential) matches(writer string) bool {
	revision := c.revision(writer)
	if len(c.Request.CSR) == 0 && protocol.ValidDigest(c.Request.Previous) {
		revision.Previous = c.Request.Previous
	}
	return c.Request.CredentialRevision == revision
}

func (m *clientMaterial) signer(spki []byte) (crypto.Signer, error) {
	key, err := x509.ParsePKCS8PrivateKey(m.Key)
	signer, ok := key.(crypto.Signer)
	if err != nil || !ok {
		return nil, errCredential
	}
	public, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(public, spki) {
		return nil, errCredential
	}
	return signer, nil
}
