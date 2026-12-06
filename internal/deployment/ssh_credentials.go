package deployment

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
)

// SSHCredentialKey is a Controller-local independently protected random
// 32-byte key. Neither the key nor recoverable cleartext belongs in the
// Controller database or ordinary recovery archive. The operator must
// retain the selected key separately when moving/restoring the database.
type SSHCredentialKey struct{ aead cipher.AEAD }

func (SSHCredentialKey) String() string   { return "[protected SSH credential key]" }
func (SSHCredentialKey) GoString() string { return "[protected SSH credential key]" }

const SSHCredentialKeyMember = "credential.key"

// ProvisionSSHCredentialKey explicitly creates a new key in a new private
// directory; opening or recovering a database never generates a replacement.
func ProvisionSSHCredentialKey(ctx context.Context, directory string) (string, error) {
	var raw [32]byte
	defer clear(raw[:])
	if _, err := rand.Read(raw[:]); err != nil {
		return "", diagnostic.Wrap("deployment.ssh.credential_key_random", err)
	}
	return publishSSHCredentialKey(ctx, directory, &raw)
}

// RecoverSSHCredentialKey consumes an already selected protected descriptor.
// Verify must authenticate the key against the restored credential records
// before any destination publication. No key or cleartext is returned.
func RecoverSSHCredentialKey(ctx context.Context, directory string, source *os.File, verify func(SSHCredentialKey) error) (string, error) {
	if source == nil || verify == nil {
		return "", sshFailure("credential_key_recover", "configuration", "select recovered key material and credential verification")
	}
	var raw [32]byte
	defer clear(raw[:])
	if err := readSSHCredentialKey(source, &raw); err != nil {
		return "", err
	}
	key, err := sshCredentialCipher(&raw)
	if err != nil {
		return "", err
	}
	if err := verify(key); err != nil {
		return "", err
	}
	return publishSSHCredentialKey(ctx, directory, &raw)
}

func publishSSHCredentialKey(ctx context.Context, directory string, raw *[32]byte) (string, error) {
	if !filepath.IsAbs(directory) {
		return "", sshFailure("credential_key", "configuration", "select an absolute new protected key directory")
	}
	published, err := privatefs.Publish(ctx, directory, "deployment.ssh.credential_key", ".nodrix-ssh-key-", func(root *os.Root, _ string) error {
		return privatefs.WriteFile(root, SSHCredentialKeyMember, 0600, func(w io.Writer) error {
			n, e := w.Write(raw[:])
			if e == nil && n != len(raw) {
				e = io.ErrShortWrite
			}
			return e
		})
	})
	if !published {
		return "", err
	}
	// On uncertain directory durability, retain the exact location for
	// readback. Never regenerate or replace an existing key.
	return filepath.Join(directory, SSHCredentialKeyMember), err
}

func LoadSSHCredentialKey(file string) (SSHCredentialKey, error) {
	if !filepath.IsAbs(file) {
		return SSHCredentialKey{}, invalidSSHCredentialKey()
	}
	f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return SSHCredentialKey{}, diagnostic.Wrap("deployment.ssh.credential_key_open", err)
	}
	defer f.Close()
	var raw [32]byte
	defer clear(raw[:])
	if err := readSSHCredentialKey(f, &raw); err != nil {
		return SSHCredentialKey{}, err
	}
	return sshCredentialCipher(&raw)
}

func invalidSSHCredentialKey() error {
	return sshFailure("credential_key", "configuration", "select a protected regular 32-byte SSH credential key file")
}

func readSSHCredentialKey(f *os.File, raw *[32]byte) error {
	st, err := f.Stat()
	if err != nil {
		return diagnostic.Wrap("deployment.ssh.credential_key_stat", err)
	}
	native, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || native.Nlink != 1 ||
		(native.Uid != uint32(os.Geteuid()) && native.Uid != 0) || st.Size() != 32 {
		return invalidSSHCredentialKey()
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return invalidSSHCredentialKey()
	}
	if _, err = io.ReadFull(f, raw[:]); err != nil {
		return invalidSSHCredentialKey()
	}
	var extra [1]byte
	if _, err = f.Read(extra[:]); !errors.Is(err, io.EOF) {
		return invalidSSHCredentialKey()
	}
	return nil
}

func sshCredentialCipher(raw *[32]byte) (SSHCredentialKey, error) {
	var key SSHCredentialKey
	block, err := aes.NewCipher(raw[:])
	if err != nil {
		return key, invalidSSHCredentialKey()
	}
	key.aead, err = cipher.NewGCMWithRandomNonce(block)
	return key, diagnostic.Wrap("deployment.ssh.credential_key_cipher", err)
}

// Binding is canonical caller-provided associated data (record identity,
// generation, peer and database epoch). AEAD rejects swapped or changed
// metadata, wrong keys and tampering. Ciphertext format 1 uses AES-256-GCM
// with the random nonce included in the sealed bytes.
func (k SSHCredentialKey) Seal(binding []byte, a SSHAuthentication) ([]byte, error) {
	if k.aead == nil || len(binding) == 0 {
		return nil, sshFailure("credential_seal", "configuration", "selected credential key and binding required")
	}
	if _, err := a.method(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(a.material)
	if err != nil {
		return nil, diagnostic.Wrap("deployment.ssh.credential_encode", err)
	}
	defer clear(raw)
	return k.aead.Seal([]byte{1}, nil, raw, binding), nil
}
func (k SSHCredentialKey) Open(binding, ciphertext []byte) (SSHAuthentication, error) {
	var out SSHAuthentication
	bad := func() error {
		return sshFailure("credential_open", "integrity", "saved SSH credential could not be authenticated; check exact binding and selected recovery key")
	}
	if k.aead == nil || len(binding) == 0 || len(ciphertext) < 1+k.aead.Overhead() || ciphertext[0] != 1 {
		return out, bad()
	}
	raw, err := k.aead.Open(nil, nil, ciphertext[1:], binding)
	if err != nil {
		return out, bad()
	}
	defer clear(raw)
	var material sshAuthMaterial
	if err = json.Unmarshal(raw, &material); err != nil {
		return SSHAuthentication{}, bad()
	}
	out, err = newSSHAuthentication(material)
	if err != nil {
		return SSHAuthentication{}, bad()
	}
	return out, nil
}
