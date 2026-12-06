package deployment

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// SSHCredentialKey is a Controller-local independently protected random
// 32-byte key. Neither the key nor recoverable cleartext belongs in the
// Controller database or ordinary recovery archive. The operator must
// retain the selected key separately when moving/restoring the database.
type SSHCredentialKey struct{ aead cipher.AEAD }

func (SSHCredentialKey) String() string   { return "[protected SSH credential key]" }
func (SSHCredentialKey) GoString() string { return "[protected SSH credential key]" }

func LoadSSHCredentialKey(file string) (SSHCredentialKey, error) {
	var key SSHCredentialKey
	fail := func() error {
		return sshFailure("credential_key", "configuration", "select a protected regular 32-byte SSH credential key file")
	}
	if !filepath.IsAbs(file) {
		return key, fail()
	}
	f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return key, diagnostic.Wrap("deployment.ssh.credential_key_open", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return key, diagnostic.Wrap("deployment.ssh.credential_key_stat", err)
	}
	native, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || native.Nlink != 1 ||
		(native.Uid != uint32(os.Geteuid()) && native.Uid != 0) || st.Size() != 32 {
		return key, fail()
	}
	var raw [32]byte
	defer clear(raw[:])
	if _, err = io.ReadFull(f, raw[:]); err != nil {
		return key, fail()
	}
	var extra [1]byte
	if _, err = f.Read(extra[:]); !errors.Is(err, io.EOF) {
		return key, fail()
	}
	block, err := aes.NewCipher(raw[:])
	if err != nil {
		return key, fail()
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
