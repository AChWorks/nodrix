package recovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"reflect"

	"filippo.io/age"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// EncryptedArchiveEvidence binds a successful local export to the source
// manifest and the actual ciphertext written. Source metadata is private;
// only the ciphertext size/digest should travel with remote delivery state.
// A digest is not sender authentication unless independently trusted.
type EncryptedArchiveEvidence struct {
	Source Manifest `json:"-"`
	Bytes  uint64   `json:"bytes"`
	SHA256 string   `json:"sha256"`
}

// EncryptArchive verifies a trusted, stable local archive and encrypts its
// exact raw ZIP bytes in the interoperable age v1 file format. Recipients
// are selected by the trusted caller, never from archive data. An optional
// expected manifest binds the export to an independently accepted source.
// The backup remains untouched; no extra plaintext copy is created.
//
// Verification and encryption use one opened regular file. The caller must
// prevent in-place modification during use; size/mtime checks detect ordinary
// changes but are not a hostile-writer snapshot or source authentication.
// No archive path is reopened and no keys or delivery destination are
// persisted. A post-publication error may return the published evidence.
func EncryptArchive(ctx context.Context, archive, destination string, expected *Manifest, recipients ...age.Recipient) (EncryptedArchiveEvidence, error) {
	if len(recipients) == 0 {
		return EncryptedArchiveEvidence{}, invalid("encrypt_recipients", "at least one independently selected recipient required")
	}
	var result EncryptedArchiveEvidence
	published, err := publishRecoveryFile(ctx, destination, func(out *os.File) error {
		source, info, err := openRecoveryFile(ctx, archive)
		if err != nil {
			return err
		}
		defer source.Close()
		manifest, _, err := verifyOpenedArchive(ctx, source, info.Size(), nil)
		if err != nil {
			return err
		}
		if expected != nil && !reflect.DeepEqual(manifest, *expected) {
			return diagnostic.Known("recovery.encrypt_source_changed", "conflict", errors.New("verified source differs from accepted manifest"))
		}
		hash := sha256.New()
		counted := &ctxWriter{ctx: ctx, w: io.MultiWriter(out, hash)}
		encrypted, err := age.Encrypt(counted, recipients...)
		if err != nil {
			return envelopeFailure("encrypt_header", "cannot encrypt to selected recipients or write encrypted header", err)
		}
		// ReaderAt-based verification does not advance the opened file.
		// Read the entire raw artifact through the same descriptor.
		n, err := io.Copy(encrypted, &contextReader{ctx: ctx, reader: source})
		if err != nil {
			return envelopeFailure("encrypt_stream", "cannot read or encrypt complete archive", err)
		}
		after, err := source.Stat()
		if err != nil {
			return diagnostic.Wrap("recovery.encrypt_stat_source", err)
		}
		if n != info.Size() || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
			return diagnostic.Known("recovery.encrypt_source_changed", "conflict", errors.New("source archive changed during export"))
		}
		if err := encrypted.Close(); err != nil {
			return envelopeFailure("encrypt_finalize", "cannot finalize encrypted archive", err)
		}
		// Use the format library's own parser to ensure the generated
		// header is readable, including upstream format bounds. Do not
		// impose a separate recipient or artifact-size policy.
		if _, err := age.ExtractHeader(&contextReader{ctx: ctx, reader: io.NewSectionReader(out, 0, int64(counted.n))}); err != nil {
			return envelopeFailure("encrypt_verify_header", "generated encrypted header is not readable", err)
		}
		result = EncryptedArchiveEvidence{Source: manifest, Bytes: counted.n, SHA256: hex.EncodeToString(hash.Sum(nil))}
		return nil
	})
	if !published {
		return EncryptedArchiveEvidence{}, err
	}
	return result, err
}

// DecryptArchive authenticates the entire age stream through EOF into an
// unpublished private file, then verifies the exact decrypted ZIP from
// that same descriptor before publication. The caller independently chooses
// local output and identities; optionally compare a trusted ciphertext
// SHA-256 (e.g. the recorded export digest). No identity, plaintext or raw
// library error is put in a report. No DB, remote endpoint or service is
// accessed; the verified file is usable by the existing offline recovery
// functions. As with local bundles, a crash may retain private scratch;
// ordinary failures remove it, and existing destinations are not replaced.
//
// Anyone with a recipient public key can create an age ciphertext for it.
// Successful decryption authenticates ciphertext integrity, not the
// sender's identity, source provenance or authority to restore.
func DecryptArchive(ctx context.Context, archive, destination, expectedSHA256 string, identities ...age.Identity) (Manifest, error) {
	if len(identities) == 0 || (expectedSHA256 != "" && !protocol.ValidDigest(expectedSHA256)) {
		return Manifest{}, invalid("decrypt_input", "independent identities and a valid optional ciphertext digest required")
	}
	var result Manifest
	published, err := publishRecoveryFile(ctx, destination, func(out *os.File) error {
		source, info, err := openRecoveryFile(ctx, archive)
		if err != nil {
			return err
		}
		defer source.Close()
		hash := sha256.New()
		counted := &ctxWriter{ctx: ctx, w: hash}
		// Count/digest exactly the bytes consumed by the authenticated
		// stream, including its header and final chunk.
		ciphertext := io.TeeReader(&contextReader{ctx: ctx, reader: source}, counted)
		plain, err := age.Decrypt(ciphertext, identities...)
		if err != nil {
			var noMatch *age.NoIdentityMatchError
			if errors.As(err, &noMatch) {
				return diagnostic.WithDetail("recovery.decrypt_header", "encryption_identity", "none of the supplied identities can decrypt the archive", err)
			}
			return envelopeFailure("decrypt_header", "cannot authenticate encrypted archive header", err)
		}
		// A successful EOF (not merely a valid header or first chunk)
		// authenticates the full stream and its terminal chunk.
		n, err := io.Copy(&ctxWriter{ctx: ctx, w: out}, plain)
		if err != nil {
			return envelopeFailure("decrypt_stream", "cannot authenticate or write complete decrypted archive", err)
		}
		after, err := source.Stat()
		if err != nil {
			return diagnostic.Wrap("recovery.decrypt_stat_source", err)
		}
		if counted.n != uint64(info.Size()) || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
			return diagnostic.Known("recovery.decrypt_source_changed", "conflict", errors.New("encrypted archive changed during recovery"))
		}
		if expectedSHA256 != "" && hex.EncodeToString(hash.Sum(nil)) != expectedSHA256 {
			return diagnostic.Known("recovery.decrypt_digest", "conflict", errors.New("ciphertext digest differs from independently accepted export"))
		}
		result, _, err = verifyOpenedArchive(ctx, out, n, nil)
		return err
	})
	if !published {
		return Manifest{}, err
	}
	return result, err
}

// Preserve cancellation, system/I/O and other recognized diagnostics.
// Unclassified library errors still get a safe actionable stage/message;
// their typed cause remains available to protected local diagnostics.
func envelopeFailure(stage, detail string, err error) error {
	if diagnostic.Describe(err).Class != "internal_error" {
		return diagnostic.Wrap("recovery."+stage, err)
	}
	return diagnostic.WithDetail("recovery."+stage, "encrypted_archive", detail, err)
}
