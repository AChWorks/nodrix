package controller

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

// SSHCredentialSelection is safe metadata only. A load needs the exact
// selected revision AND peer, so edits or replacement cannot silently
// redirect old credentials to another account/host.
type SSHCredentialSelection struct {
	ID       string             `json:"id"`
	Revision string             `json:"revision"`
	Peer     deployment.SSHPeer `json:"peer"`
}

func (v SSHCredentialSelection) valid() bool {
	return protocol.ValidID(v.ID) && diagnostic.ValidRequestID(v.Revision) && v.Peer.Validate() == nil
}
func (s *Store) sshBinding(v SSHCredentialSelection) []byte {
	// Fixed JSON structure, version and field order. No dependency on the
	// Controller writer key: a supported restore retains the epoch and
	// independently supplied encryption key, even with a new TLS writer.
	raw, _ := json.Marshal(struct {
		Format    string
		Epoch     string
		Selection SSHCredentialSelection
	}{"nodrix-ssh-bootstrap-credential-v1", s.epoch, v})
	return raw
}

func (s *Store) sshCredentialTransaction(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return diagnostic.Wrap("ssh_credentials.begin", err)
	}
	defer tx.Rollback(ctx)
	var active bool
	if err = tx.QueryRow(ctx, "SELECT writer_generation=$1 FROM controller_identity WHERE singleton FOR SHARE", s.writerGeneration).Scan(&active); err != nil {
		return diagnostic.Wrap("ssh_credentials.writer", err)
	}
	if !active {
		return diagnostic.Known("ssh_credentials.writer", "denied", ErrDenied)
	}
	if err = fn(tx); err != nil {
		return err
	}
	return diagnostic.Wrap("ssh_credentials.commit", tx.Commit(ctx))
}

func credentialConflict() error {
	return diagnostic.Known("ssh_credentials.selection", "conflict", ErrConflict)
}

// SaveSSHCredential uses an exact expected revision (empty for create).
// No plaintext enters SQL parameters. Commit ambiguity can be reconciled
// by inspecting the returned generated selection; do not blindly retry.
func (s *Store) SaveSSHCredential(ctx context.Context, key deployment.SSHCredentialKey, id, expectedRevision string, peer deployment.SSHPeer, auth deployment.SSHAuthentication) (SSHCredentialSelection, error) {
	out := SSHCredentialSelection{ID: id, Revision: diagnostic.NewRequestID(), Peer: peer}
	if !out.valid() || expectedRevision != "" && !diagnostic.ValidRequestID(expectedRevision) {
		return SSHCredentialSelection{}, diagnostic.Known("ssh_credentials.save", "validation", errors.New("select valid credential identity, peer and expected revision"))
	}
	sealed, err := key.Seal(s.sshBinding(out), auth)
	if err != nil {
		return SSHCredentialSelection{}, err
	}
	err = s.sshCredentialTransaction(ctx, func(tx pgx.Tx) error {
		var changed int64
		if expectedRevision == "" {
			tag, e := tx.Exec(ctx, `INSERT INTO ssh_bootstrap_credentials(id,revision,address,account,host_key_sha256,sealed)
VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, out.ID, out.Revision, peer.Address, peer.User, peer.HostKeySHA256, sealed)
			if e != nil {
				return diagnostic.Wrap("ssh_credentials.insert", e)
			}
			changed = tag.RowsAffected()
		} else {
			tag, e := tx.Exec(ctx, `UPDATE ssh_bootstrap_credentials SET revision=$2,address=$3,account=$4,host_key_sha256=$5,sealed=$6
WHERE id=$1 AND revision=$7`, out.ID, out.Revision, peer.Address, peer.User, peer.HostKeySHA256, sealed, expectedRevision)
			if e != nil {
				return diagnostic.Wrap("ssh_credentials.replace", e)
			}
			changed = tag.RowsAffected()
		}
		if changed != 1 {
			return credentialConflict()
		}
		return nil
	})
	return out, err
}

func readSSHCredential(ctx context.Context, tx pgx.Tx, id string) (SSHCredentialSelection, []byte, error) {
	out := SSHCredentialSelection{ID: id}
	var sealed []byte
	err := tx.QueryRow(ctx, `SELECT revision,address,account,host_key_sha256,sealed FROM ssh_bootstrap_credentials WHERE id=$1`, id).
		Scan(&out.Revision, &out.Peer.Address, &out.Peer.User, &out.Peer.HostKeySHA256, &sealed)
	if err != nil {
		return SSHCredentialSelection{}, nil, diagnostic.Wrap("ssh_credentials.read", err)
	}
	if !out.valid() {
		return SSHCredentialSelection{}, nil, diagnostic.Known("ssh_credentials.read", "integrity", errors.New("invalid saved credential metadata"))
	}
	return out, sealed, nil
}

func (s *Store) InspectSSHCredential(ctx context.Context, id string) (out SSHCredentialSelection, err error) {
	if !protocol.ValidID(id) {
		return out, credentialConflict()
	}
	err = s.sshCredentialTransaction(ctx, func(tx pgx.Tx) error {
		var e error
		out, _, e = readSSHCredential(ctx, tx, id)
		return e
	})
	return
}

// LoadSSHCredential admits a specific saved generation for an explicitly
// selected operation. The returned authentication is opaque and has no
// general serialization/readback surface. Deleting a saved record does
// not revoke SSH at the remote host or cancel an already admitted action.
func (s *Store) LoadSSHCredential(ctx context.Context, key deployment.SSHCredentialKey, selected SSHCredentialSelection) (deployment.SSHLogin, error) {
	var out deployment.SSHLogin
	if !selected.valid() {
		return out, credentialConflict()
	}
	err := s.sshCredentialTransaction(ctx, func(tx pgx.Tx) error {
		v, sealed, e := readSSHCredential(ctx, tx, selected.ID)
		if e != nil {
			return e
		}
		if v != selected {
			return credentialConflict()
		}
		a, e := key.Open(s.sshBinding(v), sealed)
		if e != nil {
			return e
		}
		out, e = deployment.NewSSHLogin(v.Peer, a)
		return e
	})
	if err != nil {
		return deployment.SSHLogin{}, err
	}
	return out, nil
}

func (s *Store) DeleteSSHCredential(ctx context.Context, selected SSHCredentialSelection) error {
	if !selected.valid() {
		return credentialConflict()
	}
	return s.sshCredentialTransaction(ctx, func(tx pgx.Tx) error {
		p := selected.Peer
		tag, e := tx.Exec(ctx, `DELETE FROM ssh_bootstrap_credentials WHERE id=$1 AND revision=$2 AND address=$3 AND account=$4 AND host_key_sha256=$5`, selected.ID, selected.Revision, p.Address, p.User, p.HostKeySHA256)
		if e != nil {
			return diagnostic.Wrap("ssh_credentials.delete", e)
		}
		if tag.RowsAffected() != 1 {
			return credentialConflict()
		}
		return nil
	})
}

// sshRecoveryReferences is evaluated inside the exact exported backup
// snapshot, so records and their external key requirement cannot race.
// Pre-SSH databases have no table and remain valid backup sources.
func sshRecoveryReferences(ctx context.Context, tx pgx.Tx, refs []recovery.ExternalReference) ([]recovery.ExternalReference, error) {
	var exists, used bool
	if err := tx.QueryRow(ctx, "SELECT to_regclass('public.ssh_bootstrap_credentials') IS NOT NULL").Scan(&exists); err != nil {
		return nil, diagnostic.Wrap("recovery.ssh_credentials.inventory", err)
	}
	if !exists {
		return refs, nil
	}
	if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM public.ssh_bootstrap_credentials)").Scan(&used); err != nil {
		return nil, diagnostic.Wrap("recovery.ssh_credentials.inventory", err)
	}
	if !used {
		return refs, nil
	}
	for _, ref := range refs {
		if ref.Scope == recovery.ReferenceSSHCredentialKey {
			return refs, nil
		}
	}
	// No original path, digest, credential bytes or assumed provider.
	return append(slices.Clone(refs), recovery.ExternalReference{
		Scope: recovery.ReferenceSSHCredentialKey, Locator: "operator-retained SSH credential key",
	}), nil
}

// VerifySSHCredentialKey authenticates every credential in the selected
// current writer transaction without contacting any remote endpoint.
// A count of zero is absence of credential evidence, not proof of a key.
func (s *Store) VerifySSHCredentialKey(ctx context.Context, key deployment.SSHCredentialKey) (count int, err error) {
	err = s.sshCredentialTransaction(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id,revision,address,account,host_key_sha256,sealed FROM ssh_bootstrap_credentials ORDER BY id")
		if err != nil {
			return diagnostic.Wrap("ssh_credentials.verify", err)
		}
		defer rows.Close()
		for rows.Next() {
			var v SSHCredentialSelection
			var sealed []byte
			if err := rows.Scan(&v.ID, &v.Revision, &v.Peer.Address, &v.Peer.User, &v.Peer.HostKeySHA256, &sealed); err != nil {
				return diagnostic.Wrap("ssh_credentials.verify", err)
			}
			if !v.valid() {
				return diagnostic.Known("ssh_credentials.verify", "integrity", errors.New("invalid saved credential metadata"))
			}
			if _, err := key.Open(s.sshBinding(v), sealed); err != nil {
				return err
			}
			count++
		}
		return diagnostic.Wrap("ssh_credentials.verify", rows.Err())
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

// RecoverSSHCredentialKey reuses the verified external-material recovery
// receipt. The independently restored Store is the credential authority;
// archive locators are never interpreted as source or destination paths.
func (s *Store) RecoverSSHCredentialKey(ctx context.Context, staged string, expected recovery.Manifest, index int, destination string) (file string, count int, err error) {
	if expected.Snapshot.Epoch != s.epoch {
		return "", 0, credentialConflict()
	}
	f, err := recovery.OpenRecoveredExternalMaterialForScope(ctx, staged, expected, index, recovery.ReferenceSSHCredentialKey)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	file, err = deployment.RecoverSSHCredentialKey(ctx, destination, f, func(key deployment.SSHCredentialKey) error {
		var e error
		count, e = s.VerifySSHCredentialKey(ctx, key)
		return e
	})
	return file, count, err
}

// ResolveSSHBootstrapLogin resolves one explicit operation-only or saved
// selection. A saved record is still exact-bound to its own peer and
// generation. Authentication is never returned as recoverable material.
func (s *Store) ResolveSSHBootstrapLogin(ctx context.Context, key deployment.SSHCredentialKey, peer deployment.SSHPeer, saved *SSHCredentialSelection, supplied *deployment.SSHAuthentication) (deployment.SSHLogin, error) {
	if (saved == nil) == (supplied == nil) {
		return deployment.SSHLogin{}, diagnostic.Known("ssh_credentials.selection", "validation", errors.New("select either a saved or operation-only SSH credential"))
	}
	if saved != nil {
		if saved.Peer != peer {
			return deployment.SSHLogin{}, credentialConflict()
		}
		return s.LoadSSHCredential(ctx, key, *saved)
	}
	return deployment.NewSSHLogin(peer, *supplied)
}

// SSHBootstrapLoginSelection is an internal invocation-owned selection.
// The supplied authentication is opaque, not a serialized request field.
type SSHBootstrapLoginSelection struct {
	Peer     deployment.SSHPeer
	Saved    *SSHCredentialSelection
	Supplied *deployment.SSHAuthentication
}

type SSHBootstrapAccessSelection struct {
	Target SSHBootstrapLoginSelection
	Jump   *SSHBootstrapLoginSelection
}

// ResolveSSHBootstrapAccess resolves independently selected target and
// optional jump logins before any SSH connection. Neither can substitute
// the other's credential or pin. Resolve afresh for each explicit action
// that uses saved credentials; no persistent session or new authority.
func (s *Store) ResolveSSHBootstrapAccess(ctx context.Context, key deployment.SSHCredentialKey, selected SSHBootstrapAccessSelection) (deployment.SSHAccess, error) {
	resolve := func(v SSHBootstrapLoginSelection) (deployment.SSHLogin, error) {
		return s.ResolveSSHBootstrapLogin(ctx, key, v.Peer, v.Saved, v.Supplied)
	}
	target, err := resolve(selected.Target)
	if err != nil {
		return deployment.SSHAccess{}, err
	}
	out := deployment.SSHAccess{Target: target}
	if selected.Jump != nil {
		jump, err := resolve(*selected.Jump)
		if err != nil {
			return deployment.SSHAccess{}, err
		}
		out.Jump = &jump
	}
	return out, nil
}

// ListSSHCredentialsForPeer exposes only the metadata of reusable
// credentials bound to this independently selected peer.
func (s *Store) ListSSHCredentialsForPeer(ctx context.Context, peer deployment.SSHPeer) ([]SSHCredentialSelection, error) {
	if err := peer.Validate(); err != nil {
		return nil, err
	}
	var out []SSHCredentialSelection
	err := s.sshCredentialTransaction(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id,revision FROM ssh_bootstrap_credentials WHERE address=$1 AND account=$2 AND host_key_sha256=$3 ORDER BY id", peer.Address, peer.User, peer.HostKeySHA256)
		if err != nil {
			return diagnostic.Wrap("ssh_credentials.list", err)
		}
		defer rows.Close()
		for rows.Next() {
			v := SSHCredentialSelection{Peer: peer}
			if err = rows.Scan(&v.ID, &v.Revision); err != nil {
				return diagnostic.Wrap("ssh_credentials.list", err)
			}
			if !v.valid() {
				return diagnostic.Known("ssh_credentials.list", "integrity", errors.New("invalid saved credential metadata"))
			}
			out = append(out, v)
		}
		return diagnostic.Wrap("ssh_credentials.list", rows.Err())
	})
	return out, err
}
