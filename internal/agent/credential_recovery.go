package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// StageClientCredential uses the stopped journal's actual writer, without
// a remote session or a usable old leaf. The owner separately admits this
// exact digest on the Controller. No key is included in that document.
func StageClientCredential(ctx context.Context, journal, node, epoch string, base, next tls.Certificate, previous, supersede string) (protocol.CredentialRecovery, error) {
	var out protocol.CredentialRecovery
	if !protocol.ValidDigest(previous) || len(next.Certificate) == 0 ||
		(supersede != "" && !protocol.ValidDigest(supersede)) {
		return out, errCredential
	}
	lock, err := lockOwnedSQLite(journal, "journal")
	if err != nil {
		return out, offlineLockFailure("credential.stage.lock", err)
	}
	defer lock.Close()
	db, err := openExistingOfflineJournal(journal)
	if err != nil {
		return out, err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	_, writer, err := validateSelectedOfflineJournal(ctx, tx, node, epoch)
	if err != nil {
		return out, err
	}
	c, _, err := loadCredential(journal, node, epoch, base)
	if err != nil {
		return out, err
	}
	key, err := x509.MarshalPKCS8PrivateKey(next.PrivateKey)
	if err != nil {
		return out, errCredential
	}
	material := &clientMaterial{Chain: next.Certificate, Key: key}
	pair, err := material.pair()
	if err != nil {
		return out, err
	}
	if now := time.Now(); now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter) {
		return out, errors.New("selected client certificate outside its validity interval")
	}
	out.CredentialRevision = c.revision(writer.Generation)
	// The Controller may have committed a proof before a local state loss.
	// Its independently selected digest is authoritative for manual recovery.
	out.Previous = previous
	out.Next = protocol.Digest(pair.Leaf.Raw)
	out.Supersede = supersede
	if out.Next == previous {
		return out, errCredential
	}
	if c.Pending != nil && len(c.Pending.Chain) > 0 {
		digest := protocol.Digest(c.Pending.Chain[0])
		if digest != out.Next && digest != supersede && digest != previous {
			return out, errors.New("reconcile the existing pending credential before selecting a replacement")
		}
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	c.Pending = material
	c.Request = &protocol.CredentialRequest{CredentialRevision: out.CredentialRevision}
	return out, c.save()
}
