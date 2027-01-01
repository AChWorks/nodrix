package controller

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/alexedwards/argon2id"
	"github.com/jackc/pgx/v5"
)

// These are application-level inputs to the trusted human administration
// boundary, not remotely exported machine operations. No password hash
// or bearer digest belongs to returned account metadata.
type HumanAccount struct {
	ID         string        `json:"id"`
	Revision   string        `json:"revision"`
	Grants     []AccessGrant `json:"grants"`
	Enabled    bool          `json:"enabled"`
	APIEnabled bool          `json:"api_enabled"`
	MCPEnabled bool          `json:"mcp_enabled"`
	UpdatedAt  time.Time     `json:"updated_at"`
	UpdatedBy  string        `json:"updated_by"`
}

// Allows presents a current account snapshot's scope; effects must still
// use the authenticated operation adapter and its transaction revalidation.
func (a HumanAccount) Allows(operation, node, resource, action string) bool {
	return (accessPrincipal{Grants: a.Grants}).allows(operation, node, resource, action)
}

type HumanAccountChange struct {
	HumanAccount
	ExpectedRevision string `json:"expected_revision,omitempty"`
	PasswordHash     string `json:"-"`
}
type humanAccountRecord struct {
	HumanAccount
	password, changeDigest                                                string
	authorityGeneration, passwordGeneration, apiGeneration, mcpGeneration int64
}

const humanAccountColumns = "id,revision,grants,enabled,api_enabled,mcp_enabled,updated_at,updated_by,password_hash,change_sha256,authority_generation,password_generation,api_generation,mcp_generation"

func scanHumanAccount(row pgx.Row) (v humanAccountRecord, err error) {
	err = row.Scan(&v.ID, &v.Revision, &v.Grants, &v.Enabled, &v.APIEnabled, &v.MCPEnabled, &v.UpdatedAt, &v.UpdatedBy, &v.password, &v.changeDigest, &v.authorityGeneration, &v.passwordGeneration, &v.apiGeneration, &v.mcpGeneration)
	if err != nil {
		return v, err
	}
	if !protocol.ValidID(v.ID) || !diagnostic.ValidRequestID(v.Revision) || !protocol.ValidDigest(v.changeDigest) || v.password == "" || v.Grants == nil || v.authorityGeneration <= 0 || v.passwordGeneration <= 0 || v.apiGeneration <= 0 || v.mcpGeneration <= 0 {
		return v, diagnostic.Known("human.read", "integrity", errors.New("invalid retained human account"))
	}
	for _, g := range v.Grants {
		if !g.valid() {
			return v, diagnostic.Known("human.grants", "integrity", errors.New("invalid retained human grant"))
		}
	}
	return v, nil
}
func (s *Store) humanAccount(ctx context.Context, q rowReader, id string, lock bool) (humanAccountRecord, error) {
	sql := "SELECT " + humanAccountColumns + " FROM human_accounts WHERE id=$1"
	if lock {
		sql += " FOR SHARE"
	}
	return scanHumanAccount(q.QueryRow(ctx, sql, id))
}
func (s *Store) ReadHumanAccount(ctx context.Context, id string) (HumanAccount, error) {
	if !protocol.ValidID(id) {
		return HumanAccount{}, accessInvalid()
	}
	v, e := s.humanAccount(ctx, s.db, id, false)
	return v.HumanAccount, diagnostic.Wrap("human.read", e)
}
func (s *Store) humanWriter(ctx context.Context, q rowReader, lock bool) error {
	sql := "SELECT writer_generation=$1 FROM controller_identity WHERE singleton"
	if lock {
		sql += " FOR SHARE"
	}
	var active bool
	if err := q.QueryRow(ctx, sql, s.writerGeneration).Scan(&active); err != nil {
		return diagnostic.Wrap("human.writer", err)
	}
	if !active {
		return accessDenied()
	}
	return nil
}
func (s *Store) humanTransaction(ctx context.Context, id string, fn func(pgx.Tx) error) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return diagnostic.Wrap("human.begin", err)
	}
	defer tx.Rollback(ctx)
	if err = s.humanWriter(ctx, tx, true); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "nodrix:human:"+id); err != nil {
		return diagnostic.Wrap("human.lock", err)
	}
	if err = requireDurableCommit(ctx, tx); err != nil {
		return err
	}
	if err = fn(tx); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return diagnostic.Wrap("human.commit", err)
	}
	return nil
}

// ValidateHumanAccountChange is used both by private local preparation
// and by the authoritative account admission path.
func ValidateHumanAccountChange(v HumanAccountChange) error {
	if !accessRevision(v.ID, v.ExpectedRevision, v.Revision) || v.Grants == nil || v.ExpectedRevision == "" && v.PasswordHash == "" {
		return accessInvalid()
	}
	for _, g := range v.Grants {
		if !g.valid() {
			return accessInvalid()
		}
	}
	if v.PasswordHash != "" {
		if _, _, _, e := argon2id.DecodeHash(v.PasswordHash); e != nil {
			return diagnostic.Known("human.password", "validation", errors.New("invalid prepared password hash"))
		}
	}
	return nil
}

func (s *Store) SaveHumanAccount(ctx context.Context, v HumanAccountChange, actor string) (out HumanAccount, err error) {
	if actor == "" {
		return out, accessInvalid()
	}
	if err := ValidateHumanAccountChange(v); err != nil {
		return out, err
	}
	// Bind retries to intent, not to server-generated readback metadata.
	v.UpdatedAt = time.Time{}
	v.UpdatedBy = ""
	raw, e := json.Marshal(struct {
		Change                HumanAccountChange
		PasswordSHA256, Actor string
	}{v, protocol.Digest([]byte(v.PasswordHash)), actor})
	if e != nil {
		return out, e
	}
	fp := protocol.Digest(raw)
	err = s.humanTransaction(ctx, v.ID, func(tx pgx.Tx) error {
		old, e := s.humanAccount(ctx, tx, v.ID, false)
		if e != nil && !errors.Is(e, pgx.ErrNoRows) {
			return diagnostic.Wrap("human.read", e)
		}
		if e == nil && old.Revision == v.Revision {
			if old.changeDigest != fp {
				return accessConflict()
			}
			out = old.HumanAccount
			return nil
		}
		if errors.Is(e, pgx.ErrNoRows) {
			if v.ExpectedRevision != "" {
				return accessConflict()
			}
			_, e = tx.Exec(ctx, `INSERT INTO human_accounts(id,revision,grants,password_hash,enabled,api_enabled,mcp_enabled,updated_by,change_sha256) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, v.ID, v.Revision, v.Grants, v.PasswordHash, v.Enabled, v.APIEnabled, v.MCPEnabled, actor, fp)
		} else {
			if old.Revision != v.ExpectedRevision {
				return accessConflict()
			}
			password := v.PasswordHash
			if password == "" {
				password = old.password
			}
			_, e = tx.Exec(ctx, `UPDATE human_accounts SET revision=$2,grants=$3,password_hash=$4,enabled=$5,api_enabled=$6,mcp_enabled=$7,updated_by=$8,change_sha256=$9,updated_at=clock_timestamp() WHERE id=$1`, v.ID, v.Revision, v.Grants, password, v.Enabled, v.APIEnabled, v.MCPEnabled, actor, fp)
		}
		if e != nil {
			return diagnostic.Wrap("human.save", e)
		}
		saved, e := s.humanAccount(ctx, tx, v.ID, false)
		out = saved.HumanAccount
		return diagnostic.Wrap("human.readback", e)
	})
	return
}

// A linked credential uses the existing bearer table, digest uniqueness,
// revision and lifetime trigger. Account and transport binding are immutable.
type LinkedConnection struct {
	ID             string     `json:"id"`
	Account        string     `json:"account"`
	Channel        string     `json:"channel"`
	Revision       string     `json:"revision"`
	State          string     `json:"state"`
	EffectiveState string     `json:"effective_state"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	UpdatedAt      time.Time  `json:"updated_at"`
	UpdatedBy      string     `json:"updated_by"`
}
type LinkedConnectionChange struct {
	ID               string     `json:"id"`
	Account          string     `json:"account"`
	Channel          string     `json:"channel"`
	ExpectedRevision string     `json:"expected_revision,omitempty"`
	Revision         string     `json:"revision"`
	CredentialSHA256 string     `json:"credential_sha256,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	Revoke           bool       `json:"revoke,omitempty"`
}

func validLinkedChannel(v string) bool { return v == "api" || v == "mcp" }
func (s *Store) linkedRecord(ctx context.Context, q rowReader, id, account, channel string, lock bool) (accessRecord, error) {
	sql := "SELECT " + accessColumns + " FROM api_clients WHERE id=$2 AND human_account_id=$3 AND human_channel=$4"
	if lock {
		sql += " FOR SHARE"
	}
	return scanAccess(q.QueryRow(ctx, sql, s.writerGeneration, id, account, channel))
}
func linkedView(r accessRecord, a humanAccountRecord, channel string) LinkedConnection {
	effective := r.State
	if effective == "active" {
		if !a.Enabled {
			effective = "account_disabled"
		} else if _, e := a.binding(channel); e != nil {
			effective = "channel_disabled"
		}
	}
	return LinkedConnection{ID: r.ID, Account: a.ID, Channel: channel, Revision: r.Revision, State: r.State, EffectiveState: effective, ExpiresAt: r.ExpiresAt, UpdatedAt: r.UpdatedAt, UpdatedBy: r.UpdatedBy}
}
func (s *Store) ReadLinkedConnection(ctx context.Context, id, account, channel string) (LinkedConnection, error) {
	return s.readLinkedConnection(ctx, id, account, channel, nil)
}
func (s *Store) ReadOwnLinkedConnection(ctx context.Context, session HumanAccessSession, id, channel string) (LinkedConnection, error) {
	return s.readLinkedConnection(ctx, id, session.account, channel, &session)
}
func (s *Store) readLinkedConnection(ctx context.Context, id, account, channel string, session *HumanAccessSession) (LinkedConnection, error) {
	if !protocol.ValidID(id) || !protocol.ValidID(account) || !validLinkedChannel(channel) {
		return LinkedConnection{}, accessInvalid()
	}
	tx, _, e := beginBrowse(ctx, s)
	if e != nil {
		return LinkedConnection{}, e
	}
	defer tx.Rollback(ctx)
	var a humanAccountRecord
	if session != nil {
		a, e = s.readHumanSession(ctx, tx, *session)
	} else {
		a, e = s.humanAccount(ctx, tx, account, false)
	}
	if e != nil {
		return LinkedConnection{}, e
	}
	r, e := s.linkedRecord(ctx, tx, id, account, channel, false)
	return linkedView(r, a, channel), diagnostic.Wrap("human.connection.read", e)
}
func (s *Store) SaveLinkedConnection(ctx context.Context, v LinkedConnectionChange, actor string) (LinkedConnection, error) {
	return s.saveLinkedConnection(ctx, v, actor, nil)
}
func (s *Store) SaveOwnLinkedConnection(ctx context.Context, session HumanAccessSession, v LinkedConnectionChange) (LinkedConnection, error) {
	if session.account != v.Account {
		return LinkedConnection{}, accessDenied()
	}
	return s.saveLinkedConnection(ctx, v, "human:"+session.account, &session)
}
func normalizeLinkedConnectionChange(v LinkedConnectionChange) (LinkedConnectionChange, error) {
	if !accessRevision(v.ID, v.ExpectedRevision, v.Revision) || !protocol.ValidID(v.Account) || !validLinkedChannel(v.Channel) ||
		v.CredentialSHA256 != "" && !protocol.ValidDigest(v.CredentialSHA256) || v.ExpectedRevision == "" && (v.Revoke || v.CredentialSHA256 == "") || v.Revoke && v.CredentialSHA256 != "" {
		return v, accessInvalid()
	}
	if v.ExpiresAt != nil {
		t := v.ExpiresAt.UTC().Truncate(time.Microsecond)
		if t.IsZero() {
			return v, accessInvalid()
		}
		v.ExpiresAt = &t
	}
	return v, nil
}

// ValidateLinkedConnectionChange does not admit a connection; the Store
// still checks current account, ownership, revision and writer.
func ValidateLinkedConnectionChange(v LinkedConnectionChange) error {
	_, err := normalizeLinkedConnectionChange(v)
	return err
}

func (s *Store) saveLinkedConnection(ctx context.Context, v LinkedConnectionChange, actor string, session *HumanAccessSession) (out LinkedConnection, err error) {
	if actor == "" {
		return out, accessInvalid()
	}
	v, err = normalizeLinkedConnectionChange(v)
	if err != nil {
		return out, err
	}
	raw, e := json.Marshal(struct {
		Change LinkedConnectionChange
		Actor  string
	}{v, actor})
	if e != nil {
		return out, e
	}
	fp := protocol.Digest(raw)
	err = s.humanTransaction(ctx, v.Account, func(tx pgx.Tx) error {
		a, e := s.humanAccount(ctx, tx, v.Account, true)
		if e != nil {
			return diagnostic.Wrap("human.connection.account", e)
		}
		if session != nil && !session.matches(s, a) {
			return accessDenied()
		}
		// Serialize across the whole existing credential ID namespace,
		// including independently authorized standalone clients.
		if _, e := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "nodrix:api-client:"+v.ID); e != nil {
			return diagnostic.Wrap("human.connection.lock", e)
		}
		old, e := s.linkedRecord(ctx, tx, v.ID, v.Account, v.Channel, false)
		if e != nil && !errors.Is(e, pgx.ErrNoRows) {
			return diagnostic.Wrap("human.connection.read", e)
		}
		if e == nil && old.Revision == v.Revision {
			// A retired credential stays retired on revocation. Its exact
			// successful revocation retry is valid without re-binding the row.
			if old.changeDigest != fp || (v.Revoke && old.digest != "") || (!v.Revoke && (old.generation != s.writerGeneration || old.digest == "")) {
				return accessConflict()
			}
			out = linkedView(old, a, v.Channel)
			return nil
		}
		if errors.Is(e, pgx.ErrNoRows) {
			if v.ExpectedRevision != "" {
				return accessConflict()
			}
			var exists bool
			if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM api_clients WHERE id=$1)", v.ID).Scan(&exists); e != nil {
				return e
			}
			if exists {
				return accessConflict()
			}
			_, e = tx.Exec(ctx, `INSERT INTO api_clients(id,revision,writer_generation,credential_sha256,grants,expires_at,updated_by,change_sha256,human_account_id,human_channel) VALUES($1,$2,$3,$4,'[]'::jsonb,$5,$6,$7,$8,$9)`, v.ID, v.Revision, s.writerGeneration, v.CredentialSHA256, v.ExpiresAt, actor, fp, v.Account, v.Channel)
		} else {
			if old.Revision != v.ExpectedRevision {
				return accessConflict()
			}
			digest := v.CredentialSHA256
			if v.Revoke {
				digest = ""
			} else if digest == "" {
				if old.digest == "" || old.generation != s.writerGeneration {
					return accessConflict()
				}
				digest = old.digest
			}
			// Revoking a retired credential must not reactivate the retired row.
			writer := s.writerGeneration
			if v.Revoke {
				writer = old.generation
			}
			_, e = tx.Exec(ctx, `UPDATE api_clients SET revision=$2,writer_generation=$3,credential_sha256=NULLIF($4,''),expires_at=$5,updated_by=$6,change_sha256=$7,updated_at=clock_timestamp() WHERE id=$1`, v.ID, v.Revision, writer, digest, v.ExpiresAt, actor, fp)
		}
		if e != nil {
			return diagnostic.Wrap("human.connection.save", e)
		}
		saved, e := s.linkedRecord(ctx, tx, v.ID, v.Account, v.Channel, false)
		out = linkedView(saved, a, v.Channel)
		return diagnostic.Wrap("human.connection.readback", e)
	})
	return
}

// Durable review provenance contains identities and authority lifetimes,
// never a bearer, password, permission snapshot or browser session.
type HumanAuthorityBinding struct {
	Account              string `json:"account"`
	Channel              string `json:"channel"`
	Connection           string `json:"connection,omitempty"`
	AccountGeneration    int64  `json:"account_generation"`
	ChannelGeneration    int64  `json:"channel_generation,omitempty"`
	ConnectionGeneration int64  `json:"connection_generation,omitempty"`
}

func (b HumanAuthorityBinding) valid() bool {
	if !protocol.ValidID(b.Account) || b.AccountGeneration <= 0 {
		return false
	}
	if b.Channel == "web" {
		return b.Connection == "" && b.ChannelGeneration == 0 && b.ConnectionGeneration == 0
	}
	return validLinkedChannel(b.Channel) && protocol.ValidID(b.Connection) && b.ChannelGeneration > 0 && b.ConnectionGeneration > 0
}
func (a humanAccountRecord) binding(channel string) (HumanAuthorityBinding, error) {
	b := HumanAuthorityBinding{Account: a.ID, Channel: channel, AccountGeneration: a.authorityGeneration}
	if !a.Enabled {
		return b, accessDenied()
	}
	switch channel {
	case "web":
	case "api":
		if !a.APIEnabled {
			return b, accessDenied()
		}
		b.ChannelGeneration = a.apiGeneration
	case "mcp":
		if !a.MCPEnabled {
			return b, accessDenied()
		}
		b.ChannelGeneration = a.mcpGeneration
	default:
		return b, accessDenied()
	}
	return b, nil
}
func (a humanAccountRecord) principal(b HumanAuthorityBinding, r *accessRecord) accessPrincipal {
	id, revision, digest := a.ID, a.Revision, ""
	if r != nil {
		id = r.ID
		revision = protocol.Digest([]byte(a.Revision + "\x00" + r.Revision))
		digest = r.digest
	}
	p := accessPrincipal{ID: id, Revision: revision, AuthorityGeneration: a.authorityGeneration, credentialDigest: digest, Grants: a.Grants, human: &b}
	if b.Channel == "web" {
		p.passwordGeneration = a.passwordGeneration
	}
	return p
}
func (s *Store) humanBoundPrincipal(ctx context.Context, q rowReader, b HumanAuthorityBinding, lock bool) (accessPrincipal, error) {
	if !b.valid() {
		return accessPrincipal{}, accessDenied()
	}
	if e := s.humanWriter(ctx, q, lock); e != nil {
		return accessPrincipal{}, e
	}
	a, e := s.humanAccount(ctx, q, b.Account, lock)
	if errors.Is(e, pgx.ErrNoRows) {
		return accessPrincipal{}, accessDenied()
	}
	if e != nil {
		return accessPrincipal{}, e
	}
	current, e := a.binding(b.Channel)
	if e != nil {
		return accessPrincipal{}, e
	}
	var r *accessRecord
	if b.Channel != "web" {
		c, e := s.linkedRecord(ctx, q, b.Connection, b.Account, b.Channel, lock)
		if errors.Is(e, pgx.ErrNoRows) {
			return accessPrincipal{}, accessDenied()
		}
		if e != nil {
			return accessPrincipal{}, e
		}
		if c.State != "active" {
			return accessPrincipal{}, accessDenied()
		}
		current.Connection, current.ConnectionGeneration = c.ID, c.authorityGeneration
		r = &c
	}
	if current != b {
		return accessPrincipal{}, diagnostic.Known("human.authority.renew_review", "denied", ErrDenied)
	}
	return a.principal(current, r), nil
}

// A successful password verification yields only an in-process session
// identity. Browser cookies/CSRF/lifetime remain the panel's existing job.
// Password changes invalidate sessions, not already confirmed workflows.
type HumanAccessSession struct {
	store                          *Store
	account, writer                string
	generation, passwordGeneration int64
}

// WriterGeneration identifies the writer selected by the authenticated
// in-process session. It is form context only, never an authorization;
// every mutation still goes through the shared application boundary.
func (v HumanAccessSession) WriterGeneration() string { return v.writer }

func (s *Store) AuthenticateHuman(ctx context.Context, id, password string) (HumanAccessSession, error) {
	if !protocol.ValidID(id) {
		return HumanAccessSession{}, accessDenied()
	}
	a, e := s.humanAccount(ctx, s.db, id, false)
	if errors.Is(e, pgx.ErrNoRows) {
		// Match the cost of a normal default-profile password check; no
		// existence oracle based on skipping all hash work for an unknown ID.
		_, _ = argon2id.CreateHash(password, argon2id.DefaultParams)
		return HumanAccessSession{}, accessDenied()
	}
	if e != nil {
		return HumanAccessSession{}, e
	}
	match, e := argon2id.ComparePasswordAndHash(password, a.password)
	if e != nil {
		return HumanAccessSession{}, diagnostic.Known("human.password", "integrity", errors.New("stored password verification unavailable"))
	}
	if !match || !a.Enabled {
		return HumanAccessSession{}, accessDenied()
	}
	session := HumanAccessSession{s, a.ID, s.writerGeneration, a.authorityGeneration, a.passwordGeneration}
	if _, e = s.humanSessionPrincipal(ctx, session); e != nil {
		return HumanAccessSession{}, e
	}
	return session, nil
}

// readHumanSession uses the same writer, account and password lifetime
// checks for in-process browser reads as for the shared operation adapter.
func (s *Store) readHumanSession(ctx context.Context, q rowReader, v HumanAccessSession) (humanAccountRecord, error) {
	if v.store != s || v.writer != s.writerGeneration || !protocol.ValidID(v.account) || v.generation <= 0 || v.passwordGeneration <= 0 {
		return humanAccountRecord{}, accessDenied()
	}
	if e := s.humanWriter(ctx, q, false); e != nil {
		return humanAccountRecord{}, e
	}
	a, e := s.humanAccount(ctx, q, v.account, false)
	if errors.Is(e, pgx.ErrNoRows) {
		return a, accessDenied()
	}
	if e != nil {
		return a, e
	}
	if !v.matches(s, a) {
		return a, accessDenied()
	}
	return a, nil
}

func (s *Store) humanSessionPrincipal(ctx context.Context, v HumanAccessSession) (accessPrincipal, error) {
	tx, _, e := beginBrowse(ctx, s)
	if e != nil {
		return accessPrincipal{}, e
	}
	defer tx.Rollback(ctx)
	return s.humanSessionPrincipalFrom(ctx, tx, v)
}

func (s *Store) humanSessionPrincipalFrom(ctx context.Context, tx pgx.Tx, v HumanAccessSession) (accessPrincipal, error) {
	a, e := s.readHumanSession(ctx, tx, v)
	if e != nil {
		return accessPrincipal{}, e
	}
	b, e := a.binding("web")
	if e != nil {
		return accessPrincipal{}, e
	}
	return a.principal(b, nil), nil
}

// ReadOwnHumanAccount never accepts an account selector from the browser.
func (s *Store) ReadOwnHumanAccount(ctx context.Context, v HumanAccessSession) (HumanAccount, error) {
	tx, _, e := beginBrowse(ctx, s)
	if e != nil {
		return HumanAccount{}, e
	}
	defer tx.Rollback(ctx)
	a, e := s.readHumanSession(ctx, tx, v)
	if e != nil {
		return HumanAccount{}, e
	}
	return a.HumanAccount, nil
}

func (s *Store) authenticateLinked(ctx context.Context, digest, channel string) (accessPrincipal, error) {
	if !protocol.ValidDigest(digest) || !validLinkedChannel(channel) {
		return accessPrincipal{}, accessDenied()
	}
	tx, _, e := beginBrowse(ctx, s)
	if e != nil {
		return accessPrincipal{}, e
	}
	defer tx.Rollback(ctx)
	if e = s.humanWriter(ctx, tx, false); e != nil {
		return accessPrincipal{}, e
	}
	var id, account string
	e = tx.QueryRow(ctx, "SELECT id,human_account_id FROM api_clients WHERE credential_sha256=$1 AND human_channel=$2", digest, channel).Scan(&id, &account)
	if errors.Is(e, pgx.ErrNoRows) {
		return accessPrincipal{}, accessDenied()
	}
	if e != nil {
		return accessPrincipal{}, diagnostic.Wrap("human.connection.authenticate", e)
	}
	a, e := s.humanAccount(ctx, tx, account, false)
	if e != nil {
		return accessPrincipal{}, e
	}
	b, e := a.binding(channel)
	if e != nil {
		return accessPrincipal{}, e
	}
	c, e := s.linkedRecord(ctx, tx, id, account, channel, false)
	if e != nil {
		return accessPrincipal{}, e
	}
	if c.State != "active" || c.digest != digest {
		return accessPrincipal{}, accessDenied()
	}
	b.Connection, b.ConnectionGeneration = id, c.authorityGeneration
	return a.principal(b, &c), nil
}

func (v HumanAccessSession) matches(s *Store, a humanAccountRecord) bool {
	return v.store == s && v.account == a.ID && v.writer == s.writerGeneration && a.Enabled && v.generation == a.authorityGeneration && v.passwordGeneration == a.passwordGeneration
}

type HumanChannelChange struct {
	ExpectedRevision string `json:"expected_revision"`
	Revision         string `json:"revision"`
	APIEnabled       bool   `json:"api_enabled"`
	MCPEnabled       bool   `json:"mcp_enabled"`
}

func (s *Store) SetOwnHumanChannels(ctx context.Context, session HumanAccessSession, v HumanChannelChange) (out HumanAccount, err error) {
	if !accessRevision(session.account, v.ExpectedRevision, v.Revision) || v.ExpectedRevision == "" {
		return out, accessInvalid()
	}
	actor := "human:" + session.account
	raw, e := json.Marshal(struct {
		Account string
		Change  HumanChannelChange
	}{session.account, v})
	if e != nil {
		return out, e
	}
	fp := protocol.Digest(raw)
	err = s.humanTransaction(ctx, session.account, func(tx pgx.Tx) error {
		a, e := s.humanAccount(ctx, tx, session.account, false)
		if e != nil {
			return e
		}
		if !session.matches(s, a) {
			return accessDenied()
		}
		if a.Revision == v.Revision {
			if a.changeDigest != fp {
				return accessConflict()
			}
			out = a.HumanAccount
			return nil
		}
		if a.Revision != v.ExpectedRevision {
			return accessConflict()
		}
		_, e = tx.Exec(ctx, `UPDATE human_accounts SET revision=$2,api_enabled=$3,mcp_enabled=$4,updated_by=$5,change_sha256=$6,updated_at=clock_timestamp() WHERE id=$1`, session.account, v.Revision, v.APIEnabled, v.MCPEnabled, actor, fp)
		if e != nil {
			return diagnostic.Wrap("human.channels.save", e)
		}
		a, e = s.humanAccount(ctx, tx, session.account, false)
		out = a.HumanAccount
		return e
	})
	return
}

type HumanAccountPage struct {
	Accounts   []HumanAccount `json:"accounts"`
	NextCursor string         `json:"next_cursor,omitempty"`
}
type LinkedConnectionPage struct {
	Connections []LinkedConnection `json:"connections"`
	NextCursor  string             `json:"next_cursor,omitempty"`
}

func humanPageLimit(limit int64, after string) (int64, error) {
	if limit < 0 || limit == math.MaxInt64 || after != "" && !protocol.ValidID(after) {
		return 0, accessInvalid()
	}
	if limit == 0 {
		limit = 100
	}
	return limit, nil
}
func (s *Store) ListHumanAccounts(ctx context.Context, limit int64, after string) (HumanAccountPage, error) {
	return s.SearchHumanAccounts(ctx, limit, after, "")
}

// SearchHumanAccounts filters before paging and is used by the owner inventory.
func (s *Store) SearchHumanAccounts(ctx context.Context, limit int64, after, search string) (HumanAccountPage, error) {
	out := HumanAccountPage{Accounts: []HumanAccount{}}
	limit, e := humanPageLimit(limit, after)
	if e != nil {
		return out, e
	}
	rows, e := s.db.Query(ctx, "SELECT "+humanAccountColumns+" FROM human_accounts WHERE id>$1 AND strpos(lower(id), lower($3))>0 ORDER BY id LIMIT $2", after, limit+1, search)
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		a, e := scanHumanAccount(rows)
		if e != nil {
			return HumanAccountPage{}, e
		}
		if int64(len(out.Accounts)) == limit {
			out.NextCursor = out.Accounts[len(out.Accounts)-1].ID
			break
		}
		out.Accounts = append(out.Accounts, a.HumanAccount)
	}
	return out, rows.Err()
}
func (s *Store) ListLinkedConnections(ctx context.Context, account string, limit int64, after string) (LinkedConnectionPage, error) {
	return s.listLinkedConnections(ctx, account, nil, limit, after)
}

func (s *Store) ListOwnLinkedConnections(ctx context.Context, session HumanAccessSession, limit int64, after string) (LinkedConnectionPage, error) {
	return s.listLinkedConnections(ctx, session.account, &session, limit, after)
}

func (s *Store) listLinkedConnections(ctx context.Context, account string, session *HumanAccessSession, limit int64, after string) (LinkedConnectionPage, error) {
	out := LinkedConnectionPage{Connections: []LinkedConnection{}}
	if !protocol.ValidID(account) {
		return out, accessInvalid()
	}
	limit, e := humanPageLimit(limit, after)
	if e != nil {
		return out, e
	}
	tx, _, e := beginBrowse(ctx, s)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	var a humanAccountRecord
	if session != nil {
		a, e = s.readHumanSession(ctx, tx, *session)
	} else {
		a, e = s.humanAccount(ctx, tx, account, false)
	}
	if e != nil {
		return out, e
	}
	rows, e := tx.Query(ctx, "SELECT "+accessColumns+",human_channel FROM api_clients WHERE human_account_id=$2 AND id>$3 ORDER BY id LIMIT $4", s.writerGeneration, account, after, limit+1)
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		var channel string
		r, e := scanAccess(rows, &channel)
		if e != nil {
			return LinkedConnectionPage{}, e
		}
		if !validLinkedChannel(channel) {
			return LinkedConnectionPage{}, accessDenied()
		}
		if int64(len(out.Connections)) == limit {
			out.NextCursor = out.Connections[len(out.Connections)-1].ID
			break
		}
		out.Connections = append(out.Connections, linkedView(r, a, channel))
	}
	return out, rows.Err()
}
