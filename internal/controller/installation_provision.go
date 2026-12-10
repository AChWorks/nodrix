package controller

import (
	"context"
	"errors"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// LocalDatabaseSelection is a native first-install operation selected by
// the local administrator. It never changes pg_hba, passwords, server
// settings, other roles/databases, or the running Controller schema.
type LocalDatabaseSelection struct {
	Socket        string `json:"socket"`
	Port          string `json:"port"`
	Administrator string `json:"administrator"`
	Name          string `json:"name"`
	Role          string `json:"role"`
	Epoch         string `json:"epoch"`
}

func (p LocalDatabaseSelection) DSN(admin bool) string {
	user, db := p.Role, p.Name
	if admin {
		user, db = p.Administrator, "postgres"
	}
	q := url.Values{"host": {p.Socket}, "port": {p.Port}, "sslmode": {"disable"}}
	return (&url.URL{Scheme: "postgresql", User: url.User(user), Host: "localhost", Path: "/" + db, RawQuery: q.Encode()}).String()
}

func localDatabaseError(stage, detail string) error {
	return diagnostic.Known("controller.database.provision."+stage, "configuration", errors.New(detail))
}

// ProvisionLocalDatabase creates/reuses only the installation's marked
// role and dedicated database. Caller executes under the selected native
// PostgreSQL administrator with explicit Unix-socket connection settings.
// No permission is derived from a matching name alone.
func ProvisionLocalDatabase(ctx context.Context, p LocalDatabaseSelection) (err error) {
	if !filepath.IsAbs(p.Socket) || p.Port == "" || !protocol.ValidID(p.Administrator) || !protocol.ValidID(p.Name) || !protocol.ValidID(p.Role) || !protocol.ValidID(p.Epoch) || p.Administrator == p.Role || p.Name == "postgres" || p.Name == "template0" || p.Name == "template1" {
		return localDatabaseError("selection", "select a dedicated local database, application role and installation epoch")
	}
	cfg, err := pgx.ParseConfig(p.DSN(true))
	if err != nil {
		return localDatabaseError("connection", "invalid selected PostgreSQL socket or port")
	}
	cfg.RuntimeParams["search_path"] = "pg_catalog"
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return diagnostic.WithDetail("controller.database.provision.connect", "unavailable", "selected local PostgreSQL administrator connection unavailable", err)
	}
	defer conn.Close(context.Background())
	var maxIdentifierBytes int
	if err = conn.QueryRow(ctx, "SELECT current_setting('max_identifier_length')::int").Scan(&maxIdentifierBytes); err != nil {
		return err
	}
	if len(p.Name) > maxIdentifierBytes || len(p.Role) > maxIdentifierBytes {
		return localDatabaseError("selection", "selected native identifier exceeds PostgreSQL's actual identifier length; choose a shorter instance name")
	}
	// Serialize cooperating first installations of this role/database.
	if _, err = conn.Exec(ctx, "SELECT pg_advisory_lock(hashtext($1)::bigint)", "nodrix-setup:"+p.Role); err != nil {
		return err
	}
	marker := "NODRIX installation " + p.Epoch
	literal := "'" + strings.ReplaceAll(marker, "'", "''") + "'"
	role, db := pgx.Identifier{p.Role}.Sanitize(), pgx.Identifier{p.Name}.Sanitize()
	var roleOID uint32
	var login, super, createdb, createrole, repl, bypass bool
	var comment string
	err = conn.QueryRow(ctx, `SELECT oid,rolcanlogin,rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls,coalesce(shobj_description(oid,'pg_authid'),'') FROM pg_roles WHERE rolname=$1`, p.Role).Scan(&roleOID, &login, &super, &createdb, &createrole, &repl, &bypass, &comment)
	if errors.Is(err, pgx.ErrNoRows) {
		// Role and ownership marker are transactional. No password or
		// database administrator credential is generated or emitted.
		tx, e := conn.Begin(ctx)
		if e != nil {
			return e
		}
		defer tx.Rollback(context.Background())
		if _, e = tx.Exec(ctx, "CREATE ROLE "+role+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"); e != nil {
			return diagnostic.Wrap("controller.database.provision.role", e)
		}
		if _, e = tx.Exec(ctx, "COMMENT ON ROLE "+role+" IS "+literal); e != nil {
			return e
		}
		if e = tx.Commit(ctx); e != nil {
			return e
		}
		if e = conn.QueryRow(ctx, "SELECT oid FROM pg_roles WHERE rolname=$1", p.Role).Scan(&roleOID); e != nil {
			return e
		}
	} else if err != nil {
		return err
	} else if comment != marker || !login || super || createdb || createrole || repl || bypass {
		return localDatabaseError("role", "existing PostgreSQL role is not the selected ordinary installation role; preserve it and choose a distinct instance or existing database")
	}
	var owner uint32
	var dbComment string
	err = conn.QueryRow(ctx, "SELECT datdba,coalesce(shobj_description(oid,'pg_database'),'') FROM pg_database WHERE datname=$1", p.Name).Scan(&owner, &dbComment)
	if errors.Is(err, pgx.ErrNoRows) {
		// CREATE DATABASE is necessarily separate from a transaction.
		// Its owner is the previously marked exact installation role.
		if _, err = conn.Exec(ctx, "CREATE DATABASE "+db+" OWNER "+role); err != nil {
			return diagnostic.Wrap("controller.database.provision.create", err)
		}
	} else if err != nil {
		return err
	} else if owner != roleOID || (dbComment != "" && dbComment != marker) {
		return localDatabaseError("database", "existing database does not belong to the selected installation; it was not modified")
	}
	if dbComment != marker {
		// Reconcile an interrupted database creation only if the exact
		// marked owner is observed and the database remains empty.
		inspect := cfg.Copy()
		inspect.Database = p.Name
		inspect.RuntimeParams["default_transaction_read_only"] = "on"
		check, e := pgx.ConnectConfig(ctx, inspect)
		if e != nil {
			return e
		}
		var count int64
		e = check.QueryRow(ctx, `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%' AND n.nspname NOT LIKE 'pg_temp_%' AND c.relkind IN ('r','p','v','m','S','f')`).Scan(&count)
		closeErr := check.Close(ctx)
		if e != nil || closeErr != nil {
			return errors.Join(e, closeErr)
		}
		if count != 0 {
			return localDatabaseError("database", "unmarked selected database contains relations; preserve it and use native recovery")
		}
		if _, err = conn.Exec(ctx, "COMMENT ON DATABASE "+db+" IS "+literal); err != nil {
			return diagnostic.Wrap("controller.database.provision.mark", err)
		}
	}
	return nil
}
