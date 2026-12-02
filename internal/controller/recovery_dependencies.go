package controller

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

// The source and destination observations use exactly the same database
// property representation, including optional version-dependent fields.
// Resolve the database owner through explicit snapshot rows, not the
// internal name lookup that can see a concurrent role rename.
const recoveryDatabasePropertiesSQL = `(SELECT rolname::text FROM pg_catalog.pg_roles WHERE oid=db.datdba), pg_encoding_to_char(db.encoding)::text,
 db.datcollate::text, db.datctype::text,
 COALESCE(to_jsonb(db)->>'datlocprovider',''),
 COALESCE(to_jsonb(db)->>'datlocale',to_jsonb(db)->>'daticulocale',''),
 COALESCE(to_jsonb(db)->>'datcollversion',''),
 (SELECT spcname::text FROM pg_catalog.pg_tablespace WHERE oid = db.dattablespace)`

func databasePropertyDestinations(p *recovery.DatabaseProperties) []any {
	return []any{&p.Owner, &p.Encoding, &p.Collation, &p.CType, &p.LocaleProvider, &p.Locale, &p.CollationVersion, &p.DefaultTablespace}
}

// The current-database shared dependency catalog is scoped explicitly:
// pg_shdepend also contains objects from unrelated databases and cluster
// globals. Include the current database itself, and actual tablespace
// references (storage-bearing relations need not appear in pg_shdepend).
// Pinned objects and role membership/authentication/cluster configuration
// are not a complete dependency closure. No role password, foreign
// server option, user mapping option or tablespace location is selected.
const recoveryCatalogSQL = `
WITH db AS (
 SELECT * FROM pg_catalog.pg_database WHERE datname = current_database()
), shared AS (
 SELECT s.refclassid, s.refobjid FROM pg_catalog.pg_shdepend s, db
 WHERE s.dbid = db.oid OR (s.dbid = 0 AND s.classid = 'pg_catalog.pg_database'::regclass AND s.objid = db.oid)
), roles AS (
 SELECT r.rolname::text AS name FROM pg_catalog.pg_roles r
 JOIN shared s ON s.refclassid = 'pg_catalog.pg_authid'::regclass AND s.refobjid = r.oid
 UNION SELECT r.rolname::text FROM db JOIN pg_catalog.pg_roles r ON r.oid=db.datdba
 UNION SELECT session_user::text
 UNION SELECT current_user::text
), spaces AS (
 SELECT t.spcname::text AS name FROM pg_catalog.pg_tablespace t
 JOIN shared s ON s.refclassid = 'pg_catalog.pg_tablespace'::regclass AND s.refobjid = t.oid
 UNION SELECT t.spcname::text FROM pg_catalog.pg_tablespace t JOIN db ON db.dattablespace = t.oid
 UNION SELECT t.spcname::text FROM pg_catalog.pg_tablespace t JOIN pg_catalog.pg_class c ON c.reltablespace = t.oid
)
SELECT ` + recoveryDatabasePropertiesSQL + `,
 ARRAY(SELECT name FROM roles ORDER BY name COLLATE "C"),
 ARRAY(SELECT name FROM spaces ORDER BY name COLLATE "C"),
 COALESCE((SELECT jsonb_agg(jsonb_build_object('name',e.extname,'schema',n.nspname,'version',e.extversion)
 ORDER BY e.extname::text COLLATE "C") FROM pg_catalog.pg_extension e
 JOIN pg_catalog.pg_namespace n ON n.oid=e.extnamespace),'[]'::jsonb),
 COALESCE((SELECT jsonb_agg(jsonb_build_object('name',s.srvname,'wrapper',w.fdwname)
 ORDER BY s.srvname::text COLLATE "C") FROM pg_catalog.pg_foreign_server s
 JOIN pg_catalog.pg_foreign_data_wrapper w ON w.oid=s.srvfdw),'[]'::jsonb)
FROM db`

func readRecoveryCatalog(ctx context.Context, tx pgx.Tx) (*recovery.DatabaseCatalog, error) {
	var c recovery.DatabaseCatalog
	err := tx.QueryRow(ctx, recoveryCatalogSQL).Scan(append(databasePropertyDestinations(&c.DatabaseProperties),
		&c.ReferencedRoles, &c.Tablespaces, &c.Extensions, &c.ForeignServers)...)
	if err != nil {
		return nil, err
	}
	// Sort in the representation actually written to the manifest.
	// Database encodings/collations need not match Go's UTF-8 byte order.
	slices.Sort(c.ReferencedRoles)
	slices.Sort(c.Tablespaces)
	slices.SortFunc(c.Extensions, func(a, b recovery.ExtensionReference) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(c.ForeignServers, func(a, b recovery.ForeignServerReference) int { return strings.Compare(a.Name, b.Name) })
	return &c, nil
}

// Optional metadata must not add a new database privilege prerequisite to
// the already supported native backup. A savepoint isolates actual SQL
// failure from the exporting transaction. If rollback or the connection
// fails, the snapshot is no longer proven usable; fail rather than guessing.
func observeOptionalRecoveryCatalog[T any](ctx context.Context, tx pgx.Tx, stage string, read func(context.Context, pgx.Tx) (*T, error)) (*T, *recovery.InventoryFailure, error) {
	sp, err := tx.Begin(ctx)
	if err != nil {
		return nil, nil, diagnostic.Wrap(stage+".begin", err)
	}
	defer sp.Rollback(ctx)
	catalog, err := read(ctx, sp)
	if err != nil {
		if rollback := sp.Rollback(ctx); rollback != nil {
			return nil, nil, diagnostic.Wrap(stage+".rollback", errors.Join(err, rollback))
		}
		if ctx.Err() != nil {
			return nil, nil, diagnostic.Wrap(stage+".canceled", ctx.Err())
		}
		d := diagnostic.Describe(err)
		return nil, &recovery.InventoryFailure{Class: d.Class, SQLState: d.SQLState}, nil
	}
	if err := sp.Commit(ctx); err != nil {
		return nil, nil, diagnostic.Wrap(stage+".release", err)
	}
	return catalog, nil, nil
}

func recoveryConnectionObservation(conn *pgx.Conn, login, role string) recovery.DatabaseConnection {
	c := recovery.DatabaseConnection{Login: login, EffectiveRole: role, ChannelBinding: conn.Config().ChannelBinding}
	c.SourceSSLPolicy, c.ServerName = sourceSSLMode(conn)
	addr := conn.PgConn().Conn().RemoteAddr()
	c.Network, c.Endpoint = addr.Network(), addr.String()
	return c
}

func recoveryDependencies(ctx context.Context, tx pgx.Tx, login, role string, profile NativeDumpProfile) (*recovery.DependencyInventory, error) {
	d := &recovery.DependencyInventory{Connection: recoveryConnectionObservation(tx.Conn(), login, role)}
	if profile.Service != "" || profile.ServiceFile != "" {
		d.NativeProfile = &recovery.NativeProfileReference{Service: profile.Service, ServiceFile: profile.ServiceFile}
	}
	var err error
	d.Catalog, d.CatalogUnavailable, err = observeOptionalRecoveryCatalog(ctx, tx, "recovery.catalog", readRecoveryCatalog)
	if err == nil && d.Catalog != nil {
		d.Cluster, err = observeCluster(ctx, tx, "recovery.source.cluster", d.Catalog.ReferencedRoles, d.Catalog.Tablespaces, readClusterObservation)
	}
	return d, err
}
