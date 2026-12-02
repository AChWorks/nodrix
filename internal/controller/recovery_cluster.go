package controller

import (
	"context"
	"errors"
	"slices"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

// RestoreClusterSelection extends the source-name scope with independently
// chosen destination roles and tablespaces. It does not provision anything,
// evaluate an archive locator, or assert equivalence to the source cluster.
type RestoreClusterSelection struct {
	Roles, Tablespaces []string
}

// Only scoped names and safe catalog attributes are queried. Role
// passwords, connection options, tablespace paths and foreign credentials
// never enter this report. UNION terminates repeated ancestor traversal.
// Resolve catalog owner/grantor names through explicit snapshot joins, not
// internal name lookup functions. Retain rows with unresolved identities
// rather than hiding them behind inner joins: pre-16 PostgreSQL can retain
// a membership after its grantor was dropped. Native has_tablespace_privilege retains
// PostgreSQL ACL semantics, including its independent catalog generation.
const restoreClusterSQL = `
WITH RECURSIVE wanted_roles(name) AS (SELECT unnest($1::text[])),
 ancestors(oid) AS (
 SELECT r.oid FROM pg_catalog.pg_roles r JOIN wanted_roles w ON r.rolname::text=w.name
 UNION
 SELECT m.roleid FROM pg_catalog.pg_auth_members m JOIN ancestors a ON m.member=a.oid
 ), role_names(name) AS (
 SELECT name FROM wanted_roles UNION SELECT r.rolname::text FROM pg_catalog.pg_roles r JOIN ancestors a ON r.oid=a.oid
 ), wanted_spaces(name) AS (SELECT unnest($2::text[]))
SELECT
 COALESCE((SELECT jsonb_agg(jsonb_build_object('name',n.name,'requested',EXISTS(SELECT 1 FROM wanted_roles w WHERE w.name=n.name),
 'attributes',CASE WHEN r.oid IS NOT NULL THEN jsonb_build_object('login',r.rolcanlogin,'inherit',r.rolinherit,
 'superuser',r.rolsuper,'create_role',r.rolcreaterole,'create_db',r.rolcreatedb,'replication',r.rolreplication,'bypass_rls',r.rolbypassrls) END)
 ORDER BY n.name COLLATE "C") FROM role_names n LEFT JOIN pg_catalog.pg_roles r ON r.rolname::text=n.name),'[]'::jsonb),
 COALESCE((SELECT jsonb_agg(jsonb_build_object('member',COALESCE(member.rolname::text,''),'role',COALESCE(parent.rolname::text,''),'grantor',COALESCE(grantor.rolname::text,''),
 'admin',m.admin_option,'inherit',to_jsonb(m)->'inherit_option','set',to_jsonb(m)->'set_option')
 ORDER BY member.rolname::text COLLATE "C",parent.rolname::text COLLATE "C",grantor.rolname::text COLLATE "C")
 FROM pg_catalog.pg_auth_members m JOIN ancestors a ON a.oid=m.member
 LEFT JOIN pg_catalog.pg_roles member ON member.oid=m.member LEFT JOIN pg_catalog.pg_roles parent ON parent.oid=m.roleid
 LEFT JOIN pg_catalog.pg_roles grantor ON grantor.oid=m.grantor),'[]'::jsonb),
 COALESCE((SELECT jsonb_agg(jsonb_build_object('name',w.name,'present',t.oid IS NOT NULL,'owner',owner.rolname,
 'login_create',pg_catalog.has_tablespace_privilege(session_user,t.oid,'CREATE'),
 'effective_role_create',pg_catalog.has_tablespace_privilege(current_user,t.oid,'CREATE')) ORDER BY w.name COLLATE "C")
 FROM wanted_spaces w LEFT JOIN pg_catalog.pg_tablespace t ON t.spcname::text=w.name
 LEFT JOIN pg_catalog.pg_roles owner ON owner.oid=t.spcowner),'[]'::jsonb)`

func clusterNames(source *recovery.DatabaseCatalog, target *RestoreTarget, selection *RestoreClusterSelection, sourceCluster *recovery.ClusterObservation) (roles, spaces []string) {
	roles = []string{target.Connection.Login, target.Connection.EffectiveRole, target.DatabaseProperties.Owner}
	spaces = []string{target.DatabaseProperties.DefaultTablespace}
	if source != nil {
		roles = append(roles, source.ReferencedRoles...)
		spaces = append(spaces, source.Tablespaces...)
	}
	if sourceCluster != nil {
		for _, role := range sourceCluster.Roles {
			roles = append(roles, role.Name)
		}
	}
	if selection != nil {
		roles = append(roles, selection.Roles...)
		spaces = append(spaces, selection.Tablespaces...)
	}
	slices.Sort(roles)
	slices.Sort(spaces)
	return slices.Compact(roles), slices.Compact(spaces)
}

func readClusterObservation(ctx context.Context, tx pgx.Tx, roles, spaces []string) (*recovery.ClusterObservation, error) {
	o := &recovery.ClusterObservation{
		State:          "observed",
		CatalogBasis:   "repeatable_read_snapshot",
		PrivilegeBasis: "native_evaluation_not_snapshot_bound",
	}
	if err := tx.QueryRow(ctx, restoreClusterSQL, roles, spaces).Scan(&o.Roles, &o.Memberships, &o.Tablespaces); err != nil {
		return nil, err
	}
	// An unresolved membership identity makes the scoped graph incomplete.
	// Do not invent a grantor or pass a truncated graph to archive validation
	// or comparison. The existing optional savepoint preserves the base
	// inventory and native backup; this is evidence, not an admission gate.
	for _, grant := range o.Memberships {
		if grant.Member == "" || grant.Role == "" || grant.Grantor == "" {
			return nil, diagnostic.Known("recovery.cluster.membership", "catalog_incomplete", errors.New("scoped membership identity cannot be resolved in catalog snapshot"))
		}
	}
	for _, space := range o.Tablespaces {
		if space.Present && (space.Owner == nil || space.LoginCreate == nil || space.RoleCreate == nil) {
			o.State = "partial"
			break
		}
	}
	return o, nil
}

// A restricted optional catalog must not erase the already qualified
// target snapshot or require a more privileged restore account. If the
// savepoint cannot be reconciled, the enclosing snapshot is not verified.
func observeRestoreCluster(ctx context.Context, tx pgx.Tx, roles, spaces []string, read func(context.Context, pgx.Tx, []string, []string) (*recovery.ClusterObservation, error)) (*recovery.ClusterObservation, error) {
	return observeCluster(ctx, tx, "recovery.preview.cluster", roles, spaces, read)
}

func observeCluster(ctx context.Context, tx pgx.Tx, stage string, roles, spaces []string, read func(context.Context, pgx.Tx, []string, []string) (*recovery.ClusterObservation, error)) (*recovery.ClusterObservation, error) {
	o, failure, err := observeOptionalRecoveryCatalog(ctx, tx, stage, func(ctx context.Context, sp pgx.Tx) (*recovery.ClusterObservation, error) {
		return read(ctx, sp, roles, spaces)
	})
	if err != nil {
		return nil, err
	}
	if failure != nil {
		return &recovery.ClusterObservation{State: "unavailable", Unavailable: failure}, nil
	}
	return o, nil
}
