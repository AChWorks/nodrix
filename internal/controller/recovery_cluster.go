package controller

import (
	"context"
	"slices"

	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

// RestoreClusterSelection extends the source-name scope with independently
// chosen destination roles and tablespaces. It does not provision anything,
// evaluate an archive locator, or assert equivalence to the source cluster.
type RestoreClusterSelection struct {
	Roles, Tablespaces []string
}

// RestoreClusterObservation separates explicit catalog rows in the target
// preview's read-only snapshot from native privilege evaluations. PostgreSQL
// internal catalog/ACL access is not bound to that transaction snapshot:
// concurrent role or tablespace changes can produce different generations.
// Missing, partial and unavailable observations grant no restore authority.
type RestoreClusterObservation struct {
	State          string                     `json:"state"`
	CatalogBasis   string                     `json:"catalog_basis,omitempty"`
	PrivilegeBasis string                     `json:"privilege_basis,omitempty"`
	Roles          []RestoreClusterRole       `json:"roles"`
	Memberships    []RestoreClusterMembership `json:"memberships"`
	Tablespaces    []RestoreClusterSpace      `json:"tablespaces"`
	Unavailable    *recovery.InventoryFailure `json:"unavailable,omitempty"`
}

type RestoreClusterRole struct {
	Name       string                 `json:"name"`
	Requested  bool                   `json:"requested"`
	Attributes *RestoreRoleAttributes `json:"attributes,omitempty"` // nil: requested role absent
}

type RestoreRoleAttributes struct {
	Login       bool `json:"login"`
	Inherit     bool `json:"inherit"`
	Superuser   bool `json:"superuser"`
	CreateRole  bool `json:"create_role"`
	CreateDB    bool `json:"create_db"`
	Replication bool `json:"replication"`
	BypassRLS   bool `json:"bypass_rls"`
}

// Each row is a direct grant; ancestor roles are traversed, but unrelated
// members of a selected role are not enumerated. Pre-16 PostgreSQL does
// not have per-grant inherit/set options; null preserves that distinction.
type RestoreClusterMembership struct {
	Member  string `json:"member"`
	Role    string `json:"role"`
	Grantor string `json:"grantor"`
	Admin   bool   `json:"admin"`
	Inherit *bool  `json:"inherit,omitempty"`
	Set     *bool  `json:"set,omitempty"`
}

type RestoreClusterSpace struct {
	Name    string  `json:"name"`
	Present bool    `json:"present"` // presence in explicit catalog snapshot
	Owner   *string `json:"owner,omitempty"`
	// Native evaluations can be nil even when Present is true. Do not
	// conflate an unavailable evaluation with an observed false.
	LoginCreate *bool `json:"login_create"`
	RoleCreate  *bool `json:"effective_role_create"`
}

// Only scoped names and safe catalog attributes are queried. Role
// passwords, connection options, tablespace paths and foreign credentials
// never enter this report. UNION terminates repeated ancestor traversal.
// Resolve catalog owner/grantor names through explicit snapshot joins, not
// internal name lookup functions. Native has_tablespace_privilege retains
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
 COALESCE((SELECT jsonb_agg(jsonb_build_object('member',member.rolname,'role',parent.rolname,'grantor',grantor.rolname,
 'admin',m.admin_option,'inherit',to_jsonb(m)->'inherit_option','set',to_jsonb(m)->'set_option')
 ORDER BY member.rolname::text COLLATE "C",parent.rolname::text COLLATE "C",grantor.rolname::text COLLATE "C")
 FROM pg_catalog.pg_auth_members m JOIN ancestors a ON a.oid=m.member
 JOIN pg_catalog.pg_roles member ON member.oid=m.member JOIN pg_catalog.pg_roles parent ON parent.oid=m.roleid
 JOIN pg_catalog.pg_roles grantor ON grantor.oid=m.grantor),'[]'::jsonb),
 COALESCE((SELECT jsonb_agg(jsonb_build_object('name',w.name,'present',t.oid IS NOT NULL,'owner',owner.rolname,
 'login_create',pg_catalog.has_tablespace_privilege(session_user,t.oid,'CREATE'),
 'effective_role_create',pg_catalog.has_tablespace_privilege(current_user,t.oid,'CREATE')) ORDER BY w.name COLLATE "C")
 FROM wanted_spaces w LEFT JOIN pg_catalog.pg_tablespace t ON t.spcname::text=w.name
 LEFT JOIN pg_catalog.pg_roles owner ON owner.oid=t.spcowner),'[]'::jsonb)`

func clusterNames(source *recovery.DatabaseCatalog, target *RestoreTarget, selection *RestoreClusterSelection) (roles, spaces []string) {
	roles = []string{target.Connection.Login, target.Connection.EffectiveRole, target.DatabaseProperties.Owner}
	spaces = []string{target.DatabaseProperties.DefaultTablespace}
	if source != nil {
		roles = append(roles, source.ReferencedRoles...)
		spaces = append(spaces, source.Tablespaces...)
	}
	if selection != nil {
		roles = append(roles, selection.Roles...)
		spaces = append(spaces, selection.Tablespaces...)
	}
	slices.Sort(roles)
	slices.Sort(spaces)
	return slices.Compact(roles), slices.Compact(spaces)
}

func readRestoreCluster(ctx context.Context, tx pgx.Tx, roles, spaces []string) (*RestoreClusterObservation, error) {
	o := &RestoreClusterObservation{
		State:          "observed",
		CatalogBasis:   "repeatable_read_snapshot",
		PrivilegeBasis: "native_evaluation_not_snapshot_bound",
	}
	if err := tx.QueryRow(ctx, restoreClusterSQL, roles, spaces).Scan(&o.Roles, &o.Memberships, &o.Tablespaces); err != nil {
		return nil, err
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
func observeRestoreCluster(ctx context.Context, tx pgx.Tx, roles, spaces []string, read func(context.Context, pgx.Tx, []string, []string) (*RestoreClusterObservation, error)) (*RestoreClusterObservation, error) {
	o, failure, err := observeOptionalRecoveryCatalog(ctx, tx, "recovery.preview.cluster", func(ctx context.Context, sp pgx.Tx) (*RestoreClusterObservation, error) {
		return read(ctx, sp, roles, spaces)
	})
	if err != nil {
		return nil, err
	}
	if failure != nil {
		return &RestoreClusterObservation{State: "unavailable", Unavailable: failure}, nil
	}
	return o, nil
}
