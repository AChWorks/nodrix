package controller

import (
	"context"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

// RestorePreview is evidence for planning, not a readiness verdict or
// authority to execute a restore. Source contains only the inspected
// manifest; the existing external requirements remain unresolved.
// A nil Target means no successful destination observation was made.
type RestorePreview struct {
	Source             recovery.Manifest            `json:"source"`
	SourceCatalogState string                       `json:"source_catalog_state"`
	Target             *RestoreTarget               `json:"target,omitempty"`
	Properties         []RestoreProperty            `json:"properties"`
	Native             *RestoreNativeObservation    `json:"native,omitempty"`
	Cluster            *recovery.ClusterObservation `json:"cluster,omitempty"`
	ClusterComparison  recovery.ClusterComparison   `json:"cluster_comparison"`
}

// RestoreTarget is a read-only observation of one explicitly selected
// existing database. Relation count is not an emptiness certificate:
// other object types, permissions, active sessions and concurrent DDL
// are not excluded by it. No application rows are read.
type RestoreTarget struct {
	DatabaseOID                uint32                      `json:"database_oid"`
	Database                   string                      `json:"database"`
	PostgreSQLVersion          int                         `json:"postgresql_version_num"`
	ObservedAt                 time.Time                   `json:"observed_at"`
	Connection                 recovery.DatabaseConnection `json:"connection"`
	DatabaseProperties         recovery.DatabaseProperties `json:"database_properties"`
	NonSystemRelations         int64                       `json:"non_system_relations"`
	ControllerIdentityRelation bool                        `json:"controller_identity_relation"`
	Roles                      []RestoreRole               `json:"roles"`
	Tablespaces                []RestoreTablespace         `json:"tablespaces"`
	Extensions                 []RestoreExtension          `json:"extensions"`
}

type RestoreRole struct {
	Name     string `json:"name"`
	Present  bool   `json:"present"`
	CanLogin *bool  `json:"can_login,omitempty"`
}

type RestoreTablespace struct {
	Name    string `json:"name"`
	Present bool   `json:"present"`
}

// Availability is the target catalog's advertised exact version, not
// proof of loadability, install privileges, dependency closure, or a
// promise that pg_restore selects that version.
type RestoreExtension struct {
	Name                  string  `json:"name"`
	SourceVersion         string  `json:"source_version"`
	ExactVersionAvailable bool    `json:"exact_version_available"`
	InstalledVersion      *string `json:"installed_version,omitempty"`
	InstalledSchema       *string `json:"installed_schema,omitempty"`
	DefaultVersion        *string `json:"default_version,omitempty"`
}

type RestoreProperty struct {
	Name   string `json:"name"`
	Source string `json:"source"`
	Target string `json:"target"`
	State  string `json:"state"`
}

// Source values are bound as text, never parsed as identifiers, commands,
// connection settings or filesystem paths. Restrict global observations
// to names referenced by the source inventory. All queries use the same
// destination read-only snapshot and a pg_catalog-only search path.
const restoreTargetSQL = `
WITH db AS (
 SELECT * FROM pg_catalog.pg_database WHERE datname = current_database()
), wanted_roles AS (SELECT name, pos FROM unnest($1::text[]) WITH ORDINALITY AS q(name,pos)),
 wanted_spaces AS (SELECT name, pos FROM unnest($2::text[]) WITH ORDINALITY AS q(name,pos)),
 wanted_extensions AS (SELECT name, version, pos FROM unnest($3::text[], $4::text[]) WITH ORDINALITY AS q(name,version,pos)),
 available_versions AS (
 SELECT v.name::text AS name, v.version FROM pg_catalog.pg_available_extension_versions v
 JOIN wanted_extensions w ON v.name::text = w.name AND v.version = w.version
), available_defaults AS (
 SELECT a.name::text AS name, a.default_version FROM pg_catalog.pg_available_extensions a
 JOIN wanted_extensions w ON a.name::text = w.name
)
SELECT db.oid, current_database()::text, current_setting('server_version_num')::integer,
 transaction_timestamp(), session_user::text, current_user::text,
 ` + recoveryDatabasePropertiesSQL + `,
 (SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname !~ '^pg_'
 AND c.relkind IN ('r','p','v','m','S','f','c')),
 EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND c.relname='controller_identity'),
 COALESCE((SELECT jsonb_agg(jsonb_build_object('name',q.name,'present',r.oid IS NOT NULL,'can_login',r.rolcanlogin)
 ORDER BY q.pos) FROM wanted_roles q LEFT JOIN pg_catalog.pg_roles r ON r.rolname::text=q.name),'[]'::jsonb),
 COALESCE((SELECT jsonb_agg(jsonb_build_object('name',q.name,'present',t.oid IS NOT NULL)
 ORDER BY q.pos) FROM wanted_spaces q LEFT JOIN pg_catalog.pg_tablespace t ON t.spcname::text=q.name),'[]'::jsonb),
 COALESCE((SELECT jsonb_agg(jsonb_build_object('name',q.name,'source_version',q.version,
 'exact_version_available', EXISTS(SELECT 1 FROM available_versions v WHERE v.name=q.name AND v.version=q.version),
 'installed_version', e.extversion, 'installed_schema', n.nspname, 'default_version', a.default_version)
 ORDER BY q.pos) FROM wanted_extensions q
 LEFT JOIN pg_catalog.pg_extension e ON e.extname::text=q.name
 LEFT JOIN pg_catalog.pg_namespace n ON n.oid=e.extnamespace
 LEFT JOIN available_defaults a ON a.name=q.name),'[]'::jsonb)
FROM db`

func restoreSourceCatalog(m recovery.Manifest) (string, *recovery.DatabaseCatalog) {
	if m.Snapshot.Dependencies == nil {
		return "legacy_unobserved", nil
	}
	if m.Snapshot.Dependencies.Catalog == nil {
		return "unavailable", nil
	}
	return "observed", m.Snapshot.Dependencies.Catalog
}

func compareRestoreProperties(source, target recovery.DatabaseProperties) []RestoreProperty {
	out := []RestoreProperty{
		{Name: "owner", Source: source.Owner, Target: target.Owner},
		{Name: "encoding", Source: source.Encoding, Target: target.Encoding},
		{Name: "collation", Source: source.Collation, Target: target.Collation},
		{Name: "ctype", Source: source.CType, Target: target.CType},
		{Name: "locale_provider", Source: source.LocaleProvider, Target: target.LocaleProvider},
		{Name: "locale", Source: source.Locale, Target: target.Locale},
		{Name: "collation_version", Source: source.CollationVersion, Target: target.CollationVersion},
		{Name: "default_tablespace", Source: source.DefaultTablespace, Target: target.DefaultTablespace},
	}
	for i := range out {
		switch {
		// PostgreSQL stores no provider-specific locale for libc; LC_COLLATE
		// and LC_CTYPE are observed separately. Do not turn an expected
		// absence into missing compatibility evidence.
		case out[i].Name == "locale" && source.LocaleProvider == "c" && target.LocaleProvider == "c" &&
			out[i].Source == "" && out[i].Target == "":
			out[i].State = "not_applicable"
		case out[i].Source == "" || out[i].Target == "":
			out[i].State = "unknown"
		case out[i].Source == out[i].Target:
			out[i].State = "equal"
		default:
			out[i].State = "different"
		}
	}
	return out
}

func readRestoreTarget(ctx context.Context, tx pgx.Tx, source *recovery.DatabaseCatalog) (*RestoreTarget, error) {
	var roles, spaces, extensions, versions []string
	if source != nil {
		roles, spaces = source.ReferencedRoles, source.Tablespaces
		for _, e := range source.Extensions {
			extensions, versions = append(extensions, e.Name), append(versions, e.Version)
		}
	}
	var t RestoreTarget
	var login, role string
	dest := []any{&t.DatabaseOID, &t.Database, &t.PostgreSQLVersion, &t.ObservedAt, &login, &role}
	dest = append(dest, databasePropertyDestinations(&t.DatabaseProperties)...)
	dest = append(dest, &t.NonSystemRelations, &t.ControllerIdentityRelation, &t.Roles, &t.Tablespaces, &t.Extensions)
	if err := tx.QueryRow(ctx, restoreTargetSQL, roles, spaces, extensions, versions).Scan(dest...); err != nil {
		return nil, diagnostic.Wrap("recovery.preview.target_catalog", err)
	}
	t.ObservedAt = t.ObservedAt.UTC()
	t.Connection = recoveryConnectionObservation(tx.Conn(), login, role)
	if source == nil {
		// Unknown source inventory does not mean there were no dependencies.
		t.Roles, t.Tablespaces, t.Extensions = nil, nil, nil
	}
	return &t, nil
}

// PreviewRecoveryTarget inspects the bundle before connecting to an
// independently supplied target (a config produced by pgx.ParseConfig).
// It never opens a Store, runs native restore, uses archive credentials,
// reaches foreign servers, installs dependencies or activates a writer.
// If target observation fails, return the inspected source and causal
// diagnostic, not invented target values. Revalidation is necessary
// before any subsequent authorized mutation.
func PreviewRecoveryTarget(ctx context.Context, path string, target *pgx.ConnConfig) (RestorePreview, error) {
	m, err := recovery.Inspect(ctx, path)
	if err != nil {
		return RestorePreview{}, err
	}
	return PreviewVerifiedRecoveryTarget(ctx, m, target, nil, nil)
}

// PreviewVerifiedRecoveryTarget reuses target preflight when a trusted local
// caller has already verified the exact archive and needs its private material.
// The manifest supplies catalog names only, never connection settings.
// This is still an observation, not a restore or writer-activation capability.
func PreviewVerifiedRecoveryTarget(ctx context.Context, m recovery.Manifest, target *pgx.ConnConfig, native *RestoreNativeProfile, selection *RestoreClusterSelection) (RestorePreview, error) {
	state, source := restoreSourceCatalog(m)
	var sourceCluster *recovery.ClusterObservation
	if m.Snapshot.Dependencies != nil {
		sourceCluster = m.Snapshot.Dependencies.Cluster
	}
	preview := RestorePreview{Source: m, SourceCatalogState: state, ClusterComparison: recovery.CompareCluster(m.Snapshot.Dependencies, nil)}
	if target == nil {
		return preview, diagnostic.Known("recovery.preview.target", "configuration", errors.New("explicit target connection configuration is required"))
	}
	conn, err := pgx.ConnectConfig(ctx, target.Copy())
	if err != nil {
		return preview, diagnostic.Wrap("recovery.preview.connect_target", err)
	}
	defer conn.Close(context.Background())
	t, err := observeRestoreTargetWith(ctx, conn, source, func(tx pgx.Tx, target *RestoreTarget) error {
		roles, spaces := clusterNames(source, target, selection, sourceCluster)
		var err error
		preview.Cluster, err = observeRestoreCluster(ctx, tx, roles, spaces, readClusterObservation)
		return err
	})
	if err != nil {
		preview.Cluster = nil
		return preview, err
	}
	preview.Target = t
	preview.ClusterComparison = recovery.CompareCluster(m.Snapshot.Dependencies, preview.Cluster)
	if source != nil {
		preview.Properties = compareRestoreProperties(source.DatabaseProperties, t.DatabaseProperties)
	}
	if native != nil {
		observation, err := observeNativeRestoreConnection(ctx, conn, t, *native)
		if err != nil {
			d := diagnostic.Describe(err)
			observation = RestoreNativeObservation{State: "failed", ObservedAt: time.Now().UTC(), Stage: d.Stage, Class: d.Class, SQLState: d.SQLState, ExitCode: nativeExitCode(err), cause: err}
		}
		preview.Native = &observation
		if ctx.Err() != nil {
			return preview, diagnostic.Wrap("recovery.preview.native_canceled", ctx.Err())
		}
	}
	return preview, nil
}

// observeRestoreTarget is shared by advisory preview and explicit restore
// execution. Neither opens a Store or applies migrations.
func observeRestoreTarget(ctx context.Context, conn *pgx.Conn, source *recovery.DatabaseCatalog) (*RestoreTarget, error) {
	return observeRestoreTargetWith(ctx, conn, source, nil)
}

func observeRestoreTargetWith(ctx context.Context, conn *pgx.Conn, source *recovery.DatabaseCatalog, observe func(pgx.Tx, *RestoreTarget) error) (*RestoreTarget, error) {
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, diagnostic.Wrap("recovery.preview.begin", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SET LOCAL search_path = pg_catalog"); err != nil {
		return nil, diagnostic.Wrap("recovery.preview.search_path", err)
	}
	t, err := readRestoreTarget(ctx, tx, source)
	if err != nil {
		return nil, err
	}
	if observe != nil {
		if err := observe(tx, t); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, diagnostic.Wrap("recovery.preview.end", err)
	}
	return t, nil
}
