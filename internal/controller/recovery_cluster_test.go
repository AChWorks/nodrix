package controller

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

func TestRecoveryClusterNames(t *testing.T) {
	target := &RestoreTarget{Connection: recovery.DatabaseConnection{Login: "login", EffectiveRole: "effective"}, DatabaseProperties: recovery.DatabaseProperties{Owner: "owner", DefaultTablespace: "default"}}
	source := &recovery.DatabaseCatalog{ReferencedRoles: []string{"source", "login"}, Tablespaces: []string{"source", "default"}}
	selected := &RestoreClusterSelection{Roles: []string{"selected", "source"}, Tablespaces: []string{"selected", "source"}}
	roles, spaces := clusterNames(source, target, selected, nil)
	if !reflect.DeepEqual(roles, []string{"effective", "login", "owner", "selected", "source"}) || !reflect.DeepEqual(spaces, []string{"default", "selected", "source"}) {
		t.Fatal("wrong scoped names", roles, spaces)
	}
	roles, spaces = clusterNames(nil, target, nil, nil)
	if !reflect.DeepEqual(roles, []string{"effective", "login", "owner"}) || !reflect.DeepEqual(spaces, []string{"default"}) {
		t.Fatal("legacy invented source scope")
	}
	if !reflect.DeepEqual(source.ReferencedRoles, []string{"source", "login"}) || !reflect.DeepEqual(selected.Roles, []string{"selected", "source"}) {
		t.Fatal("mutated caller inputs")
	}
}

func TestRestoreClusterObservation(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_RECOVERY_PREVIEW_DSN")
	if dsn == "" {
		t.Skip("requires private recovery preview database")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_recovery_preview" || !filepath.IsAbs(cfg.Host) {
		t.Fatal("requires dedicated local preview database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal("fixture connection failed")
	}
	defer conn.Close(ctx)
	source := &recovery.DatabaseCatalog{ReferencedRoles: []string{"fixture_app"}, Tablespaces: []string{"fixture_recovery_space"}}
	selection := &RestoreClusterSelection{Roles: []string{"fixture_recovery_selected", "missing role 'quoted"}, Tablespaces: []string{"missing space 'quoted"}}
	var got *recovery.ClusterObservation
	target, err := observeRestoreTargetWith(ctx, conn, source, func(tx pgx.Tx, target *RestoreTarget) error {
		roles, spaces := clusterNames(source, target, selection, nil)
		got, err = observeRestoreCluster(ctx, tx, roles, spaces, readClusterObservation)
		return err
	})
	if err != nil || target == nil || got == nil || got.State != "observed" || got.CatalogBasis != "repeatable_read_snapshot" || got.PrivilegeBasis != "native_evaluation_not_snapshot_bound" {
		t.Fatal("cluster observation failed", err, got)
	}
	for _, want := range []struct {
		name      string
		requested bool
		present   bool
		login     bool
	}{
		{"fixture_app", true, true, true}, {"fixture_recovery_storage", false, true, false}, {"fixture_recovery_storage_parent", false, true, false}, {"fixture_recovery_selected", true, true, false}, {"fixture_recovery_reader", false, true, false}, {"missing role 'quoted", true, false, false},
	} {
		i := slices.IndexFunc(got.Roles, func(r recovery.ClusterRole) bool { return r.Name == want.name })
		if i < 0 || got.Roles[i].Requested != want.requested || (got.Roles[i].Attributes != nil) != want.present || (want.present && got.Roles[i].Attributes.Login != want.login) {
			t.Fatal("incorrect role evidence", want.name, got.Roles)
		}
	}
	if slices.ContainsFunc(got.Roles, func(r recovery.ClusterRole) bool { return r.Name == "fixture_recovery_unrelated_member" }) {
		t.Fatal("unrelated reverse membership exposed")
	}
	for _, want := range [][2]string{{"fixture_app", "fixture_recovery_storage"}, {"fixture_recovery_storage", "fixture_recovery_storage_parent"}, {"fixture_recovery_selected", "fixture_recovery_reader"}} {
		i := slices.IndexFunc(got.Memberships, func(m recovery.ClusterMembership) bool { return m.Member == want[0] && m.Role == want[1] })
		if i < 0 || got.Memberships[i].Grantor == "" || got.Memberships[i].Admin {
			t.Fatal("missing direct grant", want)
		}
		m := got.Memberships[i]
		if target.PostgreSQLVersion >= 160000 {
			if m.Inherit == nil || !*m.Inherit || m.Set == nil || !*m.Set {
				t.Fatal("per-grant flags missing", m)
			}
		} else if m.Inherit != nil || m.Set != nil {
			t.Fatal("invented per-grant flags", m)
		}
	}
	i := slices.IndexFunc(got.Tablespaces, func(s recovery.ClusterSpace) bool { return s.Name == "fixture_recovery_space" })
	if i < 0 || !got.Tablespaces[i].Present || got.Tablespaces[i].Owner == nil || got.Tablespaces[i].RoleCreate == nil || !*got.Tablespaces[i].RoleCreate || got.Tablespaces[i].LoginCreate == nil || !*got.Tablespaces[i].LoginCreate {
		t.Fatal("inherited tablespace privilege not observed", got.Tablespaces)
	}
	i = slices.IndexFunc(got.Tablespaces, func(s recovery.ClusterSpace) bool { return s.Name == "missing space 'quoted" })
	if i < 0 || got.Tablespaces[i].Present || got.Tablespaces[i].Owner != nil || got.Tablespaces[i].RoleCreate != nil || got.Tablespaces[i].LoginCreate != nil {
		t.Fatal("missing tablespace fabricated attributes", got.Tablespaces)
	}
	// A real SQL error aborts only the optional savepoint, not the target
	// observation. No fixture-wide privileges or production objects change.
	target, err = observeRestoreTargetWith(ctx, conn, source, func(tx pgx.Tx, target *RestoreTarget) error {
		got, err = observeRestoreCluster(ctx, tx, nil, nil, func(ctx context.Context, tx pgx.Tx, _, _ []string) (*recovery.ClusterObservation, error) {
			_, err := tx.Exec(ctx, "SELECT 1/0")
			return nil, err
		})
		return err
	})
	if err != nil || target == nil || got == nil || got.State != "unavailable" || got.Unavailable == nil || got.Unavailable.SQLState != "22012" || got.Roles != nil || got.Memberships != nil || got.Tablespaces != nil || got.CatalogBasis != "" || got.PrivilegeBasis != "" {
		t.Fatal("optional failure erased target or invented cluster evidence", err, got)
	}
	t.Log("RESTORE_CLUSTER_SCOPE_AND_INHERITED_PRIVILEGE_PASS optional_savepoint_rollback=true")
}

// Only the private recovery harness opts in to this mutation. Both
// tablespaces and the grant are dedicated to this one experiment.
func TestRestoreClusterConcurrentCatalog(t *testing.T) {
	if os.Getenv("NODRIX_TEST_RECOVERY_CLUSTER_MUTATION") != "1" {
		t.Skip("requires disposable recovery cluster mutation fixture")
	}
	cfg, err := pgx.ParseConfig(os.Getenv("NODRIX_TEST_RECOVERY_PREVIEW_DSN"))
	if err != nil || cfg.Database != "nodrix_stage_b_test_recovery_preview" || cfg.User != "fixture_app" || len(cfg.Fallbacks) != 0 {
		t.Fatal("requires dedicated recovery preview connection")
	}
	folder := filepath.Dir(cfg.Host)
	root := filepath.Dir(folder)
	if filepath.Base(cfg.Host) != "pgsock" || filepath.Base(folder) != "target" ||
		filepath.Dir(root) != "/tmp" || !strings.HasPrefix(filepath.Base(root), "nodrix-recovery-test-") {
		t.Fatal("requires private fixture socket path")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// Use a separate known fixture-admin Unix-socket session. No privileged
	// product observation or source/archive-derived credentials.
	adminCfg := cfg.Copy()
	adminCfg.User, adminCfg.Password = "fixture_admin", ""
	admin, err := pgx.ConnectConfig(ctx, adminCfg)
	if err != nil {
		t.Fatal("fixture admin connection failed")
	}
	defer admin.Close(ctx)
	for _, pair := range [][2]string{{"fixture_recovery_mvcc_space", "mvcc-space"}, {"fixture_recovery_mvcc_drop", "mvcc-drop"}} {
		var location, owner string
		if err := admin.QueryRow(ctx, "SELECT pg_tablespace_location(oid), pg_get_userbyid(spcowner) FROM pg_catalog.pg_tablespace WHERE spcname=$1", pair[0]).Scan(&location, &owner); err != nil || location != filepath.Join(folder, pair[1]) || owner != "fixture_admin" {
			t.Fatal("missing exact disposable tablespace identity")
		}
	}
	openRole := func() *pgx.Conn {
		t.Helper()
		conn, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			t.Fatal("fixture connection failed")
		}
		if _, err := conn.Exec(ctx, "SET ROLE fixture_recovery_mvcc_role"); err != nil {
			conn.Close(ctx)
			t.Fatal("select fixture role failed")
		}
		return conn
	}
	source := &recovery.DatabaseCatalog{Tablespaces: []string{"fixture_recovery_mvcc_space", "fixture_recovery_mvcc_drop"}}
	hasParent := func(o *recovery.ClusterObservation) bool {
		return slices.ContainsFunc(o.Memberships, func(m recovery.ClusterMembership) bool {
			return m.Member == "fixture_recovery_mvcc_role" && m.Role == "fixture_recovery_mvcc_parent"
		})
	}
	space := func(o *recovery.ClusterObservation, name string) recovery.ClusterSpace {
		t.Helper()
		i := slices.IndexFunc(o.Tablespaces, func(s recovery.ClusterSpace) bool { return s.Name == name })
		if i < 0 {
			t.Fatal("missing requested tablespace", name)
		}
		return o.Tablespaces[i]
	}
	var got *recovery.ClusterObservation
	// Qualify the initial privileges in a separate completed session.
	// Do not prime the reader's native ACL caches for these tablespaces:
	// the experiment changes the catalog before its first evaluation.
	before := openRole()
	defer before.Close(ctx)
	_, err = observeRestoreTargetWith(ctx, before, source, func(tx pgx.Tx, target *RestoreTarget) error {
		roles, spaces := clusterNames(source, target, nil, nil)
		got, err = observeRestoreCluster(ctx, tx, roles, spaces, readClusterObservation)
		return err
	})
	if err != nil || got == nil || got.State != "observed" || !hasParent(got) {
		t.Fatal("fixture initial membership absent", err, got)
	}
	initial := space(got, "fixture_recovery_mvcc_space")
	if initial.LoginCreate == nil || !*initial.LoginCreate || initial.RoleCreate == nil || !*initial.RoleCreate {
		t.Fatal("fixture initial inherited privileges absent", initial)
	}
	if err := before.Close(ctx); err != nil {
		t.Fatal("initial fixture session did not close", err)
	}
	conn := openRole()
	defer conn.Close(ctx)
	got = nil
	target, err := observeRestoreTargetWith(ctx, conn, source, func(tx pgx.Tx, target *RestoreTarget) error {
		// The base observation has established the Repeatable Read snapshot.
		roles, spaces := clusterNames(source, target, nil, nil)
		// Commit a membership change and remove a dedicated unused tablespace
		// after the reader snapshot was established, before the second read.
		if _, err := admin.Exec(ctx, "REVOKE fixture_recovery_mvcc_parent FROM fixture_recovery_mvcc_role"); err != nil {
			return err
		}
		if _, err := admin.Exec(ctx, "DROP TABLESPACE fixture_recovery_mvcc_drop"); err != nil {
			return err
		}
		got, err = observeRestoreCluster(ctx, tx, roles, spaces, readClusterObservation)
		return err
	})
	if err != nil || target == nil || got == nil || got.State != "partial" || got.CatalogBasis != "repeatable_read_snapshot" || got.PrivilegeBasis != "native_evaluation_not_snapshot_bound" || !hasParent(got) {
		encoded, _ := json.Marshal(got)
		t.Fatal("snapshot/privilege boundary not retained", err, string(encoded))
	}
	if target.Connection.Login != "fixture_app" || target.Connection.EffectiveRole != "fixture_recovery_mvcc_role" {
		t.Fatal("fixture roles not distinct")
	}
	retained, dropped := space(got, "fixture_recovery_mvcc_space"), space(got, "fixture_recovery_mvcc_drop")
	if !retained.Present || retained.Owner == nil || retained.LoginCreate == nil || !*retained.LoginCreate || retained.RoleCreate == nil || *retained.RoleCreate {
		t.Fatal("native privilege change not distinguished from snapshot membership", retained)
	}
	if !dropped.Present || dropped.Owner == nil || dropped.LoginCreate != nil || dropped.RoleCreate != nil {
		t.Fatal("snapshot-present dropped object did not retain unavailable native privileges", dropped)
	}
	encoded, err := json.Marshal(dropped)
	if err != nil || !strings.Contains(string(encoded), `"login_create":null`) || !strings.Contains(string(encoded), `"effective_role_create":null`) {
		t.Fatal("unavailable privileges not explicit in report")
	}
	encoded, err = json.Marshal(retained)
	if err != nil || !strings.Contains(string(encoded), `"effective_role_create":false`) {
		t.Fatal("false privilege not explicit in report")
	}
	// A new snapshot sees the committed catalog changes, not a fabricated
	// previous graph. Native false remains different from an absent object.
	target, err = observeRestoreTargetWith(ctx, conn, source, func(tx pgx.Tx, target *RestoreTarget) error {
		roles, spaces := clusterNames(source, target, nil, nil)
		got, err = observeRestoreCluster(ctx, tx, roles, spaces, readClusterObservation)
		return err
	})
	if err != nil || target == nil || got.State != "observed" || hasParent(got) || space(got, "fixture_recovery_mvcc_drop").Present {
		t.Fatal("new snapshot did not observe committed catalog changes", err, got)
	}
	t.Log("RESTORE_CLUSTER_CONCURRENT_CATALOG_PASS snapshot_grant_retained=true native_login_true_current_role_false=true dropped_privileges_null=true fresh_snapshot_reconciled=true")

	// The database owner name must use the same explicit catalog rows.
	// Use a dedicated database and role, not the shared preview owner.
	ownerCfg := cfg.Copy()
	ownerCfg.Database = "nodrix_stage_b_test_recovery_owner"
	ownerConn, err := pgx.ConnectConfig(ctx, ownerCfg)
	if err != nil {
		t.Fatal("dedicated owner fixture unavailable")
	}
	defer ownerConn.Close(ctx)
	tx, err := ownerConn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	initialOwner, err := readRecoveryCatalog(ctx, tx)
	if err != nil || initialOwner.Owner != "fixture_recovery_mvcc_owner" {
		t.Fatal("dedicated initial owner mismatch", err)
	}
	if _, err := admin.Exec(ctx, "ALTER ROLE fixture_recovery_mvcc_owner RENAME TO fixture_recovery_mvcc_owner_renamed"); err != nil {
		t.Fatal("fixture owner rename failed", err)
	}
	sourceCatalog, err := readRecoveryCatalog(ctx, tx)
	if err != nil || sourceCatalog.Owner != "fixture_recovery_mvcc_owner" || !slices.Contains(sourceCatalog.ReferencedRoles, "fixture_recovery_mvcc_owner") || slices.Contains(sourceCatalog.ReferencedRoles, "fixture_recovery_mvcc_owner_renamed") {
		t.Fatal("source snapshot owner name changed", err, sourceCatalog)
	}
	destination, err := readRestoreTarget(ctx, tx, sourceCatalog)
	if err != nil || destination.DatabaseProperties.Owner != "fixture_recovery_mvcc_owner" {
		t.Fatal("destination snapshot owner name changed", err, destination)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	fresh, err := observeRestoreTarget(ctx, ownerConn, sourceCatalog)
	if err != nil || fresh.DatabaseProperties.Owner != "fixture_recovery_mvcc_owner_renamed" {
		t.Fatal("fresh owner snapshot not reconciled", err, fresh)
	}
	t.Log("RECOVERY_DATABASE_OWNER_SNAPSHOT_PASS old_owner_retained=true fresh_rename_observed=true")
}
