package controller

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

func TestRecoveryClusterNames(t *testing.T) {
	target := &RestoreTarget{Connection: recovery.DatabaseConnection{Login: "login", EffectiveRole: "effective"}, DatabaseProperties: recovery.DatabaseProperties{Owner: "owner", DefaultTablespace: "default"}}
	source := &recovery.DatabaseCatalog{ReferencedRoles: []string{"source", "login"}, Tablespaces: []string{"source", "default"}}
	selected := &RestoreClusterSelection{Roles: []string{"selected", "source"}, Tablespaces: []string{"selected", "source"}}
	roles, spaces := clusterNames(source, target, selected)
	if !reflect.DeepEqual(roles, []string{"effective", "login", "owner", "selected", "source"}) || !reflect.DeepEqual(spaces, []string{"default", "selected", "source"}) {
		t.Fatal("wrong scoped names", roles, spaces)
	}
	roles, spaces = clusterNames(nil, target, nil)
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
	var got *RestoreClusterObservation
	target, err := observeRestoreTargetWith(ctx, conn, source, func(tx pgx.Tx, target *RestoreTarget) error {
		roles, spaces := clusterNames(source, target, selection)
		got, err = observeRestoreCluster(ctx, tx, roles, spaces, readRestoreCluster)
		return err
	})
	if err != nil || target == nil || got == nil || got.State != "observed" {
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
		i := slices.IndexFunc(got.Roles, func(r RestoreClusterRole) bool { return r.Name == want.name })
		if i < 0 || got.Roles[i].Requested != want.requested || (got.Roles[i].Attributes != nil) != want.present || (want.present && got.Roles[i].Attributes.Login != want.login) {
			t.Fatal("incorrect role evidence", want.name, got.Roles)
		}
	}
	if slices.ContainsFunc(got.Roles, func(r RestoreClusterRole) bool { return r.Name == "fixture_recovery_unrelated_member" }) {
		t.Fatal("unrelated reverse membership exposed")
	}
	for _, want := range [][2]string{{"fixture_app", "fixture_recovery_storage"}, {"fixture_recovery_storage", "fixture_recovery_storage_parent"}, {"fixture_recovery_selected", "fixture_recovery_reader"}} {
		i := slices.IndexFunc(got.Memberships, func(m RestoreClusterMembership) bool { return m.Member == want[0] && m.Role == want[1] })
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
	i := slices.IndexFunc(got.Tablespaces, func(s RestoreClusterSpace) bool { return s.Name == "fixture_recovery_space" })
	if i < 0 || got.Tablespaces[i].Owner == nil || got.Tablespaces[i].RoleCreate == nil || !*got.Tablespaces[i].RoleCreate || got.Tablespaces[i].LoginCreate == nil || !*got.Tablespaces[i].LoginCreate {
		t.Fatal("inherited tablespace privilege not observed", got.Tablespaces)
	}
	i = slices.IndexFunc(got.Tablespaces, func(s RestoreClusterSpace) bool { return s.Name == "missing space 'quoted" })
	if i < 0 || got.Tablespaces[i].Owner != nil || got.Tablespaces[i].RoleCreate != nil || got.Tablespaces[i].LoginCreate != nil {
		t.Fatal("missing tablespace fabricated attributes", got.Tablespaces)
	}
	// A real SQL error aborts only the optional savepoint, not the target
	// observation. No fixture-wide privileges or production objects change.
	target, err = observeRestoreTargetWith(ctx, conn, source, func(tx pgx.Tx, target *RestoreTarget) error {
		got, err = observeRestoreCluster(ctx, tx, nil, nil, func(ctx context.Context, tx pgx.Tx, _, _ []string) (*RestoreClusterObservation, error) {
			_, err := tx.Exec(ctx, "SELECT 1/0")
			return nil, err
		})
		return err
	})
	if err != nil || target == nil || got == nil || got.State != "unavailable" || got.Unavailable == nil || got.Unavailable.SQLState != "22012" || got.Roles != nil || got.Memberships != nil || got.Tablespaces != nil {
		t.Fatal("optional failure erased target or invented cluster evidence", err, got)
	}
	t.Log("RESTORE_CLUSTER_SCOPE_AND_INHERITED_PRIVILEGE_PASS optional_savepoint_rollback=true")
}
