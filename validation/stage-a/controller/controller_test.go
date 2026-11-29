// Bounded product-local PostgreSQL experiment; not runtime code or a final schema.
package controller

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func check(t *testing.T, ok bool, msg string) {
	t.Helper()
	if !ok {
		t.Fatal(msg)
	}
}

func TestControllerStore(t *testing.T) {
	dsn, mode := os.Getenv("NODRIX_LAB_DSN"), os.Getenv("NODRIX_LAB_MODE")
	if dsn == "" {
		t.Skip("requires a private task-owned PostgreSQL cluster")
	}
	check(t, mode == "fresh" || mode == "restore", "explicit fixture mode required")
	root := os.Getenv("NODRIX_LAB_ROOT")
	check(t, filepath.IsAbs(root), "task root must be absolute")
	_, err := os.Stat(filepath.Join(root, "SCOPE"))
	must(t, err)
	cfg, err := pgx.ParseConfig(dsn)
	must(t, err)
	rel, err := filepath.Rel(root, cfg.Host)
	must(t, err)
	parts := strings.Split(rel, string(os.PathSeparator))
	check(t, len(parts) == 2 && strings.HasPrefix(parts[0], "pg-") && strings.Contains(parts[0], "-run.") && parts[1] == "s" && len(cfg.Fallbacks) == 0, "not a private fixture socket")
	info, err := os.Stat(cfg.Host)
	must(t, err)
	check(t, info.IsDir() && info.Mode().Perm() == 0700, "fixture socket not private")
	check(t, strings.HasPrefix(cfg.Database, "nodrix_stage_a_controller") && cfg.User == "nodrix_stage_a_app", "not a fixture database/role")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	a, err := pgx.ConnectConfig(ctx, cfg)
	must(t, err)
	defer a.Close(context.Background())
	b, err := pgx.ConnectConfig(ctx, cfg)
	must(t, err)
	defer b.Close(context.Background())
	var ver, dbname string
	var super bool
	must(t, a.QueryRow(ctx, "SELECT current_setting('server_version'),current_database(),rolsuper FROM pg_roles WHERE rolname=current_user").Scan(&ver, &dbname, &super))
	check(t, dbname == cfg.Database && !super, "unexpected server database or privileged role")
	var foreignConnect bool
	must(t, a.QueryRow(ctx, "SELECT has_database_privilege(current_user,'nodrix_stage_a_foreign','CONNECT')").Scan(&foreignConnect))
	check(t, !foreignConnect, "fixture role can connect to the unrelated database")
	t.Logf("PostgreSQL %s, %s, dedicated non-superuser role", ver, mode)

	if mode == "fresh" {
		_, err = a.Exec(ctx, `CREATE TABLE jobs(id text PRIMARY KEY, node text NOT NULL, state text NOT NULL, generation bigint NOT NULL DEFAULT 0);
  CREATE TABLE receipts(op text PRIMARY KEY REFERENCES jobs(id), generation bigint NOT NULL, result text NOT NULL);
  CREATE TABLE grants(actor text PRIMARY KEY, allowed boolean NOT NULL);
  CREATE TABLE settings(id text PRIMARY KEY, value bigint NOT NULL);
  CREATE TABLE evidence(id text PRIMARY KEY, actor text NOT NULL, value bigint NOT NULL);
  INSERT INTO jobs(id,node,state) VALUES('op-a','node-a','pending'),('op-b','node-b','pending');
  INSERT INTO grants VALUES('owner',true),('delegate',false);
  INSERT INTO settings VALUES('policy',1)`)
		must(t, err)
		// Independent database connections, holding two overlapping transactions:
		// one locked row cannot be claimed by a second worker, but another row can.
		x, err := a.Begin(ctx)
		must(t, err)
		defer x.Rollback(ctx)
		var first, second string
		must(t, x.QueryRow(ctx, "SELECT id FROM jobs WHERE state='pending' ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED").Scan(&first))
		y, err := b.Begin(ctx)
		must(t, err)
		defer y.Rollback(ctx)
		must(t, y.QueryRow(ctx, "SELECT id FROM jobs WHERE state='pending' ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED").Scan(&second))
		check(t, first == "op-a" && second == "op-b", "conflicting claims or blocked disjoint job")
		for _, p := range []struct {
			tx pgx.Tx
			id string
		}{{x, first}, {y, second}} {
			tag, err := p.tx.Exec(ctx, "UPDATE jobs SET state='claimed',generation=generation+1 WHERE id=$1 AND state='pending'", p.id)
			must(t, err)
			check(t, tag.RowsAffected() == 1, "claim was not exclusive")
			must(t, p.tx.Commit(ctx))
		}
		var n int
		must(t, a.QueryRow(ctx, "SELECT count(*) FROM jobs WHERE state='claimed' AND generation=1").Scan(&n))
		check(t, n == 2, "claims not durable")
		// Recheck generation in the state/receipt transaction. A stale ack has no effect.
		finish := func(op string, gen int64) (bool, error) {
			tx, err := a.Begin(ctx)
			if err != nil {
				return false, err
			}
			defer tx.Rollback(ctx)
			tag, err := tx.Exec(ctx, "UPDATE jobs SET state='done' WHERE id=$1 AND generation=$2 AND state='claimed'", op, gen)
			if err != nil {
				return false, err
			}
			if tag.RowsAffected() != 1 {
				return false, nil
			}
			_, err = tx.Exec(ctx, "INSERT INTO receipts VALUES($1,$2,'verified')", op, gen)
			if err != nil {
				return false, err
			}
			return true, tx.Commit(ctx)
		}
		ok, err := finish(first, 0)
		must(t, err)
		check(t, !ok, "stale generation admitted")
		ok, err = finish(first, 1)
		must(t, err)
		check(t, ok, "valid receipt not committed")
		ok, err = finish(first, 1)
		must(t, err)
		check(t, !ok, "duplicate ack applied twice")
		ok, err = finish(second, 1)
		must(t, err)
		check(t, ok, "second job not completed")
		// Roll back a product-local policy change if its accountable evidence conflicts.
		change := func(actor, id string, value int64) error {
			tx, err := b.Begin(ctx)
			if err != nil {
				return err
			}
			defer tx.Rollback(ctx)
			var allow bool
			if err = tx.QueryRow(ctx, "SELECT allowed FROM grants WHERE actor=$1 FOR UPDATE", actor).Scan(&allow); err != nil {
				return err
			}
			if !allow {
				return errors.New("denied")
			}
			if _, err = tx.Exec(ctx, "UPDATE settings SET value=$1 WHERE id='policy'", value); err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, "INSERT INTO evidence VALUES($1,$2,$3)", id, actor, value); err != nil {
				return err
			}
			return tx.Commit(ctx)
		}
		err = change("delegate", "ev-denied", 10)
		check(t, err != nil && err.Error() == "denied", "delegate bypass")
		must(t, change("owner", "ev-1", 10000))
		err = change("owner", "ev-1", 22)
		var pgerr *pgconn.PgError
		check(t, errors.As(err, &pgerr) && pgerr.Code == "23505", "expected receipt uniqueness conflict")
		var value int64
		must(t, a.QueryRow(ctx, "SELECT value FROM settings WHERE id='policy'").Scan(&value))
		check(t, value == 10000, "failed receipt did not roll back setting")
		_, err = a.Exec(ctx, "UPDATE grants SET allowed=true WHERE actor='delegate'")
		must(t, err)
		must(t, change("delegate", "ev-2", 123))
		// Actual database migration failure rolls back DDL, not just row writes.
		tx, err := a.Begin(ctx)
		must(t, err)
		defer tx.Rollback(ctx)
		_, err = tx.Exec(ctx, "ALTER TABLE jobs ADD COLUMN diagnostic text")
		must(t, err)
		_, err = tx.Exec(ctx, "INSERT INTO nonexistent_stage_a_table VALUES(1)")
		check(t, err != nil, "migration fault absent")
		must(t, tx.Rollback(ctx))
		must(t, a.QueryRow(ctx, "SELECT count(*) FROM information_schema.columns WHERE table_schema='public' AND table_name='jobs' AND column_name='diagnostic'").Scan(&n))
		check(t, n == 0, "failed migration left schema changes")
		_, err = a.Exec(ctx, "ALTER TABLE jobs ADD COLUMN diagnostic text NOT NULL DEFAULT ''")
		must(t, err)
		t.Log("two simultaneous row claims, generation-aware atomic receipt, live policy, transactional DDL rollback and forward migration PASS")
	}
	// On a new connection and after native restore, verify complete retained state.
	var jobs, receipts, evidence, cols int
	var value int64
	must(t, a.QueryRow(ctx, "SELECT count(*) FROM jobs WHERE state='done' AND generation=1").Scan(&jobs))
	must(t, a.QueryRow(ctx, "SELECT count(*) FROM receipts WHERE generation=1 AND result='verified'").Scan(&receipts))
	must(t, a.QueryRow(ctx, "SELECT count(*) FROM evidence").Scan(&evidence))
	must(t, a.QueryRow(ctx, "SELECT value FROM settings WHERE id='policy'").Scan(&value))
	must(t, a.QueryRow(ctx, "SELECT count(*) FROM information_schema.columns WHERE table_schema='public' AND table_name='jobs' AND column_name='diagnostic'").Scan(&cols))
	check(t, jobs == 2 && receipts == 2 && evidence == 2 && value == 123 && cols == 1, "retained data or schema incorrect")
	t.Log("retained jobs, receipts, settings, audit-shaped evidence and schema PASS")
}
