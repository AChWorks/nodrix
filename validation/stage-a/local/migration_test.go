// Isolated forward schema and retained-data recovery proof, not a product schema.
package local

import (
	"path/filepath"
	"testing"
)

func TestSQLiteMigrationRecovery(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "live.db")
	backup := filepath.Join(dir, "before.db")
	d := dbOpen(t, live)
	_, e := d.Exec("CREATE TABLE receipts(id TEXT PRIMARY KEY,state TEXT NOT NULL); INSERT INTO receipts VALUES('old-op','verified'); PRAGMA user_version=1")
	must(t, e)
	_, e = d.Exec("VACUUM INTO ?", backup)
	must(t, e)
	tx, e := d.Begin()
	must(t, e)
	_, e = tx.Exec("ALTER TABLE receipts ADD COLUMN fence INTEGER NOT NULL DEFAULT 1")
	must(t, e)
	_, e = tx.Exec("PRAGMA user_version=2")
	must(t, e)
	_, e = tx.Exec("INSERT INTO missing_table VALUES(1)")
	require(t, e != nil, "fault injection failed")
	must(t, tx.Rollback())
	var ver int
	must(t, d.QueryRow("PRAGMA user_version").Scan(&ver))
	require(t, ver == 1, "failed migration advanced schema")
	var cols int
	must(t, d.QueryRow("SELECT count(*) FROM pragma_table_info('receipts')").Scan(&cols))
	require(t, cols == 2, "failed migration left DDL")
	tx, e = d.Begin()
	must(t, e)
	_, e = tx.Exec("ALTER TABLE receipts ADD COLUMN fence INTEGER NOT NULL DEFAULT 1; PRAGMA user_version=2")
	must(t, e)
	must(t, tx.Commit())
	must(t, d.Close())
	d = dbOpen(t, live)
	defer d.Close()
	var state string
	var fence int
	must(t, d.QueryRow("SELECT state,fence FROM receipts WHERE id='old-op'").Scan(&state, &fence))
	must(t, d.QueryRow("PRAGMA user_version").Scan(&ver))
	require(t, ver == 2 && state == "verified" && fence == 1, "migration lost retained state")
	old := dbOpen(t, backup)
	defer old.Close()
	must(t, old.QueryRow("PRAGMA user_version").Scan(&ver))
	must(t, old.QueryRow("SELECT state FROM receipts WHERE id='old-op'").Scan(&state))
	require(t, ver == 1 && state == "verified", "compatible backup not restored")
	t.Log("actual SQLite failed migration rollback, forward migration/reopen and compatible pre-upgrade backup PASS")
}
