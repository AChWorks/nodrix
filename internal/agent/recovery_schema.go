package agent

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// Validate required native table structure against the runtime's actual
// version-specific DDL, using a transient empty in-memory reference. Do
// not duplicate schema definitions or compare formatting of CREATE SQL.
// Column order matters for existing positional INSERTs. Require canonical
// column/PK layout, unique keys and foreign keys; additional indexes need
// not match. Ordinary runtime startup and schema migration are unchanged.
// This is structural compatibility, not replay of historical operations.
func validateOfflineStructure(ctx context.Context, actual *sql.Tx, definition string) (err error) {
	ref, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return sqliteFailure("agent.recovery.schema_reference", err)
	}
	defer func() { err = errors.Join(err, sqliteFailure("agent.recovery.schema_reference_close", ref.Close())) }()
	ref.SetMaxOpenConns(1)
	if _, err := ref.ExecContext(ctx, definition); err != nil {
		return sqliteFailure("agent.recovery.schema_reference", err)
	}
	tables, err := schemaFacts(ctx, ref, "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
	if err != nil {
		return sqliteFailure("agent.recovery.schema_reference", err)
	}
	for _, table := range tables {
		var exists bool
		if err := actual.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)", table).Scan(&exists); err != nil {
			return sqliteFailure("agent.recovery.schema_tables", err)
		}
		if !exists {
			return diagnostic.Known("agent.recovery.schema_tables", "validation", errors.New("required Agent SQLite table missing: "+table))
		}
		for _, check := range []struct {
			stage, query string
			exact        bool
		}{
			{"columns", `SELECT json_array(name,upper(type),"notnull",dflt_value,pk,hidden)
FROM pragma_table_xinfo(?) ORDER BY cid`, true},
			{"unique_keys", `SELECT json_group_array(json_array(k.name,upper(k.coll),k."desc") ORDER BY k.seqno)
FROM pragma_index_list(?) i JOIN pragma_index_xinfo(i.name) k
WHERE i."unique"=1 AND i.partial=0 AND k."key"=1 GROUP BY i.name ORDER BY 1`, false},
			{"foreign_keys", `SELECT json_group_array(json_array(f.seq,f."table",f."from",f."to",f.on_update,f.on_delete,f.match) ORDER BY f.seq)
FROM pragma_foreign_key_list(?) f GROUP BY f.id ORDER BY 1`, false},
		} {
			want, err := schemaFacts(ctx, ref, check.query, table)
			if err != nil {
				return sqliteFailure("agent.recovery.schema_reference."+check.stage, err)
			}
			got, err := schemaFacts(ctx, actual, check.query, table)
			if err != nil {
				return sqliteFailure("agent.recovery.schema_actual."+check.stage, err)
			}
			matches := true
			if check.exact {
				matches = slices.Equal(want, got)
			} else {
				for _, fact := range want {
					matches = matches && slices.Contains(got, fact)
				}
			}
			if !matches {
				// table/stage come solely from our own canonical DDL and
				// fixed queries, never from the archived schema or values.
				return diagnostic.Known("agent.recovery.schema_"+check.stage, "validation", errors.New("incompatible required Agent SQLite "+check.stage+" in "+table))
			}
		}
	}
	return nil
}

type schemaFactQuery interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func schemaFacts(ctx context.Context, q schemaFactQuery, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []string
	for rows.Next() {
		var fact string
		if err := rows.Scan(&fact); err != nil {
			return nil, err
		}
		result = append(result, fact)
	}
	return result, rows.Err()
}

// The monitoring metadata was introduced additively. Historical journals
// without it remain restorable if they never contained a managed probe.
// A present object must have the canonical structure, not merely its name.
func journalOfflineDefinition(ctx context.Context, tx *sql.Tx, version int) (string, error) {
	definition := schema
	present, err := nativeMigrationNamespace(ctx, tx, version)
	if err != nil {
		return "", err
	}
	if present {
		definition += nativeMigrationSchema
	}
	if journalSchemaBound(version) {
		definition += writerBindingSchema
	}
	// An older journal can legitimately lack the optional remote-update
	// metadata. A present object must have the canonical structure.
	var updateKind string
	updateErr := tx.QueryRowContext(ctx, "SELECT type FROM sqlite_schema WHERE name='agent_update_admissions' COLLATE NOCASE").Scan(&updateKind)
	if updateErr == nil {
		if updateKind != "table" {
			return "", diagnostic.Known("agent.recovery.update_metadata", "validation", errors.New("remote update metadata object is not a table"))
		}
		definition += updateSchema
	} else if !errors.Is(updateErr, sql.ErrNoRows) {
		return "", updateErr
	}
	// Optional additive resolution metadata requires its parent admission.
	var resolutionKind string
	resolutionErr := tx.QueryRowContext(ctx, "SELECT type FROM sqlite_schema WHERE name='agent_update_resolutions' COLLATE NOCASE").Scan(&resolutionKind)
	if resolutionErr == nil {
		if resolutionKind != "table" || updateErr != nil {
			return "", diagnostic.Known("agent.recovery.update_resolution", "validation", errors.New("remote update resolution lacks its canonical admission metadata"))
		}
		definition += updateResolutionSchema
	} else if !errors.Is(resolutionErr, sql.ErrNoRows) {
		return "", resolutionErr
	}
	var kind string
	err = tx.QueryRowContext(ctx, "SELECT type FROM sqlite_schema WHERE name='probe_config_state' COLLATE NOCASE").Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		var count int
		if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM resources WHERE key>=? AND key<? AND (managed=1 OR spec IS NOT NULL)", "probe:", "probe;").Scan(&count); err != nil {
			return "", err
		}
		if count != 0 {
			return "", diagnostic.Known("agent.recovery.probe_metadata", "validation", errors.New("managed probe history lacks configuration metadata"))
		}
		return definition, nil
	}
	if err != nil {
		return "", err
	}
	if kind != "table" {
		return "", diagnostic.Known("agent.recovery.probe_metadata", "validation", errors.New("monitoring metadata object is not a table"))
	}
	return definition + probeSchema, nil
}
