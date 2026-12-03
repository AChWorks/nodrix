package controller

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

func TestRestorePropertyObservation(t *testing.T) {
	got := compareRestoreProperties(
		recovery.DatabaseProperties{Owner: "source", Encoding: "UTF8", Collation: "C"},
		recovery.DatabaseProperties{Owner: "target", Encoding: "UTF8", Collation: "C", LocaleProvider: "c"})
	for _, tc := range []struct{ field, state string }{{"owner", "different"}, {"encoding", "equal"}, {"collation", "equal"}, {"locale_provider", "unknown"}, {"locale", "unknown"}} {
		i := slices.IndexFunc(got, func(p RestoreProperty) bool { return p.Name == tc.field })
		if i < 0 || got[i].State != tc.state {
			t.Fatal("incorrect property observation", tc.field)
		}
	}
	for _, tc := range []struct {
		m     recovery.Manifest
		state string
	}{
		{recovery.Manifest{Version: recovery.LegacyFormatVersion}, "legacy_unobserved"},
		{recovery.Manifest{Version: recovery.FormatVersion, Snapshot: recovery.Snapshot{Dependencies: &recovery.DependencyInventory{CatalogUnavailable: &recovery.InventoryFailure{Class: "database_error"}}}}, "unavailable"},
		{recovery.Manifest{Version: recovery.FormatVersion, Snapshot: recovery.Snapshot{Dependencies: &recovery.DependencyInventory{Catalog: &recovery.DatabaseCatalog{}}}}, "observed"},
	} {
		state, cat := restoreSourceCatalog(tc.m)
		if state != tc.state || (cat != nil) != (tc.state == "observed") {
			t.Fatal("incorrect source inventory state")
		}
	}
}

func TestRestoreLocaleProviderApplicability(t *testing.T) {
	for _, tc := range []struct {
		name, sourceProvider, targetProvider, sourceLocale, targetLocale, want string
	}{
		{"libc both absent", "c", "c", "", "", "not_applicable"},
		{"legacy provider unknown", "", "c", "", "", "unknown"},
		{"icu missing", "i", "i", "", "", "unknown"},
		{"builtin missing", "b", "b", "", "", "unknown"},
		{"different providers", "c", "i", "", "", "unknown"},
		{"unexpected one-sided libc locale", "c", "c", "", "en-US", "unknown"},
		{"different explicit locale", "i", "i", "en-US", "fr-FR", "different"},
		{"equal explicit locale", "i", "i", "en-US", "en-US", "equal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := compareRestoreProperties(
				recovery.DatabaseProperties{LocaleProvider: tc.sourceProvider, Locale: tc.sourceLocale},
				recovery.DatabaseProperties{LocaleProvider: tc.targetProvider, Locale: tc.targetLocale})
			i := slices.IndexFunc(got, func(p RestoreProperty) bool { return p.Name == "locale" })
			if i < 0 || got[i].State != tc.want {
				t.Fatalf("incorrect locale observation: %+v; want %s", got, tc.want)
			}
		})
	}
	// A non-applicable provider locale never hides other property differences.
	got := compareRestoreProperties(
		recovery.DatabaseProperties{LocaleProvider: "c", Collation: "C", CType: "C"},
		recovery.DatabaseProperties{LocaleProvider: "c", Collation: "en_US.UTF-8", CType: "en_US.UTF-8"})
	for _, name := range []string{"collation", "ctype"} {
		i := slices.IndexFunc(got, func(p RestoreProperty) bool { return p.Name == name })
		if i < 0 || got[i].State != "different" {
			t.Fatal("libc collation difference lost", name)
		}
	}
}

func TestRestorePreviewInspectsBeforeConnect(t *testing.T) {
	path := filepath.Join(t.TempDir(), "damaged.zip")
	if err := os.WriteFile(path, []byte("not a recovery artifact"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgx.ParseConfig("host=127.0.0.1 port=5432 user=fixture dbname=fixture sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	called := false
	cfg.DialFunc = func(context.Context, string, string) (net.Conn, error) {
		called = true
		return nil, errors.New("unexpected dial")
	}
	p, err := PreviewRecoveryTarget(context.Background(), path, cfg)
	if err == nil || called || p.Target != nil || p.Source.Version != 0 {
		t.Fatal("unverified archive caused target access or a successful preview")
	}
}

// The existing private recovery fixture exercises genuine extension
// metadata. Use synthetic requested names/versions only for the negative
// cases; do not install packages on the test host or create fake extensions.
func TestRestoreTargetExtensionAvailability(t *testing.T) {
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
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SET LOCAL search_path = pg_catalog"); err != nil {
		t.Fatal(err)
	}
	const missingVersion = "fixture-nonexistent-version"
	const missingExtension = "fixture extension 'not-installed"
	cat := &recovery.DatabaseCatalog{
		ReferencedRoles: []string{"fixture_app", "fixture role 'absent"},
		Tablespaces:     []string{"pg_default", "fixture space 'absent"},
		Extensions: []recovery.ExtensionReference{
			{Name: "plpgsql", Version: missingVersion},
			{Name: missingExtension, Version: "1"},
		},
	}
	got, err := readRestoreTarget(ctx, tx, cat)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(got.Extensions, func(e RestoreExtension) bool { return e.Name == "plpgsql" })
	if i < 0 || got.Extensions[i].ExactVersionAvailable || got.Extensions[i].InstalledVersion == nil ||
		got.Extensions[i].DefaultVersion == nil || *got.Extensions[i].InstalledVersion == missingVersion {
		t.Fatal("missing version confused with existing extension or default")
	}
	i = slices.IndexFunc(got.Extensions, func(e RestoreExtension) bool { return e.Name == missingExtension })
	if i < 0 || got.Extensions[i].ExactVersionAvailable || got.Extensions[i].InstalledVersion != nil || got.Extensions[i].DefaultVersion != nil {
		t.Fatal("missing extension observation incorrect")
	}
	i = slices.IndexFunc(got.Roles, func(r RestoreRole) bool { return r.Name == "fixture role 'absent" })
	if i < 0 || got.Roles[i].Present || got.Roles[i].CanLogin != nil {
		t.Fatal("missing role observation incorrect")
	}
	i = slices.IndexFunc(got.Tablespaces, func(s RestoreTablespace) bool { return s.Name == "fixture space 'absent" })
	if i < 0 || got.Tablespaces[i].Present {
		t.Fatal("missing tablespace observation incorrect")
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Log("RESTORE_TARGET_REFERENCE_NEGATIVES_PASS exact_version_absence=true quoted_names_bound=true")
}
