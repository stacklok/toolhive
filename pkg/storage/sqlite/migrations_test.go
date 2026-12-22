// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package sqlite

import (
	"database/sql"
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/database"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/skills"
)

func TestMigrationsApply(t *testing.T) {
	t.Parallel()
	dbPath := filepath.Join(t.TempDir(), "test.db")

	db, err := Open(t.Context(), dbPath)
	require.NoError(t, err)
	defer db.Close()

	// Verify all expected tables exist.
	tables := []string{
		"entries", "installed_skills", "skill_dependencies", "oci_tags",
		"installed_plugins", "plugin_dependencies",
	}
	for _, table := range tables {
		var name string
		err := db.DB().QueryRow(
			"SELECT name FROM sqlite_master WHERE type='table' AND name=?", table,
		).Scan(&name)
		assert.NoError(t, err, "table %q should exist", table)
	}
}

func TestMigrationsIdempotent(t *testing.T) {
	t.Parallel()
	dbPath := filepath.Join(t.TempDir(), "test.db")

	// First open applies migrations.
	db1, err := Open(t.Context(), dbPath)
	require.NoError(t, err)
	require.NoError(t, db1.Close())

	// Second open should succeed without errors (migrations already applied).
	db2, err := Open(t.Context(), dbPath)
	require.NoError(t, err)
	defer db2.Close()

	// Verify tables still exist after re-opening.
	var count int
	err = db2.DB().QueryRow(
		"SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN (" +
			"'entries', 'installed_skills', 'skill_dependencies', 'oci_tags', " +
			"'installed_plugins', 'plugin_dependencies')",
	).Scan(&count)
	require.NoError(t, err)
	assert.Equal(t, 6, count)
}

func TestMigrationsSchemaConstraints(t *testing.T) {
	t.Parallel()
	dbPath := filepath.Join(t.TempDir(), "test.db")

	db, err := Open(t.Context(), dbPath)
	require.NoError(t, err)
	defer db.Close()

	// Insert a valid entry first.
	_, err = db.DB().Exec(`INSERT INTO entries (entry_type, name) VALUES ('skill', 'test-skill')`)
	require.NoError(t, err)

	// Verify CHECK constraint on installed_skills.scope rejects invalid values.
	_, err = db.DB().Exec(`INSERT INTO installed_skills (entry_id, scope) VALUES (1, 'invalid')`)
	assert.Error(t, err, "CHECK constraint should reject invalid scope")

	// Verify CHECK constraint on installed_skills.status rejects invalid values.
	_, err = db.DB().Exec(`INSERT INTO installed_skills (entry_id, scope, status) VALUES (1, 'user', 'bogus')`)
	assert.Error(t, err, "CHECK constraint should reject invalid status")

	// Verify valid values are accepted.
	_, err = db.DB().Exec(`INSERT INTO installed_skills (entry_id, scope, status) VALUES (1, 'user', 'installed')`)
	assert.NoError(t, err, "valid scope and status should be accepted")

	// Insert a plugin entry sharing the same name as a skill — proves the
	// entries UNIQUE(entry_type, name) constraint permits cross-type reuse.
	_, err = db.DB().Exec(`INSERT INTO entries (entry_type, name) VALUES ('plugin', 'test-skill')`)
	assert.NoError(t, err, "a plugin entry may share a name with a skill entry (different entry_type)")

	// Verify CHECK constraint on installed_plugins.scope rejects invalid values.
	_, err = db.DB().Exec(`INSERT INTO installed_plugins (entry_id, scope) VALUES (1, 'invalid')`)
	assert.Error(t, err, "CHECK constraint should reject invalid plugin scope")

	// Verify CHECK constraint on installed_plugins.status rejects invalid values.
	_, err = db.DB().Exec(`INSERT INTO installed_plugins (entry_id, scope, status) VALUES (1, 'user', 'bogus')`)
	assert.Error(t, err, "CHECK constraint should reject invalid plugin status")

	// Verify valid plugin values are accepted.
	_, err = db.DB().Exec(`INSERT INTO installed_plugins (entry_id, scope, status) VALUES (1, 'user', 'installed')`)
	assert.NoError(t, err, "valid plugin scope and status should be accepted")
}

// tableExists reports whether a table with the given name exists in the
// database's sqlite_master.
func tableExists(t *testing.T, db *sql.DB, table string) bool {
	t.Helper()
	var name string
	err := db.QueryRow(
		"SELECT name FROM sqlite_master WHERE type='table' AND name=?", table,
	).Scan(&name)
	if err == nil {
		return true
	}
	require.ErrorIs(t, err, sql.ErrNoRows, "unexpected error checking table %q", table)
	return false
}

// newGooseProvider builds a goose provider over the embedded migrations,
// mirroring the construction in migrations.go so tests can drive Up/DownTo.
func newGooseProvider(t *testing.T, db *sql.DB) *goose.Provider {
	t.Helper()
	migrationFS, err := fs.Sub(embedMigrations, "migrations")
	require.NoError(t, err)
	provider, err := goose.NewProvider(database.DialectSQLite3, db, migrationFS)
	require.NoError(t, err)
	return provider
}

// TestMigrations_ManagedFlagAppliesOverPriorState verifies migration 003 adds
// installed_skills.managed with a default of 0 (false) so rows created by an
// earlier version of the schema (001/002) are not implicitly "managed" once
// the column appears.
func TestMigrations_ManagedFlagAppliesOverPriorState(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "test.db")

	db, err := Open(ctx, dbPath)
	require.NoError(t, err)
	defer db.Close()

	provider := newGooseProvider(t, db.DB())

	// Roll back to just after migration 002, before "managed" existed.
	_, err = provider.DownTo(ctx, 2)
	require.NoError(t, err)

	_, err = db.DB().Exec(`INSERT INTO entries (entry_type, name) VALUES ('skill', 'pre-migration-skill')`)
	require.NoError(t, err)
	_, err = db.DB().Exec(`INSERT INTO installed_skills (entry_id, scope) VALUES (1, 'user')`)
	require.NoError(t, err)

	// Re-apply Up: migration 003 adds the column to the pre-existing row.
	_, err = provider.Up(ctx)
	require.NoError(t, err)

	var managed int
	err = db.DB().QueryRow(`SELECT managed FROM installed_skills WHERE entry_id = 1`).Scan(&managed)
	require.NoError(t, err)
	assert.Equal(t, 0, managed, "a row created before migration 003 must default to unmanaged")

	// Down for 003 removes the column without disturbing 001/002 tables.
	_, err = provider.DownTo(ctx, 2)
	require.NoError(t, err)
	var count int
	err = db.DB().QueryRow(
		`SELECT COUNT(*) FROM pragma_table_info('installed_skills') WHERE name = 'managed'`,
	).Scan(&count)
	require.NoError(t, err)
	assert.Equal(t, 0, count, "managed column should be dropped by 003 Down")
	assert.True(t, tableExists(t, db.DB(), "installed_skills"), "installed_skills table itself must remain")
}

// TestMigrations_SigstoreBundleAppliesOverPriorState verifies migration 004
// adds installed_skills.sigstore_bundle defaulting to NULL, so rows created by
// an earlier schema read back as unsigned (nil bundle) once the column appears.
func TestMigrations_SigstoreBundleAppliesOverPriorState(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "test.db")

	db, err := Open(ctx, dbPath)
	require.NoError(t, err)
	defer db.Close()

	provider := newGooseProvider(t, db.DB())

	// Roll back to just after migration 003, before "sigstore_bundle" existed.
	_, err = provider.DownTo(ctx, 3)
	require.NoError(t, err)

	_, err = db.DB().Exec(`INSERT INTO entries (entry_type, name) VALUES ('skill', 'pre-migration-skill')`)
	require.NoError(t, err)
	_, err = db.DB().Exec(`INSERT INTO installed_skills (entry_id, scope) VALUES (1, 'user')`)
	require.NoError(t, err)

	// Re-apply Up: migration 004 adds the column to the pre-existing row.
	_, err = provider.Up(ctx)
	require.NoError(t, err)

	var bundle []byte
	err = db.DB().QueryRow(`SELECT sigstore_bundle FROM installed_skills WHERE entry_id = 1`).Scan(&bundle)
	require.NoError(t, err)
	assert.Nil(t, bundle, "a row created before migration 004 must default to a NULL bundle")

	// Down for 004 removes the column without disturbing earlier tables.
	_, err = provider.DownTo(ctx, 3)
	require.NoError(t, err)
	var count int
	err = db.DB().QueryRow(
		`SELECT COUNT(*) FROM pragma_table_info('installed_skills') WHERE name = 'sigstore_bundle'`,
	).Scan(&count)
	require.NoError(t, err)
	assert.Equal(t, 0, count, "sigstore_bundle column should be dropped by 004 Down")
	assert.True(t, tableExists(t, db.DB(), "installed_skills"), "installed_skills table itself must remain")
}

// TestMigrations_DownDropsPluginTables verifies that goose's Down for migration
// 002 drops the plugin tables (installed_plugins, plugin_dependencies) while
// leaving migration 001's tables (entries, installed_skills, skill_dependencies,
// oci_tags) intact. This satisfies the #5526 "migration up/down" exit gate.
func TestMigrations_DownDropsPluginTables(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "test.db")

	// Open runs all migrations up (001 + 002).
	db, err := Open(ctx, dbPath)
	require.NoError(t, err)
	defer db.Close()

	// Both plugin tables exist after Up.
	require.True(t, tableExists(t, db.DB(), "installed_plugins"), "installed_plugins should exist after Up")
	require.True(t, tableExists(t, db.DB(), "plugin_dependencies"), "plugin_dependencies should exist after Up")

	// Roll back ONLY migration 002 (DownTo version 1), leaving 001 applied.
	provider := newGooseProvider(t, db.DB())
	_, err = provider.DownTo(ctx, 1)
	require.NoError(t, err)

	// 002's tables are gone.
	assert.False(t, tableExists(t, db.DB(), "installed_plugins"), "installed_plugins should be dropped by 002 Down")
	assert.False(t, tableExists(t, db.DB(), "plugin_dependencies"), "plugin_dependencies should be dropped by 002 Down")

	// 001's tables remain, proving 002's Down does not drop 001's tables.
	for _, table := range []string{"entries", "installed_skills", "skill_dependencies", "oci_tags"} {
		assert.True(t, tableExists(t, db.DB(), table), "table %q should remain after 002 Down", table)
	}

	// Re-applying Up re-creates the plugin tables (idempotent round-trip).
	_, err = provider.Up(ctx)
	require.NoError(t, err)
	assert.True(t, tableExists(t, db.DB(), "installed_plugins"), "installed_plugins should exist after re-Up")
	assert.True(t, tableExists(t, db.DB(), "plugin_dependencies"), "plugin_dependencies should exist after re-Up")
}

// TestMigrations_PluginManagedFlagAppliesOverPriorState verifies migration
// 005 adds installed_plugins.managed with a default of 0 (false) so rows
// created by an earlier schema (002–004) are not implicitly "managed" once
// the column appears.
func TestMigrations_PluginManagedFlagAppliesOverPriorState(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "test.db")

	db, err := Open(ctx, dbPath)
	require.NoError(t, err)
	defer db.Close()

	provider := newGooseProvider(t, db.DB())

	// Roll back to just after migration 004, before plugin "managed" existed.
	_, err = provider.DownTo(ctx, 4)
	require.NoError(t, err)

	_, err = db.DB().Exec(`INSERT INTO entries (entry_type, name) VALUES ('plugin', 'pre-migration-plugin')`)
	require.NoError(t, err)
	_, err = db.DB().Exec(`INSERT INTO installed_plugins (entry_id, scope) VALUES (1, 'user')`)
	require.NoError(t, err)

	_, err = provider.Up(ctx)
	require.NoError(t, err)

	var managed int
	err = db.DB().QueryRow(`SELECT managed FROM installed_plugins WHERE entry_id = 1`).Scan(&managed)
	require.NoError(t, err)
	assert.Equal(t, 0, managed, "a row created before migration 005 must default to unmanaged")

	_, err = provider.DownTo(ctx, 4)
	require.NoError(t, err)
	var count int
	err = db.DB().QueryRow(
		`SELECT COUNT(*) FROM pragma_table_info('installed_plugins') WHERE name = 'managed'`,
	).Scan(&count)
	require.NoError(t, err)
	assert.Equal(t, 0, count, "managed column should be dropped by 005 Down")
	assert.True(t, tableExists(t, db.DB(), "installed_plugins"), "installed_plugins table itself must remain")
}

// TestMigrations_PluginSigstoreBundleAppliesOverPriorState verifies migration
// 006 adds installed_plugins.sigstore_bundle defaulting to NULL, so rows
// created by an earlier schema read back as unsigned (nil bundle) once the
// column appears.
func TestMigrations_PluginSigstoreBundleAppliesOverPriorState(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "test.db")

	db, err := Open(ctx, dbPath)
	require.NoError(t, err)
	defer db.Close()

	provider := newGooseProvider(t, db.DB())

	// Roll back to just after migration 005, before plugin "sigstore_bundle" existed.
	_, err = provider.DownTo(ctx, 5)
	require.NoError(t, err)

	_, err = db.DB().Exec(`INSERT INTO entries (entry_type, name) VALUES ('plugin', 'pre-migration-plugin')`)
	require.NoError(t, err)
	_, err = db.DB().Exec(`INSERT INTO installed_plugins (entry_id, scope) VALUES (1, 'user')`)
	require.NoError(t, err)

	// Re-apply Up: migration 006 adds the column to the pre-existing row.
	_, err = provider.Up(ctx)
	require.NoError(t, err)

	var bundle []byte
	err = db.DB().QueryRow(`SELECT sigstore_bundle FROM installed_plugins WHERE entry_id = 1`).Scan(&bundle)
	require.NoError(t, err)
	assert.Nil(t, bundle, "a row created before migration 006 must default to a NULL bundle")

	// Down for 006 removes the column without disturbing earlier tables.
	_, err = provider.DownTo(ctx, 5)
	require.NoError(t, err)
	var count int
	err = db.DB().QueryRow(
		`SELECT COUNT(*) FROM pragma_table_info('installed_plugins') WHERE name = 'sigstore_bundle'`,
	).Scan(&count)
	require.NoError(t, err)
	assert.Equal(t, 0, count, "sigstore_bundle column should be dropped by 006 Down")
	assert.True(t, tableExists(t, db.DB(), "installed_plugins"), "installed_plugins table itself must remain")
}

// TestMigrations_RooCodeClientRemovedFromPriorState verifies migration 007
// removes the roo-code client from installed_skills.client_apps in rows written
// by an earlier version, deletes rows that listed only roo-code, and leaves
// every other row as it was.
func TestMigrations_RooCodeClientRemovedFromPriorState(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "test.db")

	db, err := Open(ctx, dbPath)
	require.NoError(t, err)
	defer db.Close()

	provider := newGooseProvider(t, db.DB())

	// Roll back to just after migration 006, before roo-code was purged.
	_, err = provider.DownTo(ctx, 6)
	require.NoError(t, err)

	rows := []struct {
		name        string
		clientApps  any    // JSON passed to jsonb(), or nil for SQL NULL
		wantType    string // SQLite storage type: "blob" for JSONB, "null" for SQL NULL
		wantClients []string
		wantDeleted bool // a row left with no clients is deleted, with its entry
	}{
		{
			name:        "roo-code-in-middle",
			clientApps:  `["vscode","roo-code","claude-code","cursor"]`,
			wantType:    "blob",
			wantClients: []string{"vscode", "claude-code", "cursor"},
		},
		{
			name:        "roo-code-only",
			clientApps:  `["roo-code"]`,
			wantDeleted: true,
		},
		{
			name:        "without-roo-code",
			clientApps:  `["vscode","claude-code"]`,
			wantType:    "blob",
			wantClients: []string{"vscode", "claude-code"},
		},
		{
			// The store writes nil clients as a JSON null, not a SQL NULL.
			name:        "json-null",
			clientApps:  `null`,
			wantType:    "blob",
			wantClients: nil,
		},
		{
			name:        "sql-null",
			clientApps:  nil,
			wantType:    "null",
			wantClients: nil,
		},
	}
	for i, row := range rows {
		entryID := i + 1
		_, err = db.DB().Exec(`INSERT INTO entries (id, entry_type, name) VALUES (?, 'skill', ?)`, entryID, row.name)
		require.NoError(t, err)
		_, err = db.DB().Exec(
			`INSERT INTO installed_skills (entry_id, scope, client_apps) VALUES (?, 'user', jsonb(?))`,
			entryID, row.clientApps,
		)
		require.NoError(t, err)
	}

	store := NewSkillStore(db)
	assertMigrated := func(stage string) {
		for i, row := range rows {
			if row.wantDeleted {
				// An empty client list would mean "all detected clients" to
				// the skills service, so neither row nor entry may remain.
				var n int
				require.NoError(t, db.DB().QueryRow(
					`SELECT (SELECT COUNT(*) FROM installed_skills WHERE entry_id = ?)
					      + (SELECT COUNT(*) FROM entries WHERE id = ?)`, i+1, i+1,
				).Scan(&n), "%s: %s", stage, row.name)
				assert.Zero(t, n, "%s: %s row and entry deleted", stage, row.name)
				continue
			}
			var gotType string
			err := db.DB().QueryRow(
				`SELECT typeof(client_apps) FROM installed_skills WHERE entry_id = ?`, i+1,
			).Scan(&gotType)
			require.NoError(t, err, "%s: %s", stage, row.name)
			assert.Equal(t, row.wantType, gotType, "%s: %s storage type", stage, row.name)

			// assert.Equal tells an empty list apart from nil.
			got, err := store.Get(ctx, row.name, skills.ScopeUser, "")
			require.NoError(t, err, "%s: %s", stage, row.name)
			assert.Equal(t, row.wantClients, got.Clients, "%s: %s clients", stage, row.name)
		}
	}

	_, err = provider.Up(ctx)
	require.NoError(t, err)
	assertMigrated("first Up")

	// 007's Down is a no-op, so rolling back and re-applying runs its UPDATE
	// against already migrated rows. Up alone would skip it.
	_, err = provider.DownTo(ctx, 6)
	require.NoError(t, err)
	_, err = provider.Up(ctx)
	require.NoError(t, err)
	assertMigrated("second Up")
}
