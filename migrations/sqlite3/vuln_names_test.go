// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"database/sql"
	"path/filepath"
	"testing"

	migrate "github.com/rubenv/sql-migrate"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
)

// Migration 019 gives a stored vulnerability's fields their full names, with
// its ID and times as they were, and Down gives the short ones back. Another
// type of property is left alone.
func TestVulnNamesMigrationKeepsData(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "v.db")+"?_pragma=foreign_keys(ON)")
	require.NoError(t, err, "opening the database")
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)

	src := migrate.EmbedFileSystemMigrationSource{FileSystem: Migrations(), Root: "/"}
	_, err = migrate.ExecMax(db, "sqlite3", src, migrate.Up, 18)
	require.NoError(t, err, "migrating to 018")
	_, err = db.Exec(`INSERT INTO fqdn(fqdn) VALUES ('www.example.com')`)
	require.NoError(t, err)

	const before = `{"id":"CVE-2019-00001","category":"","source":"","data_source":"NVD","desc":"a flaw","enum":"CVE","ref":"https://vulns.example/1"}`
	const after = `{"id":"CVE-2019-00001","category":"","source":"","data_source":"NVD","description":"a flaw","enumeration":"CVE","reference":"https://vulns.example/1"}`
	const other = `{"property_name":"note","property_value":"x","desc":"kept"}`
	const was = "2026-12-01 00:00:00.000"
	for ttype, content := range map[string]string{"vulnproperty": before, "simpleproperty": other} {
		_, err := db.Exec(`INSERT INTO entity_tag(created_at, updated_at, entity_id, ttype_id, property_name,
			property_value, content) SELECT ?, ?, max(entity_id), (SELECT id FROM tag_type_lu WHERE name = ?), ?, 'v', ?
			FROM entity`, was, was, ttype, ttype, content)
		require.NoError(t, err)
	}
	stored := func(ttype, want string) {
		t.Helper()
		var content, seen string
		require.NoError(t, db.QueryRow(`SELECT content, updated_at FROM entity_tag WHERE property_name = ?`,
			ttype).Scan(&content, &seen))
		require.JSONEq(t, want, content)
		require.Equal(t, was, seen)
	}

	_, err = migrate.ExecMax(db, "sqlite3", src, migrate.Up, 1)
	require.NoError(t, err, "migrating to 019")
	stored("vulnproperty", after)
	stored("simpleproperty", other)

	_, err = migrate.ExecMax(db, "sqlite3", src, migrate.Down, 1)
	require.NoError(t, err, "migrating back to 018")
	stored("vulnproperty", before)
	stored("simpleproperty", other)
}
