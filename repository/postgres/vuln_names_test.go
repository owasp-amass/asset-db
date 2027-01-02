// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"database/sql"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
	pgmigrations "github.com/owasp-amass/asset-db/migrations/postgres"
	"github.com/owasp-amass/asset-db/repository/postgres/testhelpers"
	migrate "github.com/rubenv/sql-migrate"
	"github.com/stretchr/testify/require"
)

// Migration 052 gives a stored vulnerability's fields their full names, with
// its times as they were, and Down gives the short ones back. Another type of
// property is left alone.
func TestVulnNamesMigrationKeepsData(t *testing.T) {
	ctx := context.Background()
	container, err := testhelpers.CreatePostgresContainer(ctx)
	require.NoError(t, err, "starting PostgreSQL")
	defer func() { _ = container.Terminate(ctx) }()

	db, err := sql.Open("pgx", container.ConnectionString)
	require.NoError(t, err, "opening the database")
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)

	src := migrate.EmbedFileSystemMigrationSource{FileSystem: pgmigrations.Migrations(), Root: "/"}
	_, err = migrate.ExecMax(db, "postgres", src, migrate.Up, 51)
	require.NoError(t, err, "migrating to 051")

	const before = `{"id":"CVE-2019-00001","source":"","data_source":"NVD","desc":"a flaw","enum":"CVE","ref":"https://vulns.example/1"}`
	const after = `{"id":"CVE-2019-00001","source":"","data_source":"NVD","description":"a flaw","enumeration":"CVE","reference":"https://vulns.example/1"}`
	const other = `{"property_name":"note","property_value":"x","desc":"kept"}`
	var owner int64
	require.NoError(t, db.QueryRow(`SELECT public.fqdn_upsert_entity_json('{"name":"www.example.com"}')`).Scan(&owner))
	seen := map[string]string{}
	for ttype, content := range map[string]string{"vulnproperty": before, "simpleproperty": other} {
		_, err := db.Exec(`SELECT public.entity_tag_upsert($1, $2::text, $2::text, 'v', $3::text::jsonb)`, owner, ttype,
			content)
		require.NoError(t, err)
	}
	stored := func(ttype, want string) {
		t.Helper()
		var content, updated string
		require.NoError(t, db.QueryRow(`SELECT content::text, updated_at::text FROM public.entity_tag
			WHERE property_name = $1`, ttype).Scan(&content, &updated))
		require.JSONEq(t, want, content)
		if first := seen[ttype]; first != "" {
			require.Equal(t, first, updated)
		}
		seen[ttype] = updated
	}
	stored("vulnproperty", before)
	stored("simpleproperty", other)

	_, err = migrate.ExecMax(db, "postgres", src, migrate.Up, 1)
	require.NoError(t, err, "migrating to 052")
	stored("vulnproperty", after)
	stored("simpleproperty", other)

	_, err = migrate.ExecMax(db, "postgres", src, migrate.Down, 1)
	require.NoError(t, err, "migrating back to 051")
	stored("vulnproperty", before)
	stored("simpleproperty", other)
}
