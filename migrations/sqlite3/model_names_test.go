// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"database/sql"
	"path/filepath"
	"testing"

	migrate "github.com/rubenv/sql-migrate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
)

// Migration 018 gives stored data the names of Open Asset Model v1.0.0: the
// same entities and edges, seen when they were, under the new names, and
// Down gives the earlier names back.
func TestModelNamesMigrationKeepsData(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "m.db")+"?_pragma=foreign_keys(ON)")
	require.NoError(t, err, "opening the database")
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)

	src := migrate.EmbedFileSystemMigrationSource{FileSystem: Migrations(), Root: "/"}
	_, err = migrate.ExecMax(db, "sqlite3", src, migrate.Up, 17)
	require.NoError(t, err, "migrating to 017")

	exec := func(q string, args ...any) {
		t.Helper()
		_, err := db.Exec(q, args...)
		require.NoError(t, err, q)
	}
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		require.NoError(t, db.QueryRow(q, args...).Scan(&n), q)
		return n
	}
	stored := func(table, insert string) int {
		t.Helper()
		exec(insert)
		return count(`SELECT max(entity_id) FROM entity WHERE table_name = ?`, table)
	}

	name := stored("fqdn", `INSERT INTO fqdn(fqdn) VALUES ('www.example.com')`)
	other := stored("fqdn", `INSERT INTO fqdn(fqdn) VALUES ('reports.example.com')`)
	contact := stored("contactrecord", `INSERT INTO contactrecord(discovered_at) VALUES ('AS64500')`)
	number := stored("autnumrecord", `INSERT INTO autnumrecord(handle, asn) VALUES ('AS64500', 64500)`)
	service := stored("service", `INSERT INTO service(unique_id, service_type) VALUES ('web', 'web')`)
	url := stored("url", `INSERT INTO url(raw_url, scheme) VALUES ('https://www.example.com/r', 'https')`)
	key := stored("identifier", `INSERT INTO identifier(unique_id, id_value, id_type) VALUES ('k:1', '1', 'k')`)
	cloud := stored("identifier", `INSERT INTO identifier(unique_id, id_value, id_type) VALUES ('a:1', '1', 'a')`)
	program := stored("account", `INSERT INTO account(unique_id, account_type) VALUES ('p:acme', 'bug_bounty_program')`)
	profile := stored("account", `INSERT INTO account(unique_id, account_type) VALUES ('g:acme', 'code_host')`)
	both := stored("account", `INSERT INTO account(unique_id, account_type) VALUES ('p:both', 'bug_bounty_program')`)
	bucket := stored("storagebucket", `INSERT INTO storagebucket(unique_id, bucket_name, bucket_exists)
		VALUES ('s3:acme', 'acme', 1)`)
	stored("streetaddress", `INSERT INTO streetaddress(street_address, city, country, attrs)
		VALUES ('1 Main St', 'Utica', 'US', '{"po_box":"3","gln":12}')`)
	exec(`INSERT INTO work_item(queue, key, kind) VALUES ('q', '1', 'StorageBucket')`)

	edge := func(label string, from, to int) int {
		t.Helper()
		exec(`INSERT INTO edge(etype_id, label, content, from_entity_id, to_entity_id)
			VALUES ((SELECT id FROM edge_type_lu WHERE name = 'simplerelation'), ?, json_object('label', ?), ?, ?)`,
			label, label, from, to)
		return count(`SELECT max(edge_id) FROM edge`)
	}
	edges := []struct {
		id          int
		before, now string
	}{
		{edge("registrant", number, contact), "registrant", "registrant_contact"},
		{edge("dmarc_reports_to", name, other), "dmarc_reports_to", "reports_to"},
		{edge("report_endpoint", service, url), "report_endpoint", "reports_to"},
		{edge("cloud_account", key, cloud), "cloud_account", "account_id"},
		{edge("account_id", name, cloud), "account_id", "account_id"},
		{edge("program_page", program, url), "program_page", "profile_page"},
		{edge("profile_page", profile, url), "profile_page", "profile_page"},
		{edge("username_seed", profile, name), "username_seed", "shares_username"},
		{edge("bucket", name, bucket), "bucket", "cloud_resource"},
		{edge("node", name, other), "node", "node"},
	}
	edge("program_page", both, url)
	edge("profile_page", both, url)
	exec(`UPDATE entity SET updated_at = '2020-01-01 00:00:00'`)
	exec(`UPDATE edge SET updated_at = '2020-01-01 00:00:00'`)
	entities, deletions := count(`SELECT count(*) FROM entity`), count(`SELECT deletions FROM graph_change`)

	labeled := func(id int, label string) bool {
		t.Helper()
		return count(`SELECT count(*) FROM edge WHERE edge_id = ? AND label = ?
			AND json_extract(content, '$.label') = ?`, id, label, label) == 1
	}

	_, err = migrate.ExecMax(db, "sqlite3", src, migrate.Up, 1)
	require.NoError(t, err, "migrating to 018")
	for _, e := range edges {
		assert.True(t, labeled(e.id, e.now), "%s should be %s", e.before, e.now)
	}
	assert.Equal(t, 1, count(`SELECT count(*) FROM edge WHERE from_entity_id = ?`, both),
		"an account with both pages keeps one relation to the page")
	assert.Equal(t, 1, count(`SELECT count(*) FROM entity e JOIN entity_type_lu t ON t.id = e.etype_id
		WHERE e.entity_id = ? AND t.name = 'cloudresource' AND e.table_name = 'cloudresource'`, bucket),
		"the bucket is the same entity, a cloud resource")
	assert.Equal(t, 1, count(`SELECT count(*) FROM cloudresource WHERE name = 'acme' AND resource_exists = 1`))
	assert.Equal(t, 1, count(`SELECT count(*) FROM streetaddress WHERE attrs = '{"po_box":"3"}'`))
	assert.Equal(t, 1, count(`SELECT count(*) FROM work_item WHERE kind = 'CloudResource'`))
	assert.Equal(t, entities, count(`SELECT count(*) FROM entity WHERE updated_at = '2020-01-01 00:00:00'`),
		"no asset is marked as seen by the migration")
	assert.Equal(t, 0, count(`SELECT count(*) FROM edge WHERE updated_at <> '2020-01-01 00:00:00'`),
		"no edge is marked as seen by the migration")
	assert.Equal(t, deletions+1, count(`SELECT deletions FROM graph_change`), "readers start over")

	added := stored("cloudresource", `INSERT INTO cloudresource(unique_id, name) VALUES ('gcs:acme', 'acme')`)
	assert.Equal(t, 1, count(`SELECT count(*) FROM entity e JOIN entity_type_lu t ON t.id = e.etype_id
		WHERE e.entity_id = ? AND t.name = 'cloudresource'`, added), "the triggers write the renamed type")
	exec(`UPDATE streetaddress SET building = 'B'`)
	assert.Equal(t, 1, count(`SELECT count(*) FROM entity WHERE table_name = 'streetaddress'
		AND updated_at > '2021'`), "an address seen again is marked as seen")

	_, err = migrate.ExecMax(db, "sqlite3", src, migrate.Down, 1)
	require.NoError(t, err, "migrating back to 017")
	for _, e := range edges {
		assert.True(t, labeled(e.id, e.before), "%s should be %s again", e.now, e.before)
	}
	assert.Equal(t, 1, count(`SELECT count(*) FROM storagebucket WHERE bucket_name = 'acme' AND bucket_exists = 1`))
}
