// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
	pgmigrations "github.com/owasp-amass/asset-db/migrations/postgres"
	"github.com/owasp-amass/asset-db/repository/postgres/testhelpers"
	migrate "github.com/rubenv/sql-migrate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Migration 050 gives stored data the names of Open Asset Model v1.0.0: the
// same entities and edges, seen when they were, under the new names, and
// Down gives the earlier names back.
func TestModelNamesMigrationKeepsData(t *testing.T) {
	ctx := context.Background()
	container, err := testhelpers.CreatePostgresContainer(ctx)
	require.NoError(t, err, "starting PostgreSQL")
	defer func() { _ = container.Terminate(ctx) }()

	db, err := sql.Open("pgx", container.ConnectionString)
	require.NoError(t, err, "opening the database")
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)

	src := migrate.EmbedFileSystemMigrationSource{FileSystem: pgmigrations.Migrations(), Root: "/"}
	_, err = migrate.ExecMax(db, "postgres", src, migrate.Up, 49)
	require.NoError(t, err, "migrating to 049")

	exec := func(q string, args ...any) {
		t.Helper()
		_, err := db.Exec(q, args...)
		require.NoError(t, err, q)
	}
	count := func(q string, args ...any) int64 {
		t.Helper()
		var n int64
		require.NoError(t, db.QueryRow(q, args...).Scan(&n), q)
		return n
	}
	stored := func(table, record string) int64 {
		t.Helper()
		return count(fmt.Sprintf(`SELECT public.%s_upsert_entity_json($1::text::jsonb)`, table), record)
	}
	edge := func(label string, from, to int64) int64 {
		t.Helper()
		return count(`SELECT public.edge_upsert('simplerelation', $1::text, $2, $3,
			jsonb_build_object('label', $1::text))`, label, from, to)
	}

	name := stored("fqdn", `{"name":"www.example.com"}`)
	other := stored("fqdn", `{"name":"reports.example.com"}`)
	contact := stored("contactrecord", `{"discovered_at":"AS64500"}`)
	number := stored("autnumrecord", `{"handle":"AS64500","number":64500,"name":"ACME"}`)
	service := stored("service", `{"unique_id":"web","service_type":"web"}`)
	url := stored("url", `{"url":"https://www.example.com/r","scheme":"https","host":"www.example.com"}`)
	key := stored("identifier", `{"unique_id":"k:1","id":"1","id_type":"k"}`)
	cloud := stored("identifier", `{"unique_id":"a:1","id":"1","id_type":"a"}`)
	stored("identifier", `{"unique_id":"lei:X","id":"X","id_type":"lei","creation_date":"2013-07-24T14:15:00Z",
		"update_date":"2023-08-04T17:33:45Z"}`)
	program := stored("account", `{"unique_id":"p:acme","account_type":"bug_bounty_program"}`)
	profile := stored("account", `{"unique_id":"g:acme","account_type":"code_host"}`)
	both := stored("account", `{"unique_id":"p:both","account_type":"bug_bounty_program"}`)
	bucket := stored("storagebucket", `{"unique_id":"s3:acme","bucket_name":"acme","exists":true}`)
	stored("streetaddress", `{"address":"1 Main St","city":"Utica","country":"US","po_box":"3","gln":12}`)
	exec(`INSERT INTO public.work_item(queue, key, kind) VALUES ('q', '1', 'StorageBucket')`)

	edges := []struct {
		id          int64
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
	exec(`UPDATE public.entity SET updated_at = '2020-01-01'`)
	exec(`UPDATE public.edge SET updated_at = '2020-01-01'`)
	entities := count(`SELECT count(*) FROM public.entity`)
	deletions := count(`SELECT deletions FROM public.graph_change`)

	labeled := func(id int64, label string) bool {
		t.Helper()
		return count(`SELECT count(*) FROM public.edge WHERE edge_id = $1 AND label::text = $2::text
			AND content->>'label' = $2::text`, id, label) == 1
	}

	_, err = migrate.ExecMax(db, "postgres", src, migrate.Up, 1)
	require.NoError(t, err, "migrating to 050")
	for _, e := range edges {
		assert.True(t, labeled(e.id, e.now), "%s should be %s", e.before, e.now)
	}
	assert.EqualValues(t, 1, count(`SELECT count(*) FROM public.edge WHERE from_entity_id = $1`, both),
		"an account with both pages keeps one relation to the page")
	assert.EqualValues(t, 1, count(`SELECT count(*) FROM public.identifier
		WHERE attrs->>'created_date' = '2013-07-24T14:15:00' AND attrs->>'updated_date' = '2023-08-04T17:33:45'
		AND NOT attrs ? 'creation_date' AND NOT attrs ? 'update_date'`), "an identifier keeps its dates")
	assert.EqualValues(t, 1, count(`SELECT count(*) FROM public.streetaddress WHERE attrs = '{"po_box":"3"}'`))
	assert.EqualValues(t, 1, count(`SELECT count(*) FROM public.work_item WHERE kind = 'CloudResource'`))
	assert.Equal(t, entities, count(`SELECT count(*) FROM public.entity WHERE updated_at = '2020-01-01'`),
		"no asset is marked as seen by the migration")
	assert.EqualValues(t, 0, count(`SELECT count(*) FROM public.edge WHERE updated_at <> '2020-01-01'`),
		"no edge is marked as seen by the migration")
	assert.Equal(t, deletions+1, count(`SELECT deletions FROM public.graph_change`), "readers start over")
	assert.Equal(t, bucket, stored("cloudresource", `{"unique_id":"s3:acme","name":"acme"}`),
		"the bucket is the same entity, a cloud resource")

	_, err = migrate.ExecMax(db, "postgres", src, migrate.Down, 1)
	require.NoError(t, err, "migrating back to 049")
	for _, e := range edges {
		assert.True(t, labeled(e.id, e.before), "%s should be %s again", e.now, e.before)
	}
	assert.Equal(t, bucket, stored("storagebucket", `{"unique_id":"s3:acme","bucket_name":"acme"}`))
}
