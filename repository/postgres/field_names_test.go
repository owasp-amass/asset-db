// Copyright © by Jeff Foley 2017-2026. All rights reserved.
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

// Migration 053 gives stored data the field names of Open Asset Model
// v1.0.0, with its IDs and times as they were, its functions read the new
// names, and Down gives the earlier ones back.
func TestFieldNamesMigrationKeepsData(t *testing.T) {
	ctx := context.Background()
	container, err := testhelpers.CreatePostgresContainer(ctx)
	require.NoError(t, err, "starting PostgreSQL")
	defer func() { _ = container.Terminate(ctx) }()

	db, err := sql.Open("pgx", container.ConnectionString)
	require.NoError(t, err, "opening the database")
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	src := migrate.EmbedFileSystemMigrationSource{FileSystem: pgmigrations.Migrations(), Root: "/"}
	_, err = migrate.ExecMax(db, "postgres", src, migrate.Up, 52)
	require.NoError(t, err, "migrating to 052")

	count := func(q string, args ...any) (n int64) {
		t.Helper()
		require.NoError(t, db.QueryRow(q, args...).Scan(&n), q)
		return n
	}
	// each asset as it was and is written, and the columns or attributes
	// that hold what was renamed
	assets := []struct{ table, was, now, filter, nowFilter string }{
		{"account", `{"unique_id":"a","account_type":"bank","account_number":"12"}`, `{"unique_id":"a","type":"bank","number":"12"}`,
			`{"account_type":"bank","account_number":"12"}`, `{"type":"bank","number":"12"}`},
		{"identifier", `{"unique_id":"lei:X","id":"X","id_type":"lei"}`, `{"unique_id":"lei:X","id":"X","type":"lei"}`,
			`{"id":"X","id_type":"lei"}`, `{"id":"X","type":"lei"}`},
		{"product", `{"unique_id":"p","product_name":"Amass","product_type":"software"}`, `{"unique_id":"p","name":"Amass","type":"software"}`,
			`{"product_name":"Amass","product_type":"software"}`, `{"name":"Amass","type":"software"}`},
		{"service", `{"unique_id":"web","service_type":"https"}`, `{"unique_id":"web","type":"https"}`,
			`{"service_type":"https"}`, `{"type":"https"}`},
		{"person", `{"unique_id":"x","full_name":"Example Person","first_name":"Example","family_name":"Person"}`,
			`{"unique_id":"x","full_name":"Example Person","given_name":"Example","family_name":"Person"}`,
			`{"first_name":"Example"}`, `{"given_name":"Example"}`},
		{"fundstransfer", `{"unique_id":"ft","amount":1,"currency":"USD","transfer_method":"ACH"}`,
			`{"unique_id":"ft","amount":1,"currency":"USD","method":"ACH"}`, `{"unique_id":"ft"}`, `{"unique_id":"ft"}`},
		{"phone", `{"raw":"555-0100","e164":"+13155550100","country_code":1,"ext":"12","country_abbrev":"US"}`,
			`{"raw":"555-0100","e164":"+13155550100","country_code":1,"extension":"12","country":"US"}`,
			`{"e164":"+13155550100"}`, `{"e164":"+13155550100"}`},
		{"tlscertificate", `{"serial_number":"1","subject_common_name":"x","issuer_common_name":"y","not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z","ext_key_usage":["Any Usage"]}`,
			`{"serial_number":"1","subject_common_name":"x","issuer_common_name":"y","not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z","extended_key_usage":["Any Usage"]}`,
			`{"serial_number":"1"}`, `{"serial_number":"1"}`},
	}
	store := func(table, rec string) int64 {
		t.Helper()
		return count(`SELECT public.`+table+`_upsert_entity_json($1::text::jsonb)`, rec)
	}
	ids := map[string]int64{}
	for _, a := range assets {
		ids[a.table] = store(a.table, a.was)
	}
	host := store("fqdn", `{"name":"www.example.com"}`)
	edges := [2]string{`{"label":"port","port_number":443,"protocol":"tcp"}`, `{"label":"port","port":443,"protocol":"tcp"}`}
	edge := count(`SELECT public.edge_upsert('portrelation', 'port', $1, $2, $3::text::jsonb)`, host, ids["service"], edges[0])
	tags := map[string][2]string{
		"simpleproperty": {`{"property_name":"note","property_value":"v","source":"DNS"}`,
			`{"property_name":"note","property_value":"v","data_source":"DNS"}`},
		"dnsrecordproperty": {`{"property_name":"dns_record","header":{"rr_type":16},"data":"v","source":"DNS"}`,
			`{"property_name":"dns_record","header":{"rr_type":16},"data":"v","data_source":"DNS"}`},
		"httpresponseproperty": {`{"status":301,"headers":{"Source":["x"]},"source":"HTTP-Probes"}`,
			`{"status_code":301,"headers":{"Source":["x"]},"data_source":"HTTP-Probes"}`},
		"vulnproperty": {`{"id":"CVE-2019-00001","data_source":"NVD","source":"Vulnerable-Software"}`,
			`{"id":"CVE-2019-00001","reported_by":"NVD","data_source":"Vulnerable-Software"}`},
		"sourceproperty": {`{"name":"DNS","confidence":80}`, `{"data_source":"DNS","confidence":80}`},
	}
	for ttype, content := range tags {
		count(`SELECT public.entity_tag_upsert($1, $2::text, $2::text, 'v', $3::text::jsonb)`, host, ttype, content[0])
		count(`SELECT public.edge_tag_upsert($1, $2::text, $2::text, 'v', $3::text::jsonb)`, edge, ttype, content[0])
	}
	times := func() (out string) {
		t.Helper()
		require.NoError(t, db.QueryRow(`SELECT (SELECT string_agg(updated_at::text, ',' ORDER BY entity_id) FROM public.entity) ||
			(SELECT string_agg(updated_at::text, ',' ORDER BY tag_id) FROM public.entity_tag) ||
			(SELECT string_agg(updated_at::text, ',' ORDER BY tag_id) FROM public.edge_tag) ||
			(SELECT updated_at::text FROM public.edge)`).Scan(&out))
		return out
	}
	first := times()

	stored := func(version int) {
		t.Helper()
		require.Equal(t, first, times(), "what was stored is not seen again")
		same := func(want, q string, args ...any) {
			t.Helper()
			var content string
			require.NoError(t, db.QueryRow(q, args...).Scan(&content), q)
			require.JSONEq(t, want, content)
		}
		same(edges[version], `SELECT content::text FROM public.edge`)
		for ttype, content := range tags {
			same(content[version], `SELECT content::text FROM public.entity_tag WHERE property_name = $1`, ttype)
			same(content[version], `SELECT content::text FROM public.edge_tag WHERE property_name = $1`, ttype)
		}
		for _, a := range assets {
			filter := []string{a.filter, a.nowFilter}[version]
			require.Equal(t, ids[a.table], count(`SELECT entity_id FROM public.`+a.table+
				`_find_by_content($1::text::jsonb, NULL, 0)`, filter), "%s found by %s", a.table, filter)
		}
		names := [][2]string{{"fundstransfer", "transfer_method,method"}, {"phone", "ext,extension"},
			{"phone", "country_abbrev,country"}, {"tlscertificate", "ext_key_usage,extended_key_usage"}}
		for _, n := range names {
			require.Equal(t, int64(version), count(`SELECT (attrs ? split_part($1, ',', 2))::int FROM public.`+n[0], n[1]), n[1])
			require.Equal(t, int64(1-version), count(`SELECT (attrs ? split_part($1, ',', 1))::int FROM public.`+n[0], n[1]), n[1])
		}
	}
	stored(0)
	_, err = migrate.ExecMax(db, "postgres", src, migrate.Up, 1)
	require.NoError(t, err, "migrating to 053")
	stored(1)
	_, err = migrate.ExecMax(db, "postgres", src, migrate.Down, 1)
	require.NoError(t, err, "migrating back to 052")
	stored(0)

	// the same records written under the new names are the same entities
	_, err = migrate.ExecMax(db, "postgres", src, migrate.Up, 1)
	require.NoError(t, err)
	for _, a := range assets {
		require.Equal(t, ids[a.table], store(a.table, a.now), a.table)
	}
	same := count(`SELECT public.entity_tag_upsert($1, 'vulnproperty', 'vulnproperty', 'v', $2::text::jsonb)`, host,
		tags["vulnproperty"][1])
	require.Equal(t, same, count(`SELECT tag_id FROM public.entity_tag WHERE property_name = 'vulnproperty'`))
}
