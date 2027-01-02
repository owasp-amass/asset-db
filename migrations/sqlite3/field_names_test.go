// Copyright © by Jeff Foley 2017-2026. All rights reserved.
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

// Migration 020 gives stored data the field names of Open Asset Model
// v1.0.0, with its IDs and times as they were, and Down gives the earlier
// ones back.
func TestFieldNamesMigrationKeepsData(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "f.db")+"?_pragma=foreign_keys(ON)")
	require.NoError(t, err, "opening the database")
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	src := migrate.EmbedFileSystemMigrationSource{FileSystem: Migrations(), Root: "/"}
	_, err = migrate.ExecMax(db, "sqlite3", src, migrate.Up, 19)
	require.NoError(t, err, "migrating to 019")

	const was = "2026-12-01 00:00:00.000"
	exec := func(q string, args ...any) {
		t.Helper()
		_, err := db.Exec(q, args...)
		require.NoError(t, err, q)
	}
	exec(`INSERT INTO fqdn(fqdn) VALUES ('www.example.com')`)
	exec(`INSERT INTO service(unique_id, service_type) VALUES ('web', 'https')`)
	edge := [2]string{`{"label":"port","port_number":443,"protocol":"tcp"}`, `{"label":"port","port":443,"protocol":"tcp"}`}
	exec(`INSERT INTO edge(updated_at, etype_id, label, content, from_entity_id, to_entity_id)
		SELECT ?, (SELECT id FROM edge_type_lu WHERE name = 'portrelation'), 'port', ?, min(entity_id), max(entity_id)
		FROM entity`, was, edge[0])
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
		for _, table := range []string{"entity", "edge"} {
			exec(`INSERT INTO `+table+`_tag(created_at, updated_at, `+table+`_id, ttype_id, property_name,
				property_value, content) SELECT ?, ?, max(`+table+`_id), (SELECT id FROM tag_type_lu WHERE name = ?), ?, 'v', ?
				FROM `+table, was, was, ttype, ttype, content[0])
		}
	}
	attrs := map[string][2]string{
		"fundstransfer": {`{"currency":"USD","transfer_method":"ACH"}`, `{"currency":"USD","method":"ACH"}`},
		"phone":         {`{"ext":"12","country_abbrev":"US","type":"mobile"}`, `{"extension":"12","country":"US","type":"mobile"}`},
		"tlscertificate": {`{"ext_key_usage":["Any Usage","Code Signing"]}`,
			`{"extended_key_usage":["Any Usage","Code Signing"]}`},
	}
	exec(`INSERT INTO fundstransfer(unique_id, amount, attrs) VALUES ('ft', 1, ?)`, attrs["fundstransfer"][0])
	exec(`INSERT INTO phone(e164, country_code, attrs) VALUES ('+13155550100', 1, ?)`, attrs["phone"][0])
	exec(`INSERT INTO tlscertificate(serial_number, subject_common_name, attrs) VALUES ('1', 'x', ?)`,
		attrs["tlscertificate"][0])
	exec(`UPDATE entity SET updated_at = ?`, was)

	stored := func(version int) {
		t.Helper()
		same := func(want string, q string, args ...any) {
			t.Helper()
			var content, seen string
			require.NoError(t, db.QueryRow(q, args...).Scan(&content, &seen), q)
			require.JSONEq(t, want, content)
			require.Equal(t, was, seen, q)
		}
		same(edge[version], `SELECT content, updated_at FROM edge`)
		for ttype, content := range tags {
			same(content[version], `SELECT content, updated_at FROM entity_tag WHERE property_name = ?`, ttype)
			same(content[version], `SELECT content, updated_at FROM edge_tag WHERE property_name = ?`, ttype)
		}
		for table, content := range attrs {
			same(content[version], `SELECT a.attrs, e.updated_at FROM `+table+` a JOIN entity e
				ON e.table_name = ? AND e.row_id = a.id`, table)
		}
		var source string
		require.NoError(t, db.QueryRow(`SELECT tag_source FROM entity_tag WHERE property_name = 'vulnproperty'`).Scan(&source))
		require.Equal(t, "Vulnerable-Software", source, "the collector is part of a property's identity")
	}
	stored(0)
	_, err = migrate.ExecMax(db, "sqlite3", src, migrate.Up, 1)
	require.NoError(t, err, "migrating to 020")
	stored(1)
	_, err = migrate.ExecMax(db, "sqlite3", src, migrate.Down, 1)
	require.NoError(t, err, "migrating back to 019")
	stored(0)
}
