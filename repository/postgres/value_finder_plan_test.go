// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A contains-search finds its matches by the field's trigram index, not by
// walking every entity in order: with whole-table reads turned off, the
// plan names the index.
func TestPostgresContainsSearchUsesTrigramIndex(t *testing.T) {
	db := valueFinderRepo(t)
	ctx := context.Background()

	conn, err := db.DB.Conn(ctx)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_, err = conn.ExecContext(ctx, "SET enable_seqscan = off")
	require.NoError(t, err)
	defer func() { _, _ = conn.ExecContext(ctx, "RESET enable_seqscan") }()

	for _, c := range []struct{ table, key, index string }{
		{"service", "output", "trgm_service_output"},
		{"service", "attributes", "trgm_service_attributes"},
		{"url", "url", "trgm_url_raw_url"},
		{"identifier", "id", "trgm_identifier_id_value"},
	} {
		query, arg := attributeQuery(c.table, c.key, "acme university", true)
		rows, err := conn.QueryContext(ctx, "EXPLAIN "+query+" ORDER BY e.entity_id LIMIT 10", c.table, arg)
		require.NoError(t, err)

		var plan strings.Builder
		for rows.Next() {
			var line string
			require.NoError(t, rows.Scan(&line))
			plan.WriteString(line + "\n")
		}
		require.NoError(t, rows.Err())
		_ = rows.Close()
		assert.Contains(t, plan.String(), c.index, "the plan for %s.%s", c.table, c.key)
	}
}

// An exact search of a citext column compares it as citext, so its index
// stays usable, and the change reader's question of which types changed
// reads each table's newest row by its index.
func TestPostgresExactSearchAndChangedTypesUseIndexes(t *testing.T) {
	db := valueFinderRepo(t)
	ctx := context.Background()

	conn, err := db.DB.Conn(ctx)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_, err = conn.ExecContext(ctx, "SET enable_seqscan = off")
	require.NoError(t, err)
	defer func() { _, _ = conn.ExecContext(ctx, "RESET enable_seqscan") }()

	explain := func(query string, args ...any) string {
		rows, err := conn.QueryContext(ctx, "EXPLAIN "+query, args...)
		require.NoError(t, err)
		defer func() { _ = rows.Close() }()
		var plan strings.Builder
		for rows.Next() {
			var line string
			require.NoError(t, rows.Scan(&line))
			plan.WriteString(line + "\n")
		}
		require.NoError(t, rows.Err())
		return plan.String()
	}

	query, arg := attributeQuery("fqdn", "name", "www.acme.example", false)
	plan := explain(query+" ORDER BY e.entity_id LIMIT 2", "fqdn", arg)
	// compared as citext, not cast to text: the planner may start from the
	// name's index or from the entities, and never reads the names whole
	assert.Contains(t, plan, "'www.acme.example'::citext")
	assert.NotContains(t, plan, "::text) =")
	assert.NotContains(t, plan, "Seq Scan on fqdn")

	plan = explain(strings.ReplaceAll(changedTypesText, "@since", "$1"), "2026-01-01")
	assert.NotContains(t, plan, "Seq Scan on url")
	assert.NotContains(t, plan, "Seq Scan on fqdn")
}
