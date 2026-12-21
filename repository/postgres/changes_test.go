// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The changes since a time name the entities created since then and the
// ones whose tags were, and a deletion moves the count; a deletion that
// removes nothing does not.
func TestPostgresGraphChanges(t *testing.T) {
	db := valueFinderRepo(t)
	ctx := context.Background()

	a, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "changes.postgres.example"})
	require.NoError(t, err)
	b, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "www.changes.postgres.example"})
	require.NoError(t, err)
	edge, err := db.CreateEdge(ctx, &dbt.Edge{Relation: &oamgen.SimpleRelation{Name: "node"},
		FromEntity: a, ToEntity: b})
	require.NoError(t, err)

	start, err := db.GraphChanges(ctx, time.Time{})
	require.NoError(t, err)
	assert.Empty(t, start.EntityIDs, "no since asks for no entities")
	time.Sleep(50 * time.Millisecond)

	c, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "api.changes.postgres.example"})
	require.NoError(t, err)
	_, err = db.CreateEntityProperty(ctx, a, &oamgen.SimpleProperty{PropertyName: "note", PropertyValue: "changed"})
	require.NoError(t, err)

	_, err = db.CreateAsset(ctx, &oamnet.Netblock{CIDR: netip.MustParsePrefix("198.51.100.0/24"), Type: "IPv4"})
	require.NoError(t, err)

	changed, err := db.GraphChanges(ctx, start.Now)
	require.NoError(t, err)
	assert.Contains(t, changed.AssetTypes, "FQDN", "a type with a new asset")
	assert.Contains(t, changed.AssetTypes, "Netblock", "a type with a new asset")
	assert.NotContains(t, changed.AssetTypes, "Organization", "a type with none")
	assert.Contains(t, changed.EntityIDs, c.ID, "a new entity")
	assert.Contains(t, changed.EntityIDs, a.ID, "an entity with a new tag")
	assert.Equal(t, start.Deletions, changed.Deletions)

	require.NoError(t, db.DeleteEdge(ctx, edge.ID))
	after, err := db.GraphChanges(ctx, time.Time{})
	require.NoError(t, err)
	assert.Equal(t, start.Deletions+1, after.Deletions, "a deletion")

	_ = db.DeleteEdge(ctx, edge.ID)
	again, err := db.GraphChanges(ctx, time.Time{})
	require.NoError(t, err)
	assert.Equal(t, after.Deletions, again.Deletions, "a deletion that removed nothing")
}

// The change reader can read the graph tables' changes by their BRIN
// indexes on updated_at (migration 048), not only by reading each table
// whole: with whole-table reads turned off, the plan names the index.
func TestPostgresGraphChangesUseBRIN(t *testing.T) {
	db := valueFinderRepo(t)
	ctx := context.Background()

	conn, err := db.DB.Conn(ctx)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_, err = conn.ExecContext(ctx, "SET enable_seqscan = off")
	require.NoError(t, err)
	defer func() { _, _ = conn.ExecContext(ctx, "RESET enable_seqscan") }()

	for _, table := range []string{"entity", "edge", "entity_tag", "edge_tag"} {
		rows, err := conn.QueryContext(ctx, "EXPLAIN SELECT 1 FROM public."+table+
			" WHERE updated_at >= localtimestamp - interval '1 minute'")
		require.NoError(t, err)

		var plan strings.Builder
		for rows.Next() {
			var line string
			require.NoError(t, rows.Scan(&line))
			plan.WriteString(line + "\n")
		}
		require.NoError(t, rows.Err())
		_ = rows.Close()
		assert.Contains(t, plan.String(), "idx_"+table+"_updated_at_brin", "the plan for %s", table)
	}
}
