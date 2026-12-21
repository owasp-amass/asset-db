//go:build integration

// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"context"
	"net/netip"
	"testing"
	"time"

	neo4jdb "github.com/neo4j/neo4j-go-driver/v5/neo4j"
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
func TestNeo4jGraphChanges(t *testing.T) {
	db := store
	ctx := context.Background()

	a, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "changes.neo4j.example"})
	require.NoError(t, err)
	b, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "www.changes.neo4j.example"})
	require.NoError(t, err)
	edge, err := db.CreateEdge(ctx, &dbt.Edge{Relation: &oamgen.SimpleRelation{Name: "node"},
		FromEntity: a, ToEntity: b})
	require.NoError(t, err)

	start, err := db.GraphChanges(ctx, time.Time{})
	require.NoError(t, err)
	assert.Empty(t, start.EntityIDs, "no since asks for no entities")
	time.Sleep(50 * time.Millisecond)

	c, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "api.changes.neo4j.example"})
	require.NoError(t, err)
	_, err = db.CreateEntityProperty(ctx, a, &oamgen.SimpleProperty{PropertyName: "note", PropertyValue: "changed"})
	require.NoError(t, err)

	_, err = db.CreateEdge(ctx, &dbt.Edge{Relation: &oamgen.SimpleRelation{Name: "node"},
		FromEntity: b, ToEntity: c})
	require.NoError(t, err)

	_, err = db.CreateAsset(ctx, &oamnet.Netblock{CIDR: netip.MustParsePrefix("198.51.100.0/24"), Type: "IPv4"})
	require.NoError(t, err)

	changed, err := db.GraphChanges(ctx, start.Now)
	require.NoError(t, err)
	assert.Contains(t, changed.AssetTypes, "FQDN", "a type with a new asset")
	assert.Contains(t, changed.AssetTypes, "Netblock", "a type with a new asset")
	assert.NotContains(t, changed.AssetTypes, "Organization", "a type with none")
	assert.Contains(t, changed.EntityIDs, b.ID, "an end of a new relationship")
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

// The schema indexes when each relationship of a model type was written, so
// the change reader does not read every relationship.
func TestNeo4jRelationTimeIndexes(t *testing.T) {
	result, err := neo4jdb.ExecuteQuery(context.Background(), store.DB,
		"SHOW INDEXES YIELD name WHERE name = 'rel_node_updated_at' RETURN name", nil,
		neo4jdb.EagerResultTransformer, neo4jdb.ExecuteQueryWithDatabase(store.dbname))
	require.NoError(t, err)
	assert.Len(t, result.Records, 1)
}
