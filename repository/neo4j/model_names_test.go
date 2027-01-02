//go:build integration

// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"context"
	"testing"
	"time"

	neo4jdb "github.com/neo4j/neo4j-go-driver/v5/neo4j"
	neomigrations "github.com/owasp-amass/asset-db/migrations/neo4j"
	"github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/contact"
	"github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/owasp-amass/open-asset-model/platform"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Data stored under the names of an earlier model is read under those of the
// current one: the same entities, their relations and the relations' sources.
func TestSchemaRenamesStoredData(t *testing.T) {
	ctx := context.Background()
	run := func(query string, params map[string]any) {
		t.Helper()
		_, err := neo4jdb.ExecuteQuery(ctx, store.DB, query, params, neo4jdb.EagerResultTransformer,
			neo4jdb.ExecuteQueryWithDatabase(store.dbname))
		require.NoError(t, err, query)
	}
	create := func(a oam.Asset) *types.Entity {
		t.Helper()
		ent, err := store.CreateEntity(ctx, &types.Entity{Asset: a})
		require.NoError(t, err)
		return ent
	}

	name := create(&dns.FQDN{Name: "files.rename.example.com"})
	resource := create(&platform.CloudResource{ID: "s3:rename-example", Name: "rename-example",
		Provider: "Amazon Web Services", Service: platform.CloudServiceS3, Exists: true, Public: true})
	ident := create(&general.Identifier{UniqueID: "lei:RENAME", ID: "RENAME", Type: "lei",
		CreatedDate: "2020-01-02T00:00:00", UpdatedDate: "2021-01-02T00:00:00"})
	record := create(&oamreg.AutnumRecord{Handle: "AS64511", Number: 64511, Name: "RENAME"})
	registrant := create(&contact.ContactRecord{DiscoveredAt: "rename registrant"})
	for _, e := range []struct {
		label    string
		from, to *types.Entity
	}{{"cloud_resource", name, resource}, {"registrant_contact", record, registrant}} {
		_, _, err := store.CreateEdgeWithProperty(ctx, &types.Edge{Relation: &general.SimpleRelation{Name: e.label},
			FromEntity: e.from, ToEntity: e.to}, &general.SourceProperty{DataSource: "RENAME", Confidence: 100})
		require.NoError(t, err, e.label)
	}

	// the names it had before
	run("MATCH (n:CloudResource {unique_id: $id}) SET n:StorageBucket, n.etype = 'StorageBucket', "+
		"n.bucket_name = n.name, n.bucket_exists = n.exists, n.is_public = n.public "+
		"REMOVE n:CloudResource, n.name, n.exists, n.public", map[string]any{"id": "s3:rename-example"})
	run("MATCH (n:Identifier {unique_id: $id}) SET n.creation_date = n.created_date, n.update_date = n.updated_date "+
		"REMOVE n.created_date, n.updated_date", map[string]any{"id": "lei:RENAME"})
	for from, to := range map[string]string{"CLOUD_RESOURCE": "BUCKET", "REGISTRANT_CONTACT": "REGISTRANT"} {
		run("MATCH (a:Entity)-[r:"+from+"]->(b:Entity) WHERE a.entity_id IN $ids CREATE (a)-[n:"+to+"]->(b) "+
			"SET n = properties(r) WITH r, n, elementId(r) AS was MATCH (t:EdgeTag {edge_id: was}) "+
			"SET t.edge_id = elementId(n) DELETE r", map[string]any{"ids": []string{name.ID, record.ID}})
	}

	// twice: what is renamed is left alone
	require.NoError(t, neomigrations.InitializeSchema(store.DB, store.dbname))
	require.NoError(t, neomigrations.InitializeSchema(store.DB, store.dbname))

	found, err := store.FindEntityById(ctx, resource.ID)
	require.NoError(t, err, "the resource keeps its ID")
	assert.Equal(t, resource.Asset, found.Asset, "the resource keeps what is known of it")
	found, err = store.FindEntityById(ctx, ident.ID)
	require.NoError(t, err, "the identifier keeps its ID")
	assert.Equal(t, ident.Asset, found.Asset, "the identifier keeps its dates")
	public, err := store.FindEntitiesByContent(ctx, oam.CloudResource, time.Time{}, 0,
		types.ContentFilters{"unique_id": "s3:rename-example", "public": true, "exists": true})
	assert.NoError(t, err, "a resource is found by its state")
	assert.Len(t, public, 1)

	for from, label := range map[*types.Entity]string{name: "cloud_resource", record: "registrant_contact"} {
		edges, err := store.OutgoingEdges(ctx, from, time.Time{}, label)
		require.NoError(t, err, label)
		require.Len(t, edges, 1, label)
		tags, err := store.FindEdgeTags(ctx, edges[0], time.Time{}, "RENAME")
		assert.NoError(t, err, "%s keeps its source", label)
		assert.Len(t, tags, 1, "%s keeps its source", label)
	}
}
