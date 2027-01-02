//go:build integration

// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"context"
	"testing"
	"time"

	"github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/stretchr/testify/assert"
)

func TestCreateEdgeWithProperty(t *testing.T) {
	ctx := context.Background()
	from, err := store.CreateEntity(ctx, &types.Entity{Asset: &dns.FQDN{Name: "with1.property.example.com"}})
	assert.NoError(t, err, "the from entity should be stored")
	to, err := store.CreateEntity(ctx, &types.Entity{Asset: &dns.FQDN{Name: "with2.property.example.com"}})
	assert.NoError(t, err, "the to entity should be stored")

	_, _, err = store.CreateEdgeWithProperty(ctx, &types.Edge{Relation: &general.SimpleRelation{Name: "invalid_label"},
		FromEntity: from, ToEntity: to}, &general.SourceProperty{DataSource: "DNS", Confidence: 100})
	assert.Error(t, err, "a relation the taxonomy does not allow must be refused")
	_, _, err = store.CreateEdgeWithProperty(ctx, &types.Edge{Relation: &general.SimpleRelation{Name: "node"},
		FromEntity: from, ToEntity: to}, nil)
	assert.Error(t, err, "a nil property must be refused")

	edge, tag, err := store.CreateEdgeWithProperty(ctx, &types.Edge{Relation: &general.SimpleRelation{Name: "node"},
		FromEntity: from, ToEntity: to}, &general.SourceProperty{DataSource: "DNS", Confidence: 100})
	assert.NoError(t, err, "a new edge and its source should be written together")
	assert.NotEmpty(t, edge.ID, "the new edge should have its ID")
	assert.Equal(t, from.ID, edge.FromEntity.ID, "the edge should start at the from entity")
	assert.Equal(t, to.ID, edge.ToEntity.ID, "the edge should end at the to entity")
	assert.NotEmpty(t, tag.ID, "the new tag should have its ID")
	assert.Equal(t, edge.ID, tag.Edge.ID, "the tag should be on the new edge")
	assert.Equal(t, "DNS", tag.Property.Name(), "the tag should hold the source")

	tags, err := store.FindEdgeTags(ctx, edge, time.Time{}, "DNS")
	assert.NoError(t, err, "the tag should be found on the edge")
	assert.Len(t, tags, 1, "the edge should have one source tag")

	time.Sleep(250 * time.Millisecond)
	again, retag, err := store.CreateEdgeWithProperty(ctx, &types.Edge{Relation: &general.SimpleRelation{Name: "node"},
		FromEntity: from, ToEntity: to}, &general.SourceProperty{DataSource: "DNS", Confidence: 90})
	assert.NoError(t, err, "a stored edge and source should be written again")
	assert.Equal(t, edge.ID, again.ID, "the stored edge should be answered, not a new one")
	assert.True(t, again.LastSeen.After(edge.LastSeen), "the stored edge should record the sighting")
	assert.Equal(t, tag.ID, retag.ID, "the stored tag should keep its ID")
	assert.True(t, retag.CreatedAt.Equal(tag.CreatedAt), "the stored tag should keep its first-seen time")
	assert.True(t, retag.LastSeen.After(tag.LastSeen), "the stored tag should record the sighting")
	assert.Equal(t, "90", retag.Property.Value(), "the stored tag should take the new confidence")

	outs, err := store.OutgoingEdges(ctx, from, time.Time{}, "node")
	assert.NoError(t, err, "the edge should be found from its entity")
	assert.Len(t, outs, 1, "writing the edge again should not add another")

	ent, err := store.CreateEntity(ctx, &types.Entity{Asset: &dns.FQDN{Name: "with3.property.example.com"}})
	assert.NoError(t, err, "the third entity should be stored")
	other, otag, err := store.CreateEdgeWithProperty(ctx, &types.Edge{Relation: &general.SimpleRelation{Name: "node"},
		FromEntity: from, ToEntity: ent}, &general.SourceProperty{DataSource: "DNS", Confidence: 100})
	assert.NoError(t, err, "a second edge with the same source should be written")
	assert.NotEqual(t, edge.ID, other.ID, "another pair of entities should get another edge")
	assert.NotEqual(t, tag.ID, otag.ID, "the same source on another edge should be another tag")
}
