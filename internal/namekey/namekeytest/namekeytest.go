// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package namekeytest tests each repository's handling of organization names
// that differ only in case.
package namekeytest

import (
	"context"
	"testing"
	"time"

	"github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/owasp-amass/open-asset-model/org"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Repo is what the tests need of a repository.
type Repo interface {
	CreateAsset(ctx context.Context, asset oam.Asset) (*types.Entity, error)
	FindEntityById(ctx context.Context, id string) (*types.Entity, error)
	FindEntitiesByContent(ctx context.Context, atype oam.AssetType, since time.Time, limit int,
		filters types.ContentFilters) ([]*types.Entity, error)
	CreateEntityProperty(ctx context.Context, entity *types.Entity, prop oam.Property) (*types.EntityTag, error)
	FindEntityTags(ctx context.Context, entity *types.Entity, since time.Time, names ...string) ([]*types.EntityTag, error)
	CreateEdge(ctx context.Context, edge *types.Edge) (*types.Edge, error)
	IncomingEdges(ctx context.Context, entity *types.Entity, since time.Time, labels ...string) ([]*types.Edge, error)
	OutgoingEdges(ctx context.Context, entity *types.Entity, since time.Time, labels ...string) ([]*types.Edge, error)
	CreateEdgeProperty(ctx context.Context, edge *types.Edge, prop oam.Property) (*types.EdgeTag, error)
	FindEdgeTags(ctx context.Context, edge *types.Edge, since time.Time, names ...string) ([]*types.EdgeTag, error)
	GraphChanges(ctx context.Context, since time.Time) (*types.GraphChanges, error)
}

func identifier(idType, name string) *general.Identifier {
	return &general.Identifier{UniqueID: idType + ":" + name, ID: name, Type: idType}
}

// Writes checks that a name written in another case is the same Identifier,
// under the better spelling, and is found in any case, and that another
// type's values keep their case.
func Writes(t *testing.T, repo Repo) {
	ctx := context.Background()
	for _, idType := range []string{general.OrganizationName, general.LegalName} {
		first, err := repo.CreateAsset(ctx, identifier(idType, "WRITTEN ACME CORP"))
		require.NoError(t, err)
		for given, kept := range map[string]string{
			"written acme corp": "WRITTEN ACME CORP",
			"WRITTEN ACME CORP": "WRITTEN ACME CORP",
		} {
			again, err := repo.CreateAsset(ctx, identifier(idType, given))
			require.NoError(t, err, given)
			assert.Equal(t, first.ID, again.ID, given)
			assert.Equal(t, kept, again.Asset.(*general.Identifier).ID, given)
		}
		for _, given := range []string{"Written Acme Corp", "WRITTEN Acme corp", "WRITTEN ACME CORP"} {
			again, err := repo.CreateAsset(ctx, identifier(idType, given))
			require.NoError(t, err, given)
			assert.Equal(t, first.ID, again.ID, given)
			assert.Equal(t, identifier(idType, "Written Acme Corp").ID, again.Asset.(*general.Identifier).ID, given)
			assert.Equal(t, idType+":written acme corp", again.Asset.Key(), given)
		}
		for _, filters := range []types.ContentFilters{
			{"unique_id": idType + ":Written ACME Corp"},
			{"id": "WRITTEN acme CORP", "type": idType},
		} {
			found, err := repo.FindEntitiesByContent(ctx, oam.Identifier, time.Time{}, 0, filters)
			require.NoError(t, err, filters)
			require.Len(t, found, 1, filters)
			assert.Equal(t, first.ID, found[0].ID, filters)
		}
	}

	upper, err := repo.CreateAsset(ctx, identifier("tag_manager_id", "GTM-ABC"))
	require.NoError(t, err)
	lower, err := repo.CreateAsset(ctx, identifier("tag_manager_id", "GTM-abc"))
	require.NoError(t, err)
	assert.NotEqual(t, upper.ID, lower.ID, "case tells other identifiers apart")
}

// Fold checks that names stored in more than one case, as they were before
// their keys ignored it, become one. old makes a stored Identifier what an
// earlier version wrote, with the times it was first and last seen, and fold
// is what opening the database does.
func Fold(t *testing.T, repo Repo, old func(entity *types.Entity, idType, name string, first, last time.Time),
	fold func() error) {
	ctx := context.Background()
	day := func(n int) time.Time { return time.Date(2026, 3, n, 12, 0, 0, 0, time.UTC) }
	create := func(a oam.Asset) *types.Entity {
		t.Helper()
		ent, err := repo.CreateAsset(ctx, a)
		require.NoError(t, err)
		return ent
	}
	source := func(name string) *general.SourceProperty {
		return &general.SourceProperty{DataSource: name, Confidence: 100}
	}
	claim := func(from, to *types.Entity, sources ...string) {
		t.Helper()
		edge, err := repo.CreateEdge(ctx, &types.Edge{Relation: &general.SimpleRelation{Name: "id"},
			FromEntity: from, ToEntity: to})
		require.NoError(t, err)
		for _, s := range sources {
			_, err := repo.CreateEdgeProperty(ctx, edge, source(s))
			require.NoError(t, err)
			_, err = repo.CreateEntityProperty(ctx, to, source(s))
			require.NoError(t, err)
		}
	}

	acme := create(&org.Organization{ID: "fold acme:1", Name: "fold acme corp"})
	other := create(&org.Organization{ID: "fold acme:2", Name: "fold acme corp"})
	// three spellings of a name, written as names of another type
	kept := create(identifier("fold_name", "FOLD ACME CORP"))
	mixed := create(identifier("fold_name", "Fold Acme Corp"))
	small := create(identifier("fold_name", "fold acme corp"))
	single := create(identifier("fold_name", "Fold Globex"))
	lei := create(identifier("lei", "FoldAbC"))
	claim(acme, kept, "one")
	claim(acme, mixed, "one", "two")
	claim(other, mixed, "two")
	claim(other, small, "three")
	claim(acme, single, "one")
	claim(acme, lei, "one")
	for _, o := range []struct {
		ent         *types.Entity
		first, last int
	}{{kept, 1, 2}, {mixed, 3, 9}, {small, 4, 5}, {single, 6, 7}} {
		old(o.ent, general.OrganizationName, o.ent.Asset.(*general.Identifier).ID, day(o.first), day(o.last))
	}

	before, err := repo.GraphChanges(ctx, time.Time{})
	require.NoError(t, err)
	require.NoError(t, fold())
	after, err := repo.GraphChanges(ctx, time.Time{})
	require.NoError(t, err)
	assert.Greater(t, after.Deletions, before.Deletions, "readers start over")

	for _, c := range []struct {
		ent         *types.Entity
		name, key   string
		first, last int
	}{
		{kept, "Fold Acme Corp", "org_name:fold acme corp", 1, 9},
		{single, "Fold Globex", "org_name:fold globex", 6, 7},
	} {
		got, err := repo.FindEntityById(ctx, c.ent.ID)
		require.NoError(t, err, c.name)
		assert.Equal(t, c.name, got.Asset.(*general.Identifier).ID)
		assert.Equal(t, c.key, got.Asset.Key())
		assert.True(t, day(c.first).Equal(got.CreatedAt), "%s first seen %s", c.name, got.CreatedAt)
		assert.True(t, day(c.last).Equal(got.LastSeen), "%s last seen %s", c.name, got.LastSeen)
	}
	for _, gone := range []*types.Entity{mixed, small} {
		_, err := repo.FindEntityById(ctx, gone.ID)
		assert.Error(t, err, "one name is left")
	}

	edges, err := repo.IncomingEdges(ctx, kept, time.Time{}, "id")
	require.NoError(t, err)
	assert.Len(t, edges, 2, "one relation for each organization")
	for _, edge := range edges {
		want := map[string][]string{acme.ID: {"one", "two"}, other.ID: {"three", "two"}}[edge.FromEntity.ID]
		tags, err := repo.FindEdgeTags(ctx, edge, time.Time{})
		require.NoError(t, err)
		var got []string
		for _, tag := range tags {
			got = append(got, tag.Property.Name())
		}
		assert.ElementsMatch(t, want, got, "the sources of both relations, each once")
	}
	tags, err := repo.FindEntityTags(ctx, kept, time.Time{})
	require.NoError(t, err)
	assert.Len(t, tags, 3, "each source once")
	left, err := repo.OutgoingEdges(ctx, acme, time.Time{}, "id")
	require.NoError(t, err)
	assert.Len(t, left, 3, "the name, the other name and the LEI")
	same, err := repo.FindEntityById(ctx, lei.ID)
	require.NoError(t, err)
	assert.Equal(t, "lei:FoldAbC", same.Asset.Key(), "case tells other identifiers apart")

	require.NoError(t, fold())
	again, err := repo.GraphChanges(ctx, time.Time{})
	require.NoError(t, err)
	assert.Equal(t, after.Deletions, again.Deletions, "nothing is left to change")
}
