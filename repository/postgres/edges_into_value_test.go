// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"sort"
	"testing"

	"github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The edges into the assets a value matches are read without reading those
// assets: only the edges with the label that end at a matching asset come
// back, page after page. (Name hierarchy edges stand in for redirects,
// which this repository's version of the model may not allow.)
func TestPostgresFindEdgesIntoAttribute(t *testing.T) {
	db := valueFinderRepo(t)
	ctx := context.Background()

	name := func(n string) *types.Entity {
		e, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: n})
		require.NoError(t, err)
		return e
	}
	edge := func(from, to *types.Entity, label string) string {
		e, err := db.CreateEdge(ctx, &types.Edge{FromEntity: from, ToEntity: to,
			Relation: &general.SimpleRelation{Name: label}})
		require.NoError(t, err)
		return e.ID
	}

	apex := name("acme-redirect.example")
	www, shop := name("www.acme-redirect.example"), name("shop.acme-redirect.example")
	other, elsewhere := name("example.com"), name("www.example.com")
	want := []string{edge(apex, www, "node"), edge(apex, shop, "node")}
	edge(other, elsewhere, "node")

	var got []string
	after := ""
	for {
		edges, more, err := db.FindEdgesIntoAttribute(ctx, "node", oam.FQDN, "name", ".acme-redirect.example",
			true, after, 1)
		require.NoError(t, err)
		for _, e := range edges {
			got = append(got, e.ID)
			assert.Equal(t, "node", e.Relation.Label())
		}
		if !more {
			break
		}
		after = edges[len(edges)-1].ID
	}
	sort.Strings(got)
	sort.Strings(want)
	assert.Equal(t, want, got)
}
