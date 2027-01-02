// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	neo4jdb "github.com/neo4j/neo4j-go-driver/v6/neo4j"
	"github.com/owasp-amass/asset-db/repository/clean"
	"github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// CreateEdgeWithProperty implements repository.EdgePropertyWriter: the edge
// and one property on it (its source) are written by one query, in one
// transaction. A new edge is created and an edge already stored gets its
// sighting, as CreateEdge does it, and the tag is merged on the edge as
// CreateEdgeProperty does it. The edge is found by the same read CreateEdge
// makes, but the sighting, the tag and the reads back are one round trip
// instead of three.
func (neo *NeoRepository) CreateEdgeWithProperty(ctx context.Context, edge *types.Edge,
	property oam.Property) (*types.Edge, *types.EdgeTag, error) {
	if property == nil {
		return nil, nil, errors.New("the property is nil")
	}
	clean.Property(property)
	if err := validEdge(edge); err != nil {
		return nil, nil, err
	}

	now := time.Now()
	if edge.LastSeen.IsZero() {
		edge.LastSeen = now
	}
	if edge.CreatedAt.IsZero() {
		edge.CreatedAt = now
	}

	// the tag's edge_id is the edge's element ID, set by the query
	tprops, err := edgeTagPropsMap(&types.EdgeTag{ID: uuid.New().String(), CreatedAt: now, LastSeen: now,
		Property: property, Edge: &types.Edge{}})
	if err != nil {
		return nil, nil, err
	}
	delete(tprops, "edge_id")

	merge, params, err := mergeTagClause("EdgeTag", "edge_id", "elementId(r)", property, tprops)
	if err != nil {
		return nil, nil, err
	}

	tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	var write string
	var wparams map[string]any
	if stored, found := neo.storedEdge(tctx, edge); found {
		write, wparams = edgeSeenQuery(stored.ID, edge.LastSeen)
	} else {
		eprops, err := edgePropsMap(edge)
		if err != nil {
			return nil, nil, err
		}

		write, wparams, err = createEdgeClause(edge.FromEntity.ID, edge.ToEntity.ID, edge.Relation.Label(), eprops)
		if err != nil {
			return nil, nil, err
		}
	}
	for k, v := range wparams {
		params[k] = v
	}

	result, err := neo4jdb.ExecuteQuery(tctx, neo.DB, write+" WITH r "+merge+" RETURN r, p", params,
		neo4jdb.EagerResultTransformer,
		neo4jdb.ExecuteQueryWithDatabase(neo.dbname),
	)
	if err != nil {
		return nil, nil, err
	}
	if len(result.Records) == 0 {
		return nil, nil, errors.New("no records returned from the query")
	}
	return edgeAndTag(result.Records[0], edge)
}

// edgeAndTag reads the edge (r) and its tag (p) that CreateEdgeWithProperty
// returns, with the entities of the edge written.
func edgeAndTag(record *neo4jdb.Record, edge *types.Edge) (*types.Edge, *types.EdgeTag, error) {
	rel, isnil, err := neo4jdb.GetRecordValue[neo4jdb.Relationship](record, "r")
	if err != nil {
		return nil, nil, err
	}
	if isnil {
		return nil, nil, errors.New("the record value for the relationship is nil")
	}

	e, err := relationshipToEdge(rel)
	if err != nil {
		return nil, nil, err
	}
	e.FromEntity = edge.FromEntity
	e.ToEntity = edge.ToEntity

	node, isnil, err := neo4jdb.GetRecordValue[neo4jdb.Node](record, "p")
	if err != nil {
		return e, nil, err
	}
	if isnil {
		return e, nil, errors.New("the record value for the tag is nil")
	}

	tag, err := nodeToEdgeTag(node)
	if err != nil || tag == nil {
		return e, nil, fmt.Errorf("failed to read the stored tag: %v", err)
	}
	tag.Edge = e
	return e, tag, nil
}
