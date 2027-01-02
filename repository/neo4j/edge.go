// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	neo4jdb "github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"github.com/owasp-amass/asset-db/repository/clean"
	"github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// CreateEdge implements the Repository interface.
func (neo *NeoRepository) CreateEdge(ctx context.Context, edge *types.Edge) (*types.Edge, error) {
	if err := validEdge(edge); err != nil {
		return nil, err
	}

	if edge.LastSeen.IsZero() {
		edge.LastSeen = time.Now()
	}
	// ensure that duplicate relationships are not entered into the database
	if e, found := neo.isDuplicateEdge(edge, edge.LastSeen); found {
		return e, nil
	}

	if edge.CreatedAt.IsZero() {
		edge.CreatedAt = time.Now()
	}

	props, err := edgePropsMap(edge)
	if err != nil {
		return nil, err
	}

	tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	query, params, err := createEdgeQuery(edge.FromEntity.ID, edge.ToEntity.ID, edge.Relation.Label(), props)
	if err != nil {
		return nil, err
	}

	result, err := neo4jdb.ExecuteQuery(tctx, neo.DB, query, params,
		neo4jdb.EagerResultTransformer,
		neo4jdb.ExecuteQueryWithDatabase(neo.dbname),
	)
	if err != nil {
		return nil, err
	}
	if len(result.Records) == 0 {
		return nil, errors.New("no records returned from the query")
	}

	rel, isnil, err := neo4jdb.GetRecordValue[neo4jdb.Relationship](result.Records[0], "r")
	if err != nil {
		return nil, err
	}
	if isnil {
		return nil, errors.New("the record value for the relationship is nil")
	}

	r, err := relationshipToEdge(rel)
	if err != nil {
		return nil, err
	}

	r.FromEntity = edge.FromEntity
	r.ToEntity = edge.ToEntity
	return r, nil
}

// validEdge checks that an edge has both entities and a relation that the
// taxonomy allows between them.
func validEdge(edge *types.Edge) error {
	if edge == nil || edge.Relation == nil || edge.FromEntity == nil ||
		edge.FromEntity.Asset == nil || edge.ToEntity == nil || edge.ToEntity.Asset == nil {
		return errors.New("failed input validation checks")
	}
	clean.Relation(edge.Relation)

	// A port relation is stored under its own name (tcp_port_443) but is the
	// "port" relationship in the taxonomy, as the SQL repositories check it.
	label := edge.Relation.Label()
	if edge.Relation.RelationType() == oam.PortRelation {
		label = "port"
	}
	if !oam.ValidRelationship(edge.FromEntity.Asset.AssetType(),
		label, edge.Relation.RelationType(), edge.ToEntity.Asset.AssetType()) {
		return fmt.Errorf("%s -%s-> %s is not valid in the taxonomy",
			edge.FromEntity.Asset.AssetType(), edge.Relation.Label(), edge.ToEntity.Asset.AssetType())
	}
	return nil
}

// isDuplicateEdge checks if the relationship between source and dest already exists.
func (neo *NeoRepository) isDuplicateEdge(edge *types.Edge, updated time.Time) (*types.Edge, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	out, found := neo.storedEdge(ctx, edge)
	if !found {
		return nil, false
	}
	_ = neo.edgeSeen(out, updated)

	e, err := neo.FindEdgeById(ctx, out.ID)
	if err != nil {
		return nil, false
	}
	return e, true
}

// storedEdge returns the stored edge that is the same relation between the
// same entities as edge, if there is one.
func (neo *NeoRepository) storedEdge(ctx context.Context, edge *types.Edge) (*types.Edge, bool) {
	outs, err := neo.OutgoingEdges(ctx, edge.FromEntity, time.Time{}, edge.Relation.Label())
	if err != nil {
		return nil, false
	}

	for _, out := range outs {
		if edge.ToEntity.ID == out.ToEntity.ID && sameRelation(edge.Relation, out.Relation) {
			return out, true
		}
	}
	return nil, false
}

// sameRelation reports whether two relations are the same edge, as the SQL
// repositories identify one: the same type and label, and for a DNS relation
// the same record type. A resolver's TTL counts down, and a record's other
// fields can change, without making it another record.
func sameRelation(a, b oam.Relation) bool {
	if a == nil || b == nil || a.RelationType() != b.RelationType() || a.Label() != b.Label() {
		return false
	}

	if ra, ok := dnsRecordType(a); ok {
		rb, ok := dnsRecordType(b)
		return ok && ra == rb
	}
	return reflect.DeepEqual(a, b)
}

func dnsRecordType(r oam.Relation) (int, bool) {
	switch v := r.(type) {
	case *oamdns.BasicDNSRelation:
		return v.Header.RRType, true
	case oamdns.BasicDNSRelation:
		return v.Header.RRType, true
	case *oamdns.PrefDNSRelation:
		return v.Header.RRType, true
	case oamdns.PrefDNSRelation:
		return v.Header.RRType, true
	case *oamdns.SRVDNSRelation:
		return v.Header.RRType, true
	case oamdns.SRVDNSRelation:
		return v.Header.RRType, true
	}
	return 0, false
}

// edgeSeen updates the updated_at timestamp for the specified edge.
func (neo *NeoRepository) edgeSeen(rel *types.Edge, updated time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	query, params := edgeSeenQuery(rel.ID, updated)
	_, err := neo4jdb.ExecuteQuery(ctx, neo.DB, query, params,
		neo4jdb.EagerResultTransformer,
		neo4jdb.ExecuteQueryWithDatabase(neo.dbname),
	)
	return err
}

// FindEdgeById implements the Repository interface.
func (neo *NeoRepository) FindEdgeById(ctx context.Context, id string) (*types.Edge, error) {
	tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	result, err := neo4jdb.ExecuteQuery(tctx, neo.DB,
		"MATCH (from:Entity)-[r]->(to:Entity) WHERE elementId(r) = $eid RETURN r, from.entity_id AS fid, to.entity_id AS tid",
		map[string]interface{}{
			"eid": id,
		},
		neo4jdb.EagerResultTransformer,
		neo4jdb.ExecuteQueryWithDatabase(neo.dbname),
	)

	if err != nil {
		return nil, err
	}
	if len(result.Records) == 0 {
		return nil, errors.New("no edge was found")
	}

	r, isnil, err := neo4jdb.GetRecordValue[neo4jdb.Relationship](result.Records[0], "r")
	if err != nil {
		return nil, err
	}
	if isnil {
		return nil, errors.New("the record value for the relationship is nil")
	}

	fid, isnil, err := neo4jdb.GetRecordValue[string](result.Records[0], "fid")
	if err != nil {
		return nil, err
	}
	if isnil {
		return nil, errors.New("the record value for the from entity ID is nil")
	}

	tid, isnil, err := neo4jdb.GetRecordValue[string](result.Records[0], "tid")
	if err != nil {
		return nil, err
	}
	if isnil {
		return nil, errors.New("the record value for the to entity ID is nil")
	}

	edge, err := relationshipToEdge(r)
	if err != nil {
		return nil, err
	}
	edge.FromEntity = &types.Entity{ID: fid}
	edge.ToEntity = &types.Entity{ID: tid}
	return edge, err
}

// IncomingEdges implements the Repository interface.
func (neo *NeoRepository) IncomingEdges(ctx context.Context, entity *types.Entity, since time.Time, labels ...string) ([]*types.Edge, error) {
	tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	query, params := edgesQuery(entity.ID, true, since)
	result, err := neo4jdb.ExecuteQuery(tctx, neo.DB, query, params,
		neo4jdb.EagerResultTransformer,
		neo4jdb.ExecuteQueryWithDatabase(neo.dbname),
	)
	if err != nil {
		return nil, err
	}

	var results []*types.Edge
	for _, record := range result.Records {
		r, isnil, err := neo4jdb.GetRecordValue[neo4jdb.Relationship](record, "r")
		if err != nil {
			continue
		}
		if isnil {
			continue
		}

		if len(labels) > 0 {
			var found bool

			for _, label := range labels {
				if strings.EqualFold(label, r.Type) {
					found = true
					break
				}
			}

			if !found {
				continue
			}
		}

		fid, isnil, err := neo4jdb.GetRecordValue[string](record, "fid")
		if err != nil {
			continue
		}
		if isnil {
			continue
		}

		edge, err := relationshipToEdge(r)
		if err != nil {
			continue
		}
		edge.FromEntity = &types.Entity{ID: fid}
		edge.ToEntity = entity
		results = append(results, edge)
	}

	if len(results) == 0 {
		return nil, errors.New("zero edges found")
	}
	return results, nil
}

// OutgoingEdges implements the Repository interface.
func (neo *NeoRepository) OutgoingEdges(ctx context.Context, entity *types.Entity, since time.Time, labels ...string) ([]*types.Edge, error) {
	tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	query, params := edgesQuery(entity.ID, false, since)
	result, err := neo4jdb.ExecuteQuery(tctx, neo.DB, query, params,
		neo4jdb.EagerResultTransformer,
		neo4jdb.ExecuteQueryWithDatabase(neo.dbname),
	)
	if err != nil {
		return nil, err
	}

	var results []*types.Edge
	for _, record := range result.Records {
		r, isnil, err := neo4jdb.GetRecordValue[neo4jdb.Relationship](record, "r")
		if err != nil {
			continue
		}
		if isnil {
			continue
		}

		if len(labels) > 0 {
			var found bool

			for _, label := range labels {
				if strings.EqualFold(label, r.Type) {
					found = true
					break
				}
			}

			if !found {
				continue
			}
		}

		tid, isnil, err := neo4jdb.GetRecordValue[string](record, "tid")
		if err != nil {
			continue
		}
		if isnil {
			continue
		}

		edge, err := relationshipToEdge(r)
		if err != nil {
			continue
		}
		edge.FromEntity = entity
		edge.ToEntity = &types.Entity{ID: tid}
		results = append(results, edge)
	}

	if len(results) == 0 {
		return nil, errors.New("zero edges found")
	}
	return results, nil
}

// deleteEdgeQuery deletes an edge and its tags. Neo4j gives the ID of a
// deleted relationship to a new one, which would take over tags left behind.
const deleteEdgeQuery = `MATCH ()-[r]->() WHERE elementId(r) = $eid
OPTIONAL MATCH (t:EdgeTag {edge_id: $eid})
WITH r, collect(t) AS tags
FOREACH (t IN tags | DETACH DELETE t)
DELETE r` + countDeletion

// DeleteEdge implements the Repository interface.
func (neo *NeoRepository) DeleteEdge(ctx context.Context, id string) error {
	tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	_, err := neo4jdb.ExecuteQuery(tctx, neo.DB,
		deleteEdgeQuery,
		map[string]interface{}{
			"eid": id,
		},
		neo4jdb.EagerResultTransformer,
		neo4jdb.ExecuteQueryWithDatabase(neo.dbname),
	)

	return err
}
