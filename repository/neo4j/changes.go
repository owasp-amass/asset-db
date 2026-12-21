// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"context"
	"strings"
	"time"

	neo4jdb "github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"github.com/owasp-amass/asset-db/types"
)

// countDeletion follows a deletion in the same query: it adds one to the
// deletion count when the deletion removed something. Aggregating over no
// rows still gives one row, so the count node is always there.
const countDeletion = ` WITH count(*) AS gone
MERGE (g:GraphChange {id: 1})
SET g.deletions = coalesce(g.deletions, 0) + CASE WHEN gone > 0 THEN 1 ELSE 0 END`

// changedEntitiesQuery lists the entities changed at or after $since: their
// nodes (which hold their assets), the tags on them and on their
// relationships, and both ends of each relationship of the given types.
// Relationships are asked one type at a time, since Neo4j indexes a
// relationship's updated_at only for one type (relationTimeIndexes in the
// migrations): a type with no index reads only its own relationships.
func changedEntitiesQuery(rtypes []string) string {
	parts := []string{
		`MATCH (n:Entity) WHERE n.updated_at >= $since RETURN n.entity_id AS id`,
		`MATCH (t:EntityTag) WHERE t.updated_at >= $since RETURN t.entity_id AS id`,
		`MATCH (t:EdgeTag) WHERE t.updated_at >= $since
  MATCH (a:Entity)-[r]->(:Entity) WHERE elementId(r) = t.edge_id RETURN a.entity_id AS id`,
		`MATCH (t:EdgeTag) WHERE t.updated_at >= $since
  MATCH (:Entity)-[r]->(b:Entity) WHERE elementId(r) = t.edge_id RETURN b.entity_id AS id`,
	}
	for _, rtype := range rtypes {
		if _, err := identifier(rtype); err != nil {
			continue
		}
		parts = append(parts, `MATCH (a:Entity)-[r:`+rtype+`]->(b:Entity) WHERE r.updated_at >= $since
  UNWIND [a.entity_id, b.entity_id] AS id RETURN id`)
	}

	return "CALL {\n  " + strings.Join(parts, "\n  UNION\n  ") + "\n}\nRETURN DISTINCT id"
}

// GraphChanges implements repository.ChangeReader. The store's times are
// written by its clients' clocks, so Now is this client's.
func (neo *NeoRepository) GraphChanges(ctx context.Context, since time.Time) (*types.GraphChanges, error) {
	tctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	out := &types.GraphChanges{Now: time.Now().UTC()}
	result, err := neo4jdb.ExecuteQuery(tctx, neo.DB,
		"OPTIONAL MATCH (g:GraphChange {id: 1}) RETURN coalesce(g.deletions, 0) AS deletions", nil,
		neo4jdb.EagerResultTransformer, neo4jdb.ExecuteQueryWithDatabase(neo.dbname))
	if err != nil {
		return nil, err
	}
	if len(result.Records) > 0 {
		if n, _, err := neo4jdb.GetRecordValue[int64](result.Records[0], "deletions"); err == nil {
			out.Deletions = n
		}
	}
	if since.IsZero() {
		return out, nil
	}

	result, err = neo4jdb.ExecuteQuery(tctx, neo.DB, "CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType", nil,
		neo4jdb.EagerResultTransformer, neo4jdb.ExecuteQueryWithDatabase(neo.dbname))
	if err != nil {
		return nil, err
	}
	var rtypes []string
	for _, record := range result.Records {
		if rtype, isnil, err := neo4jdb.GetRecordValue[string](record, "relationshipType"); err == nil && !isnil {
			rtypes = append(rtypes, rtype)
		}
	}

	result, err = neo4jdb.ExecuteQuery(tctx, neo.DB, changedEntitiesQuery(rtypes),
		map[string]any{"since": timeToNeo4jTime(since)},
		neo4jdb.EagerResultTransformer, neo4jdb.ExecuteQueryWithDatabase(neo.dbname))
	if err != nil {
		return nil, err
	}
	for _, record := range result.Records {
		id, isnil, err := neo4jdb.GetRecordValue[string](record, "id")
		if err != nil {
			return nil, err
		}
		if !isnil {
			out.EntityIDs = append(out.EntityIDs, id)
		}
	}

	// an entity node is labeled with its asset type and holds its asset
	result, err = neo4jdb.ExecuteQuery(tctx, neo.DB, `MATCH (n:Entity) WHERE n.updated_at >= $since
UNWIND labels(n) AS label WITH DISTINCT label WHERE label <> 'Entity' RETURN label`,
		map[string]any{"since": timeToNeo4jTime(since)},
		neo4jdb.EagerResultTransformer, neo4jdb.ExecuteQueryWithDatabase(neo.dbname))
	if err != nil {
		return nil, err
	}
	for _, record := range result.Records {
		if label, isnil, err := neo4jdb.GetRecordValue[string](record, "label"); err == nil && !isnil {
			out.AssetTypes = append(out.AssetTypes, label)
		}
	}

	return out, nil
}
