// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"context"

	neo4jdb "github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"github.com/owasp-amass/asset-db/internal/namekey"
)

// nameNode is a stored name of an organization.
type nameNode struct {
	entity, name string
}

// foldNames stores the names of organizations written before their keys
// ignored case, or by another tool, under the key they have now, and makes
// one of those that differ in nothing else: the first one stored, with the
// better spelling and the relationships, sources and other tags of each. It
// is namekey.Fold for Neo4j. Each name is changed in a transaction of its
// own.
func (neo *NeoRepository) foldNames(ctx context.Context) error {
	result, err := neo4jdb.ExecuteQuery(ctx, neo.DB, "MATCH (n:Entity:Identifier) WHERE n.id_type IN $types "+
		"RETURN n.entity_id AS entity, n.unique_id AS key, n.id AS name, n.id_type AS idtype "+
		"ORDER BY n.created_at, n.entity_id", map[string]any{"types": namekey.Types()},
		neo4jdb.EagerResultTransformer, neo4jdb.ExecuteQueryWithDatabase(neo.dbname))
	if err != nil {
		return err
	}

	groups := map[string][]nameNode{}
	stale := map[string]bool{}
	for _, rec := range result.Records {
		text := func(field string) string {
			v, _, _ := neo4jdb.GetRecordValue[string](rec, field)
			return v
		}
		key := namekey.Key(text("idtype"), text("name"))
		groups[key] = append(groups[key], nameNode{entity: text("entity"), name: text("name")})
		stale[key] = stale[key] || text("key") != key
	}

	session := neo.DB.NewSession(ctx, neo4jdb.SessionConfig{DatabaseName: neo.dbname})
	defer func() { _ = session.Close(ctx) }()
	for key, group := range groups {
		if !stale[key] {
			continue
		}
		if _, err := session.ExecuteWrite(ctx, func(tx neo4jdb.ManagedTransaction) (any, error) {
			return nil, foldName(ctx, tx, key, group)
		}); err != nil {
			return err
		}
	}
	return nil
}

// foldName makes one name, under the key, of those in the group.
func foldName(ctx context.Context, tx neo4jdb.ManagedTransaction, key string, group []nameNode) error {
	run := func(query string, params map[string]any) ([]*neo4jdb.Record, error) {
		res, err := tx.Run(ctx, query, params)
		if err != nil {
			return nil, err
		}
		return res.Collect(ctx)
	}

	kept, spelling := group[0].entity, group[0].name
	for _, gone := range group[1:] {
		spelling = namekey.Spelling(spelling, gone.name)
		ends := map[string]any{"kept": kept, "gone": gone.entity}
		recs, err := run("MATCH (:Entity {entity_id: $gone})-[r]-() RETURN DISTINCT type(r) AS t", ends)
		if err != nil {
			return err
		}
		stmts := []string{keepTimes}
		for _, rec := range recs {
			rtype, _, err := neo4jdb.GetRecordValue[string](rec, "t")
			if err != nil {
				return err
			}
			if _, err := identifier(rtype); err != nil {
				return err
			}
			stmts = append(stmts, moveRelationships(rtype)...)
		}
		stmts = append(stmts,
			"MATCH (t:EntityTag {entity_id: $gone}) SET t.entity_id = $kept",
			"MATCH (t:EntityTag {entity_id: $kept})"+oneOfEachTag("entity_id"),
			"MATCH (n:Entity {entity_id: $gone}) DETACH DELETE n"+countDeletion)
		for _, stmt := range stmts {
			if _, err := run(stmt, ends); err != nil {
				return err
			}
		}
	}

	_, err := run("MATCH (n:Entity {entity_id: $kept}) SET n.unique_id = $key, n.id = $name",
		map[string]any{"kept": kept, "key": key, "name": spelling})
	return err
}

// keepTimes gives the name kept the last time either was seen. It was
// stored first already.
const keepTimes = "MATCH (k:Entity {entity_id: $kept}) MATCH (g:Entity {entity_id: $gone}) " +
	"WHERE g.updated_at > k.updated_at SET k.updated_at = g.updated_at"

// moveRelationships returns the statements that move the relationships of
// one type to the name kept. One it has already is seen when either was, and
// takes the tags of the other.
func moveRelationships(rtype string) []string {
	var out []string
	for _, arrow := range [][2]string{{"<-", "-"}, {"-", "->"}} {
		rel := func(v string) string { return arrow[0] + "[" + v + ":" + rtype + "]" + arrow[1] }
		out = append(out, "MATCH (g:Entity {entity_id: $gone})"+rel("r")+"(o:Entity) WHERE o.entity_id <> $kept "+
			"MATCH (k:Entity {entity_id: $kept}) MERGE (k)"+rel("n")+"(o) ON CREATE SET n = properties(r) "+
			"ON MATCH SET n.created_at = CASE WHEN r.created_at < n.created_at THEN r.created_at ELSE n.created_at END, "+
			"n.updated_at = CASE WHEN r.updated_at > n.updated_at THEN r.updated_at ELSE n.updated_at END "+
			"WITH r, n, elementId(r) AS was OPTIONAL MATCH (t:EdgeTag {edge_id: was}) SET t.edge_id = elementId(n) "+
			"WITH DISTINCT r DELETE r",
			"MATCH (:Entity {entity_id: $kept})"+rel("r")+"(:Entity) WITH elementId(r) AS id "+
				"MATCH (t:EdgeTag {edge_id: id})"+oneOfEachTag("edge_id"))
	}
	return out
}

// tagIdentityFields are the properties that tell the tags of one owner apart
// (tagIdentity), whatever their type.
var tagIdentityFields = []string{"ttype", "name", "property_name", "property_value", "data", "vuln_id",
	"description", "source"}

// oneOfEachTag follows a match of tags t. Of those that are the same tag on
// the same owner it keeps the one seen last, first seen when the earliest
// one was.
func oneOfEachTag(owner string) string {
	query := " WITH t ORDER BY t.updated_at DESC WITH t." + owner + " AS owner"
	for i, field := range tagIdentityFields {
		query += ", coalesce(t." + field + ", '') AS f" + string(rune('a'+i))
	}
	return query + ", collect(t) AS same, min(t.created_at) AS first WHERE size(same) > 1 " +
		"FOREACH (keep IN [head(same)] | SET keep.created_at = first) " +
		"FOREACH (extra IN tail(same) | DETACH DELETE extra)"
}

// storedName returns the spelling of the name stored under the key, or an
// empty string when there is none.
func (neo *NeoRepository) storedName(ctx context.Context, key string) string {
	result, err := neo4jdb.ExecuteQuery(ctx, neo.DB, "MATCH (n:Identifier {unique_id: $key}) RETURN n.id AS name",
		map[string]any{"key": key}, neo4jdb.EagerResultTransformer, neo4jdb.ExecuteQueryWithDatabase(neo.dbname))
	if err != nil || len(result.Records) == 0 {
		return ""
	}
	name, _, _ := neo4jdb.GetRecordValue[string](result.Records[0], "name")
	return name
}
