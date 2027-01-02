// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype/zeronull"
	"github.com/owasp-amass/asset-db/repository/clean"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
)

// Params: @etype, @label, @from, @to, @content(JSON)
// Returns the stored row, in selectEdgeByIDText's columns (migration 044).
const edgeUpsertText = `SELECT * FROM public.edge_upsert_row(@etype::text, @label::text, @from::bigint, @to::bigint,
@content::jsonb);`

// Params: edge_id
const selectEdgeByIDText = `
SELECT e.edge_id, e.created_at, e.updated_at, t.name, e.from_entity_id, e.to_entity_id, e.content
FROM public.edge e
JOIN public.edge_type_lu t ON t.id = e.etype_id
WHERE e.edge_id = @edge_id;`

// edgesForEntityText reads an entity's edges in one direction, as
// public.edges_for_entity does. The direction is in the text rather than a
// parameter: a prepared statement's generic plan cannot tell the
// directions apart, so it read both the from and the to index and
// filtered, which for an entity with many incoming edges made every
// outgoing read walk all of them.
// Params: @entity_id::bigint, @since::timestamp, @labels::text[]
func edgesForEntityText(dir string) string {
	where := "e.from_entity_id = @entity_id::bigint"
	switch dir {
	case "in":
		where = "e.to_entity_id = @entity_id::bigint"
	case "both":
		where = "(e.from_entity_id = @entity_id::bigint OR e.to_entity_id = @entity_id::bigint)"
	}

	return `SELECT e.edge_id, e.created_at, e.updated_at, te.name, e.from_entity_id, e.to_entity_id, e.label, e.content
FROM public.edge e JOIN public.edge_type_lu te ON te.id = e.etype_id
WHERE ` + where + `
  AND (@since::timestamp IS NULL OR e.updated_at >= @since::timestamp)
  AND (@labels::citext[] IS NULL OR e.label = ANY(@labels::citext[]))
ORDER BY e.updated_at DESC, e.edge_id DESC;`
}

func (r *PostgresRepository) CreateEdge(ctx context.Context, edge *dbt.Edge) (*dbt.Edge, error) {
	args, err := r.edgeArgs(ctx, edge)
	if err != nil {
		return nil, err
	}

	var row edgeRow
	j := NewRowJob(relaxed(ctx), edgeUpsertText, args, func(pr pgx.Row) error {
		return pr.Scan(row.dest()...)
	})

	r.wpool.Submit(j)
	if err := j.Wait(); err != nil {
		return nil, fmt.Errorf("failed to upsert edge: %v", err)
	}

	return row.edge()
}

// edgeArgs checks the edge against its entities' types and returns the
// upsert's parameters: @etype, @label, @from, @to and @content.
func (r *PostgresRepository) edgeArgs(ctx context.Context, edge *dbt.Edge) (pgx.NamedArgs, error) {
	if edge == nil {
		return nil, fmt.Errorf("nil edge provided")
	}

	if edge.Relation == nil {
		return nil, fmt.Errorf("edge relation cannot be nil")
	}
	clean.Relation(edge.Relation)

	if edge.FromEntity == nil || edge.ToEntity == nil {
		return nil, fmt.Errorf("both FromEntity and ToEntity must be set")
	}

	fromID, err := strconv.ParseInt(edge.FromEntity.ID, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid FromEntity ID: %v", err)
	}

	toID, err := strconv.ParseInt(edge.ToEntity.ID, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid ToEntity ID: %v", err)
	}

	// The relationship is checked against the entities' types, which come
	// from the type cache or one query for both.
	types, err := r.entityTypesOf(ctx, fromID, toID)
	if err != nil {
		return nil, fmt.Errorf("failed to find the entity types: %v", err)
	}

	fromtype, ok := assetTypes[types[fromID]]
	if !ok {
		return nil, fmt.Errorf("failed to find FromEntity: %v", errEntityTypeUnknown(types[fromID]))
	}

	totype, ok := assetTypes[types[toID]]
	if !ok {
		return nil, fmt.Errorf("failed to find ToEntity: %v", errEntityTypeUnknown(types[toID]))
	}

	label := edge.Relation.Label()
	rtype := edge.Relation.RelationType()
	if rtype == oam.PortRelation {
		label = "port"
	}

	if !oam.ValidRelationship(fromtype, label, rtype, totype) {
		return nil, fmt.Errorf("invalid relationship between %s and %s", fromtype, totype)
	}

	content, err := edge.Relation.JSON()
	if err != nil {
		return nil, fmt.Errorf("failed to marshal edge relation to JSON: %v", err)
	}

	return pgx.NamedArgs{
		"etype":   string(rtype),
		"label":   label,
		"from":    fromID,
		"to":      toID,
		"content": string(content),
	}, nil
}

func (r *PostgresRepository) FindEdgeById(ctx context.Context, id string) (*dbt.Edge, error) {
	eid, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid edge ID: %v", err)
	}

	return r.idToEdge(ctx, eid)
}

func (r *PostgresRepository) idToEdge(ctx context.Context, id int64) (*dbt.Edge, error) {
	var row edgeRow
	j := NewRowJob(ctx, selectEdgeByIDText, pgx.NamedArgs{
		"edge_id": id,
	}, func(pr pgx.Row) error {
		return pr.Scan(row.dest()...)
	})

	r.rpool.Submit(j)
	if err := j.Wait(); err != nil {
		return nil, err
	}
	return row.edge()
}

// edgeRow is an edge as selectEdgeByIDText and the upserts return it.
type edgeRow struct {
	id, from, to int64
	c, u         time.Time
	etype, raw   string
}

func (row *edgeRow) dest() []any {
	return []any{&row.id, &row.c, &row.u, &row.etype, &row.from, &row.to, &row.raw}
}

func (row *edgeRow) edge() (*dbt.Edge, error) {
	rel, err := extractOAMRelation(row.etype, json.RawMessage(row.raw))
	if err != nil {
		return nil, fmt.Errorf("failed to extract OAM relation: %v", err)
	}

	edge := &dbt.Edge{
		ID:         strconv.FormatInt(row.id, 10),
		CreatedAt:  row.c.In(time.UTC).Local(),
		LastSeen:   row.u.In(time.UTC).Local(),
		Relation:   rel,
		FromEntity: &dbt.Entity{ID: strconv.FormatInt(row.from, 10)},
		ToEntity:   &dbt.Entity{ID: strconv.FormatInt(row.to, 10)},
	}
	if edge.CreatedAt.IsZero() || edge.LastSeen.IsZero() {
		return nil, errors.New("failed to obtain the edge timestamps")
	}
	return edge, nil
}

func extractOAMRelation(etype string, content json.RawMessage) (oam.Relation, error) {
	err := errors.New("failed to extract relation from the JSON")

	if len(content) == 0 {
		return nil, err
	}

	var rel oam.Relation
	switch strings.ToLower(etype) {
	case strings.ToLower(string(oam.BasicDNSRelation)):
		var r oamdns.BasicDNSRelation
		if e := json.Unmarshal(content, &r); e == nil {
			rel = &r
			err = nil
		}
	case strings.ToLower(string(oam.PortRelation)):
		var r oamgen.PortRelation
		if e := json.Unmarshal(content, &r); e == nil {
			rel = &r
			err = nil
		}
	case strings.ToLower(string(oam.PrefDNSRelation)):
		var r oamdns.PrefDNSRelation
		if e := json.Unmarshal(content, &r); e == nil {
			rel = &r
			err = nil
		}
	case strings.ToLower(string(oam.SimpleRelation)):
		var r oamgen.SimpleRelation
		if e := json.Unmarshal(content, &r); e == nil {
			rel = &r
			err = nil
		}
	case strings.ToLower(string(oam.SRVDNSRelation)):
		var r oamdns.SRVDNSRelation
		if e := json.Unmarshal(content, &r); e == nil {
			rel = &r
			err = nil
		}
	default:
		return nil, fmt.Errorf("unsupported edge type: %s", etype)
	}

	return rel, err
}

func (r *PostgresRepository) IncomingEdges(ctx context.Context, entity *dbt.Entity, since time.Time, labels ...string) ([]*dbt.Edge, error) {
	eid, err := strconv.ParseInt(entity.ID, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid entity ID: %v", err)
	}

	return r.findEdgesForEntity(ctx, eid, "in", since, labels...)
}

func (r *PostgresRepository) OutgoingEdges(ctx context.Context, entity *dbt.Entity, since time.Time, labels ...string) ([]*dbt.Edge, error) {
	eid, err := strconv.ParseInt(entity.ID, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid entity ID: %v", err)
	}

	return r.findEdgesForEntity(ctx, eid, "out", since, labels...)
}

func (r *PostgresRepository) DeleteEdge(ctx context.Context, id string) error {
	eid, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid edge ID: %v", err)
	}

	return r.deleteEdgeByID(ctx, eid)
}

// findEdgesForEntity returns edges incident to entityID.
// dir = "out", "in", or "" (both). etype optional ("" = any).
// since limits by updated_at >= since (zero time => no limit).
// limit <= 0 => no explicit LIMIT.
func (r *PostgresRepository) findEdgesForEntity(ctx context.Context, eid int64, dir string, since time.Time, labels ...string) ([]*dbt.Edge, error) {
	if dir != "in" && dir != "out" && dir != "both" {
		return nil, fmt.Errorf("invalid direction: %s", dir)
	}

	if !since.IsZero() {
		since = since.UTC()
	}

	ts := zeronull.Timestamp(since)

	if len(labels) == 0 {
		labels = nil
	}

	var out []*dbt.Edge
	j := NewRowsJob(ctx, edgesForEntityText(dir), pgx.NamedArgs{
		"entity_id": eid,
		"since":     ts,
		"labels":    labels,
	}, func(rows pgx.Rows) error {
		for rows.Next() {
			var c, u time.Time
			var etype, label, raw string
			var rowid, fromid, toid int64

			if err := rows.Scan(&rowid, &c, &u,
				&etype, &fromid, &toid, &label, &raw); err != nil {
				continue
			}

			rel, err := extractOAMRelation(etype, json.RawMessage(raw))
			if err != nil {
				continue
			}

			edge := &dbt.Edge{
				ID:         strconv.FormatInt(rowid, 10),
				CreatedAt:  c.In(time.UTC).Local(),
				LastSeen:   u.In(time.UTC).Local(),
				Relation:   rel,
				FromEntity: &dbt.Entity{ID: strconv.FormatInt(fromid, 10)},
				ToEntity:   &dbt.Entity{ID: strconv.FormatInt(toid, 10)},
			}

			if !edge.CreatedAt.IsZero() && !edge.LastSeen.IsZero() {
				out = append(out, edge)
			}
		}

		return rows.Err()
	})

	r.rpool.Submit(j)
	if err := j.Wait(); err != nil {
		return nil, err
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("zero edges found for entity %d", eid)
	}

	return out, nil
}

// deleteEdgeByID removes a single edge and cascades its tag mappings (if FK CASCADE present).
func (r *PostgresRepository) deleteEdgeByID(ctx context.Context, id int64) error {
	j := NewExecJob(ctx, countedDelete(`DELETE FROM edge WHERE edge_id = @edge_id`), pgx.NamedArgs{
		"edge_id": id,
	}, func(tag pgconn.CommandTag) error {
		if tag.RowsAffected() == 0 {
			return errors.New("edge not found")
		}

		return nil
	})

	r.wpool.Submit(j)
	return j.Wait()
}
