// Copyright © by Jeff Foley 2017-2026. All rights reserved.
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

	"github.com/owasp-amass/asset-db/internal/valuequery"
	"github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// FindEdgesIntoAttribute reads the edges with a label that end at assets of
// a type whose field equals value, or contains it: the redirects into a
// domain's pages, say, without reading every page. It reads up to limit
// edges after the edge ID after, in edge ID order, and reports whether
// more matched. The matching assets are found once, by the field's index,
// and only their edges with the label are read, by the edge index on
// target and label.
func (r *PostgresRepository) FindEdgesIntoAttribute(ctx context.Context, label string, atype oam.AssetType,
	key, value string, contains bool, after string, limit int) ([]*types.Edge, bool, error) {
	if r == nil || r.DB == nil {
		return nil, false, errors.New("missing PostgreSQL reader")
	}
	if err := valuequery.Check(atype, key, value, limit); err != nil {
		return nil, false, err
	}
	if err := valuequery.CheckKey(key); err != nil {
		return nil, false, err
	}
	if label == "" || len(label) > 128 {
		return nil, false, errors.New("invalid edge label")
	}
	afterID, err := valuequery.After(after)
	if err != nil {
		return nil, false, errors.New("the page cursor must be an edge ID")
	}
	table := assetTable(atype)
	if table == "" {
		return nil, false, fmt.Errorf("unknown asset type %q", atype)
	}

	targets, arg := attributeQuery(table, key, value, contains)
	query := `WITH targets AS MATERIALIZED (` + targets + `)
        SELECT e.edge_id,t.name,e.from_entity_id,e.to_entity_id,e.content,e.created_at,e.updated_at
        FROM targets m JOIN public.edge e ON e.to_entity_id = m.entity_id AND e.label = $3
        JOIN public.edge_type_lu t ON t.id = e.etype_id
        WHERE e.edge_id > $4 ORDER BY e.edge_id LIMIT $5`
	rows, err := r.DB.QueryContext(ctx, query, table, arg, strings.ToLower(label), afterID, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = rows.Close() }()

	var out []*types.Edge
	for rows.Next() {
		if len(out) >= limit {
			return out, true, nil
		}

		var id, from, to int64
		var etype, raw string
		var c, u time.Time
		if err := rows.Scan(&id, &etype, &from, &to, &raw, &c, &u); err != nil {
			return nil, false, err
		}
		rel, err := extractOAMRelation(etype, json.RawMessage(raw))
		if err != nil {
			return nil, false, err
		}

		out = append(out, &types.Edge{ID: strconv.FormatInt(id, 10), Relation: rel,
			FromEntity: &types.Entity{ID: strconv.FormatInt(from, 10)},
			ToEntity:   &types.Entity{ID: strconv.FormatInt(to, 10)}, CreatedAt: c.UTC(), LastSeen: u.UTC()})
	}

	return out, false, rows.Err()
}
