// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/owasp-amass/asset-db/repository/clean"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// Params: the edge's @etype, @label, @from, @to, @content and its tag's
// @ttype, @name, @value, @tcontent. Returns the edge's row and the tag's
// (migration 044).
const edgeWithTagText = `SELECT * FROM public.edge_upsert_with_tag(@etype::text, @label::text, @from::bigint,
@to::bigint, @content::jsonb, @ttype::text, @name::text, @value::text, @tcontent::jsonb);`

// tagRow is an entity or edge tag as the reads by ID and the upserts return
// it: the tag, the entity or edge it is on, its times, type and content.
type tagRow struct {
	id, owner      int64
	c, u           time.Time
	ttype, content string
}

func (row *tagRow) dest() []any {
	return []any{&row.id, &row.owner, &row.c, &row.u, &row.ttype, &row.content}
}

func (row *tagRow) property() (oam.Property, error) {
	return extractOAMProperty(row.ttype, json.RawMessage(row.content))
}

func (row *tagRow) entityTag() (*dbt.EntityTag, error) {
	prop, err := row.property()
	if err != nil {
		return nil, err
	}
	return &dbt.EntityTag{
		ID:        strconv.FormatInt(row.id, 10),
		CreatedAt: row.c.In(time.UTC).Local(),
		LastSeen:  row.u.In(time.UTC).Local(),
		Property:  prop,
		Entity:    &dbt.Entity{ID: strconv.FormatInt(row.owner, 10)},
	}, nil
}

func (row *tagRow) edgeTag() (*dbt.EdgeTag, error) {
	prop, err := row.property()
	if err != nil {
		return nil, err
	}
	return &dbt.EdgeTag{
		ID:        strconv.FormatInt(row.id, 10),
		CreatedAt: row.c.In(time.UTC).Local(),
		LastSeen:  row.u.In(time.UTC).Local(),
		Property:  prop,
		Edge:      &dbt.Edge{ID: strconv.FormatInt(row.owner, 10)},
	}, nil
}

// CreateEdgeWithProperty implements repository.EdgePropertyWriter: the edge
// and one property on it (its source) are written in one statement, so the
// caller waits on one batched write instead of two.
func (r *PostgresRepository) CreateEdgeWithProperty(ctx context.Context, edge *dbt.Edge,
	property oam.Property) (*dbt.Edge, *dbt.EdgeTag, error) {
	if property == nil {
		return nil, nil, fmt.Errorf("nil property provided")
	}
	clean.Property(property)
	args, err := r.edgeArgs(ctx, edge)
	if err != nil {
		return nil, nil, err
	}
	content, err := property.JSON()
	if err != nil {
		return nil, nil, err
	}
	args["ttype"] = string(property.PropertyType())
	args["name"] = property.Name()
	args["value"] = property.Value()
	args["tcontent"] = string(content)

	var er edgeRow
	var tr tagRow
	j := NewRowJob(relaxed(ctx), edgeWithTagText, args, func(pr pgx.Row) error {
		dest := append(er.dest(), &tr.id, &tr.c, &tr.u, &tr.ttype, &tr.content)
		if err := pr.Scan(dest...); err != nil {
			return err
		}
		tr.owner = er.id
		return nil
	})

	r.wpool.Submit(j)
	if err := j.Wait(); err != nil {
		return nil, nil, fmt.Errorf("failed to upsert edge: %v", err)
	}

	e, err := er.edge()
	if err != nil {
		return nil, nil, err
	}
	tag, err := tr.edgeTag()
	if err != nil {
		return e, nil, err
	}
	tag.Edge = e
	return e, tag, nil
}
