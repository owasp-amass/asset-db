// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype/zeronull"
	"github.com/owasp-amass/asset-db/repository/clean"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// Params: @entity_id, @ttype, @name, @value, @content(JSON)
// Returns the stored row, in selectEntityTagByIDText's columns (migration 044).
const tagEntityText = `SELECT * FROM public.entity_tag_upsert_row(@entity_id::bigint, @ttype::text, @name::text,
@value::text, @content::jsonb);`

// Param: @tag_id
const selectEntityTagByIDText = `SELECT t.tag_id, t.entity_id, t.created_at, t.updated_at, t.ttype_name, t.content 
FROM public.get_entity_tag_by_id(@tag_id::bigint) as t;`

// Params: @entity_id, @since, @names
const entityGetTagsText = `SELECT t.tag_id, t.created_at, t.updated_at, t.ttype_name, t.content 
FROM public.entity_get_tags(@entity_id::bigint, @since::timestamp, @names::text[]) as t;`

func (r *PostgresRepository) CreateEntityTag(ctx context.Context, entity *dbt.Entity, tag *dbt.EntityTag) (*dbt.EntityTag, error) {
	return r.CreateEntityProperty(ctx, entity, tag.Property)
}

func (r *PostgresRepository) CreateEntityProperty(ctx context.Context, entity *dbt.Entity, property oam.Property) (*dbt.EntityTag, error) {
	clean.Property(property)
	content, err := property.JSON()
	if err != nil {
		return nil, err
	}

	eid, err := strconv.ParseInt(entity.ID, 10, 64)
	if err != nil {
		return nil, err
	}

	var row tagRow
	j := NewRowJob(relaxed(ctx), tagEntityText, pgx.NamedArgs{
		"entity_id": eid,
		"ttype":     string(property.PropertyType()),
		"name":      property.Name(),
		"value":     property.Value(),
		"content":   string(content),
	}, func(pr pgx.Row) error {
		return pr.Scan(row.dest()...)
	})

	r.wpool.Submit(j)
	if err := j.Wait(); err != nil {
		return nil, err
	}
	return row.entityTag()
}

func (r *PostgresRepository) FindEntityTagById(ctx context.Context, id string) (*dbt.EntityTag, error) {
	tid, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return nil, err
	}

	var row tagRow
	j := NewRowJob(ctx, selectEntityTagByIDText, pgx.NamedArgs{
		"tag_id": tid,
	}, func(pr pgx.Row) error {
		return pr.Scan(row.dest()...)
	})

	r.rpool.Submit(j)
	if err := j.Wait(); err != nil {
		return nil, err
	}
	return row.entityTag()
}

func (r *PostgresRepository) FindEntityTags(ctx context.Context, entity *dbt.Entity, since time.Time, names ...string) ([]*dbt.EntityTag, error) {
	eid, err := strconv.ParseInt(entity.ID, 10, 64)
	if err != nil {
		return nil, err
	}

	return r.tagsForEntity(ctx, eid, since, names...)
}

func (r *PostgresRepository) DeleteEntityTag(ctx context.Context, id string) error {
	tid, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}

	_, err = r.removeEntityTag(ctx, tid)
	return err
}

// tagsForEntity lists all tag assignments for an entity (namespaced).
func (r *PostgresRepository) tagsForEntity(ctx context.Context, eid int64, since time.Time, names ...string) ([]*dbt.EntityTag, error) {
	if !since.IsZero() {
		since = since.UTC()
	}
	ts := zeronull.Timestamp(since)

	if len(names) == 0 {
		names = nil
	}

	var out []*dbt.EntityTag
	j := NewRowsJob(ctx, entityGetTagsText, pgx.NamedArgs{
		"entity_id": eid,
		"since":     ts,
		"names":     names,
	}, func(rows pgx.Rows) error {
		for rows.Next() {
			var tid int64
			var c, u time.Time
			var ttype, content string

			if err := rows.Scan(&tid, &c, &u, &ttype, &content); err != nil {
				continue
			}
			if tag := entityTagOfRow(eid, tid, c, u, ttype, content); tag != nil {
				out = append(out, tag)
			}
		}
		return rows.Err()
	})

	r.rpool.Submit(j)
	if err := j.Wait(); err != nil {
		return nil, err
	}

	if len(out) == 0 {
		return nil, errors.New("no tags found for entity")
	}
	return out, nil
}

// entityTagOfRow is the tag a stored row holds, or nil when its content is not
// a property the model has.
func entityTagOfRow(eid, tid int64, created, updated time.Time, ttype, content string) *dbt.EntityTag {
	prop, err := extractOAMProperty(ttype, json.RawMessage(content))
	if err != nil {
		return nil
	}

	return &dbt.EntityTag{
		ID:        strconv.FormatInt(tid, 10),
		CreatedAt: created.In(time.UTC).Local(),
		LastSeen:  updated.In(time.UTC).Local(),
		Property:  prop,
		Entity:    &dbt.Entity{ID: strconv.FormatInt(eid, 10)},
	}
}

// removeEntityTag deletes a specific tag from an entity.
func (r *PostgresRepository) removeEntityTag(ctx context.Context, tid int64) (int64, error) {
	j := NewExecJob(ctx, countedDelete(`DELETE FROM public.entity_tag WHERE tag_id = @tag_id`), pgx.NamedArgs{
		"tag_id": tid,
	}, func(tag pgconn.CommandTag) error {
		if tag.RowsAffected() == 0 {
			return errors.New("entity tag not found")
		}
		return nil
	})

	r.wpool.Submit(j)
	return tid, j.Wait()
}
