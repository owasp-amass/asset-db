// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	dbt "github.com/owasp-amass/asset-db/types"
)

// ReadTagsForEntities reads every tag of many entities in one query, by
// entity ID, each entity's most recently seen first. An entity without tags
// is absent.
func (r *SqliteRepository) ReadTagsForEntities(ctx context.Context, ids []string) (map[string][]*dbt.EntityTag, error) {
	if r == nil || r.rpool == nil {
		return nil, errors.New("missing SQLite reader")
	}
	if len(ids) > MaxEntitiesByIds {
		return nil, fmt.Errorf("at most %d entity IDs may be read at once", MaxEntitiesByIds)
	}

	args := make([]any, 0, len(ids))
	for _, id := range ids {
		eid, err := strconv.ParseInt(id, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid entity ID %q: %w", id, err)
		}

		args = append(args, eid)
	}

	out := make(map[string][]*dbt.EntityTag, len(args))
	if len(args) == 0 {
		return out, nil
	}

	query := `SELECT et.entity_id, et.tag_id, et.created_at, et.updated_at, tt.name, et.content
        FROM entity_tag et JOIN tag_type_lu tt ON tt.id = et.ttype_id
        WHERE et.entity_id IN (` + strings.TrimSuffix(strings.Repeat("?,", len(args)), ",") + `)
        ORDER BY et.entity_id, et.updated_at DESC, et.tag_id DESC`
	ch := make(chan *rowsReadResult, 1)
	r.rpool.Submit(&rowsReadJob{Ctx: ctx, Name: fmt.Sprintf("entity.tags_for_entities.%d", len(args)),
		SQLText: query, Args: args, Result: ch})
	var result *rowsReadResult
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case result = <-ch:
	}
	if result.Err != nil {
		return nil, result.Err
	}
	defer func() { _ = result.Rows.Close() }()

	for result.Rows.Next() {
		var eid, tid int64
		var created, updated, ttype, content string

		if err := result.Rows.Scan(&eid, &tid, &created, &updated, &ttype, &content); err != nil {
			return nil, err
		}

		tag, err := entityTagOfRow(eid, tid, created, updated, ttype, content)
		if err != nil {
			return nil, err
		}

		out[tag.Entity.ID] = append(out[tag.Entity.ID], tag)
	}

	return out, result.Rows.Err()
}
