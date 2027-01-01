// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	dbt "github.com/owasp-amass/asset-db/types"
)

// Params: @ids::bigint[]
const tagsForEntitiesText = `
SELECT et.entity_id, et.tag_id, et.created_at, et.updated_at, tt.name, et.content
FROM public.entity_tag et JOIN public.tag_type_lu tt ON tt.id = et.ttype_id
WHERE et.entity_id = ANY(@ids::bigint[])
ORDER BY et.entity_id, et.updated_at DESC, et.tag_id DESC;`

// ReadTagsForEntities reads every tag of many entities in one query, by
// entity ID, each entity's most recently seen first. An entity without tags
// is absent.
func (r *PostgresRepository) ReadTagsForEntities(ctx context.Context, ids []string) (map[string][]*dbt.EntityTag, error) {
	if r == nil || r.rpool == nil {
		return nil, errors.New("missing PostgreSQL reader")
	}
	if len(ids) > MaxEntitiesByIds {
		return nil, fmt.Errorf("at most %d entity IDs may be read at once", MaxEntitiesByIds)
	}

	eids := make([]int64, 0, len(ids))
	for _, id := range ids {
		eid, err := strconv.ParseInt(id, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid entity ID %q: %w", id, err)
		}

		eids = append(eids, eid)
	}

	out := make(map[string][]*dbt.EntityTag, len(eids))
	if len(eids) == 0 {
		return out, nil
	}

	j := NewRowsJob(ctx, tagsForEntitiesText, pgx.NamedArgs{"ids": eids}, func(rows pgx.Rows) error {
		for rows.Next() {
			var eid, tid int64
			var c, u time.Time
			var ttype, content string

			if err := rows.Scan(&eid, &tid, &c, &u, &ttype, &content); err != nil {
				return err
			}
			if tag := entityTagOfRow(eid, tid, c, u, ttype, content); tag != nil {
				out[tag.Entity.ID] = append(out[tag.Entity.ID], tag)
			}
		}
		return rows.Err()
	})
	r.rpool.Submit(j)
	if err := j.Wait(); err != nil {
		return nil, err
	}

	return out, nil
}
