// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/owasp-amass/asset-db/internal/urlkey"
	dbt "github.com/owasp-amass/asset-db/types"
)

// Params: @urls::text[]
const entityIDsByURLsText = `
SELECT e.entity_id FROM public.url u
JOIN public.entity e ON e.table_name = 'public.url'::citext AND e.row_id = u.id
WHERE u.raw_url = ANY(@urls::text[]);`

// FindEntitiesByURLs returns the URL entities stored for urls, in no set
// order. A URL that is not stored is left out.
func (r *PostgresRepository) FindEntitiesByURLs(ctx context.Context, urls []string) ([]*dbt.Entity, error) {
	if r == nil || r.rpool == nil {
		return nil, errors.New("missing PostgreSQL reader")
	}
	if len(urls) > MaxEntitiesByIds {
		return nil, fmt.Errorf("at most %d URLs may be read at once", MaxEntitiesByIds)
	}
	if len(urls) == 0 {
		return nil, nil
	}

	keys := make([]string, 0, len(urls))
	for _, u := range urls {
		keys = append(keys, urlkey.Key(u))
	}

	var ids []string
	j := NewRowsJob(ctx, entityIDsByURLsText, pgx.NamedArgs{"urls": keys}, func(rows pgx.Rows) error {
		for rows.Next() {
			var eid int64
			if err := rows.Scan(&eid); err != nil {
				return err
			}

			ids = append(ids, strconv.FormatInt(eid, 10))
		}
		return rows.Err()
	})
	r.rpool.Submit(j)
	if err := j.Wait(); err != nil {
		return nil, err
	}

	return r.FindEntitiesByIds(ctx, ids)
}
