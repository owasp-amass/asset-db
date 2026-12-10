// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// CountEntitiesByType implements repository.Counter.
func (r *PostgresRepository) CountEntitiesByType(ctx context.Context) (map[string]int64, error) {
	return r.counts(ctx, `SELECT lower(t.name::text), count(*) FROM public.entity e
        JOIN public.entity_type_lu t ON t.id = e.etype_id GROUP BY 1`)
}

// CountEdgesByLabel implements repository.Counter.
func (r *PostgresRepository) CountEdgesByLabel(ctx context.Context) (map[string]int64, error) {
	return r.counts(ctx, `SELECT lower(label::text), count(*) FROM public.edge GROUP BY 1`)
}

// counts reads a query's rows of a name and a count.
func (r *PostgresRepository) counts(ctx context.Context, query string) (map[string]int64, error) {
	out := map[string]int64{}
	j := NewRowsJob(ctx, query, pgx.NamedArgs{}, func(rows pgx.Rows) error {
		for rows.Next() {
			var name string
			var n int64
			if err := rows.Scan(&name, &n); err != nil {
				return err
			}
			out[name] += n
		}
		return rows.Err()
	})
	r.rpool.Submit(j)
	if err := j.Wait(); err != nil {
		return nil, err
	}
	return out, nil
}
