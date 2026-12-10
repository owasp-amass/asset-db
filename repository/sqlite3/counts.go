// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import "context"

// CountEntitiesByType implements repository.Counter.
func (r *SqliteRepository) CountEntitiesByType(ctx context.Context) (map[string]int64, error) {
	return r.counts(ctx, `SELECT lower(t.name), COUNT(*) FROM entity e
        JOIN entity_type_lu t ON t.id = e.etype_id GROUP BY lower(t.name)`)
}

// CountEdgesByLabel implements repository.Counter.
func (r *SqliteRepository) CountEdgesByLabel(ctx context.Context) (map[string]int64, error) {
	return r.counts(ctx, `SELECT lower(label), COUNT(*) FROM edge GROUP BY lower(label)`)
}

// counts reads a query's rows of a name and a count.
func (r *SqliteRepository) counts(ctx context.Context, query string) (map[string]int64, error) {
	ch := make(chan *rowsReadResult, 1)
	// the reader keeps a prepared statement by name: each query is named by
	// its text
	r.rpool.Submit(&rowsReadJob{Ctx: ctx, Name: query, SQLText: query, Result: ch})
	result := <-ch
	if result.Err != nil {
		return nil, result.Err
	}
	defer func() { _ = result.Rows.Close() }()

	out := map[string]int64{}
	for result.Rows.Next() {
		var name string
		var n int64
		if err := result.Rows.Scan(&name, &n); err != nil {
			return nil, err
		}
		out[name] += n
	}
	return out, result.Rows.Err()
}
