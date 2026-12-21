// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/owasp-amass/asset-db/types"
)

const (
	// the rows are the planner's estimate, kept with the table, when it is
	// larger than the live count, which a restart sets back to 0
	tableStatsText = `SELECT s.relname::text, greatest(c.reltuples::bigint, s.n_live_tup), s.seq_scan,
s.seq_tup_read, coalesce(s.idx_scan, 0)
FROM pg_stat_user_tables s JOIN pg_class c ON c.oid = s.relid
WHERE s.schemaname = 'public' ORDER BY s.seq_tup_read DESC, s.relname`

	indexStatsText = `SELECT relname::text, indexrelname::text, idx_scan, pg_relation_size(indexrelid)
FROM pg_stat_user_indexes WHERE schemaname = 'public' ORDER BY idx_scan, pg_relation_size(indexrelid) DESC, indexrelname`

	// whether the extension is created; whether Postgres loaded it shows
	// only when its statistics are read, since the setting that says so is
	// not readable by an ordinary user
	statementsCreatedText = `SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_stat_statements')`

	// the queries of this database only; their text is as pg_stat_statements
	// keeps it, with values made parameters, and cut short
	statementStatsText = `SELECT left(query, 400), calls, total_exec_time, mean_exec_time, rows
FROM pg_stat_statements
WHERE dbid = (SELECT oid FROM pg_database WHERE datname = current_database())
ORDER BY total_exec_time DESC LIMIT @limit`
)

// QueryStats implements repository.StatsReader.
func (r *PostgresRepository) QueryStats(ctx context.Context, statements int) (*types.QueryStats, error) {
	if statements <= 0 || statements > types.MaxStatements {
		statements = types.MaxStatements
	}

	out := &types.QueryStats{Tables: []types.TableStats{}, Indexes: []types.IndexStats{}}
	if err := r.statsRows(ctx, tableStatsText, nil, func(rows pgx.Rows) error {
		var t types.TableStats
		if err := rows.Scan(&t.Name, &t.Rows, &t.SeqScans, &t.SeqRowsRead, &t.IndexScans); err != nil {
			return err
		}
		out.Tables = append(out.Tables, t)
		return nil
	}); err != nil {
		return nil, err
	}
	if err := r.statsRows(ctx, indexStatsText, nil, func(rows pgx.Rows) error {
		var i types.IndexStats
		if err := rows.Scan(&i.Table, &i.Name, &i.Scans, &i.Bytes); err != nil {
			return err
		}
		out.Indexes = append(out.Indexes, i)
		return nil
	}); err != nil {
		return nil, err
	}

	var created bool
	if err := r.statsRows(ctx, statementsCreatedText, nil, func(rows pgx.Rows) error {
		return rows.Scan(&created)
	}); err != nil {
		return nil, err
	}
	if !created {
		out.NotRecorded = "pg_stat_statements is not created: create the extension as a superuser, and start " +
			"Postgres with shared_preload_libraries=pg_stat_statements"
		return out, nil
	}
	if err := r.statsRows(ctx, statementStatsText, pgx.NamedArgs{"limit": statements}, func(rows pgx.Rows) error {
		var s types.StatementStats
		if err := rows.Scan(&s.Query, &s.Calls, &s.TotalMS, &s.MeanMS, &s.Rows); err != nil {
			return err
		}
		out.Statements = append(out.Statements, s)
		return nil
	}); err != nil {
		// created, but not loaded at start or not readable by this user
		out.NotRecorded = "the query statistics could not be read: " + err.Error()
		return out, nil
	}
	out.Recorded = true
	return out, nil
}

// statsRows runs a statistics query, calling each for every row.
func (r *PostgresRepository) statsRows(ctx context.Context, query string, args pgx.NamedArgs,
	each func(pgx.Rows) error) error {
	if args == nil {
		args = pgx.NamedArgs{}
	}
	j := NewRowsJob(ctx, query, args, func(rows pgx.Rows) error {
		for rows.Next() {
			if err := each(rows); err != nil {
				return err
			}
		}
		return rows.Err()
	})
	r.rpool.Submit(j)
	return j.Wait()
}
