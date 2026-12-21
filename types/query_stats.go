// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package types

// MaxStatements is the most queries one statistics read lists.
const MaxStatements = 50

// QueryStats is how a store has been read, from its own statistics since
// they were last reset: each table's scans, each index's use and size, and,
// where the store records them, the queries that took the most time.
type QueryStats struct {
	Tables  []TableStats `json:"tables"`
	Indexes []IndexStats `json:"indexes"`
	// Recorded says whether the store records each query's time (Postgres
	// with pg_stat_statements loaded); Statements is empty when it does not,
	// and NotRecorded says why.
	Recorded    bool             `json:"recorded"`
	NotRecorded string           `json:"not_recorded,omitempty"`
	Statements  []StatementStats `json:"statements,omitempty"`
}

// TableStats is how one table has been read: whole-table scans and the
// rows they read, and index scans. Rows is about how many the table holds:
// the planner's estimate, or the live count when that is larger.
type TableStats struct {
	Name        string `json:"name"`
	Rows        int64  `json:"rows"`
	SeqScans    int64  `json:"seq_scans"`
	SeqRowsRead int64  `json:"seq_rows_read"`
	IndexScans  int64  `json:"index_scans"`
}

// IndexStats is how often one index has been used, and its size.
type IndexStats struct {
	Table string `json:"table"`
	Name  string `json:"name"`
	Scans int64  `json:"scans"`
	Bytes int64  `json:"bytes"`
}

// StatementStats is one query, as the store normalizes it (its values made
// parameters), with how often it ran and the time it took.
type StatementStats struct {
	Query   string  `json:"query"`
	Calls   int64   `json:"calls"`
	TotalMS float64 `json:"total_ms"`
	MeanMS  float64 `json:"mean_ms"`
	Rows    int64   `json:"rows"`
}
