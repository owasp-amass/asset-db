// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package repository

import (
	"context"

	"github.com/owasp-amass/asset-db/repository/postgres"
	"github.com/owasp-amass/asset-db/types"
)

// StatsReader is an optional read-only repository capability: how the store
// has been read, from its own statistics, to check that its indexes serve
// the queries made of it. Only Postgres keeps such statistics.
type StatsReader interface {
	// QueryStats returns each table's scans, each index's use and size,
	// and, when the store records them, up to statements of the queries
	// that took the most time (at most types.MaxStatements).
	QueryStats(ctx context.Context, statements int) (*types.QueryStats, error)
}

var _ StatsReader = (*postgres.PostgresRepository)(nil)
