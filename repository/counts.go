// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package repository

import (
	"context"

	"github.com/owasp-amass/asset-db/repository/postgres"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
)

// Counter is implemented by repositories that can count what they hold in
// one read: how many entities of each asset type and how many edges with
// each relation label, so a tool can say how much of the graph it shows.
type Counter interface {
	// CountEntitiesByType returns how many entities of each asset type are
	// stored, keyed by the type's name in lower case ("fqdn"); a type with
	// none is absent.
	CountEntitiesByType(ctx context.Context) (map[string]int64, error)
	// CountEdgesByLabel returns how many edges carry each relation label,
	// keyed by the label in lower case; a label no edge has is absent.
	CountEdgesByLabel(ctx context.Context) (map[string]int64, error)
}

var (
	_ Counter = (*postgres.PostgresRepository)(nil)
	_ Counter = (*sqlite3.SqliteRepository)(nil)
)
