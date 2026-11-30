// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package repository

import (
	"context"

	"github.com/owasp-amass/asset-db/repository/neo4j"
	"github.com/owasp-amass/asset-db/repository/postgres"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	"github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// EdgePropertyWriter is an optional repository capability: an edge and one
// property on it, such as the source that observed it, written together, so
// the caller waits on one write instead of two. The edge is upserted as
// CreateEdge does it and the property as CreateEdgeProperty does.
type EdgePropertyWriter interface {
	CreateEdgeWithProperty(ctx context.Context, edge *types.Edge, property oam.Property) (*types.Edge,
		*types.EdgeTag, error)
}

var (
	_ EdgePropertyWriter = (*neo4j.NeoRepository)(nil)
	_ EdgePropertyWriter = (*postgres.PostgresRepository)(nil)
	_ EdgePropertyWriter = (*sqlite3.SqliteRepository)(nil)
)
