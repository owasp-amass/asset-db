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
)

// EntityBatchReader is an optional read-only repository capability for a tool
// that goes through thousands of assets: it reads what is recorded about
// many entities at once, where FindEntityTags and FindEntitiesByContent ask
// the database once for each.
type EntityBatchReader interface {
	// ReadTagsForEntities returns every tag of the entities ids (at most
	// MaxEntitiesByIds), by entity ID, each entity's most recently seen
	// first. An entity without tags, or an ID with no entity, is absent. The
	// tags' entities carry their IDs only.
	ReadTagsForEntities(ctx context.Context, ids []string) (map[string][]*types.EntityTag, error)
	// FindEntitiesByURLs returns the URL entities stored for urls (at most
	// MaxEntitiesByIds), in no set order. A URL that is not stored is absent.
	FindEntitiesByURLs(ctx context.Context, urls []string) ([]*types.Entity, error)
}

var (
	_ EntityBatchReader = (*postgres.PostgresRepository)(nil)
	_ EntityBatchReader = (*sqlite3.SqliteRepository)(nil)
	_ EntityBatchReader = (*neo4j.NeoRepository)(nil)
)
