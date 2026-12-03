// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package repository

import (
	"context"

	"github.com/owasp-amass/asset-db/repository/postgres"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	"github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// AssetPropertyWriter is an optional repository capability: an asset and one
// property on it, such as the source that found it, written by one call. The
// asset is upserted as CreateAsset does it and the property as
// CreateEntityProperty does. The property is written while the asset is read
// back, so the caller waits about as long as for CreateAsset alone, not for
// the two calls one after the other. When the asset is stored and its
// property is not, the asset is returned with the error.
type AssetPropertyWriter interface {
	CreateAssetWithProperty(ctx context.Context, asset oam.Asset, property oam.Property) (*types.Entity,
		*types.EntityTag, error)
}

var (
	_ AssetPropertyWriter = (*postgres.PostgresRepository)(nil)
	_ AssetPropertyWriter = (*sqlite3.SqliteRepository)(nil)
)
