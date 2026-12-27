// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/owasp-amass/asset-db/repository/clean"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// CreateAssetWithProperty implements repository.AssetPropertyWriter: the
// asset is upserted, and then one property on it (its source) is written
// while the asset is read back, so the caller waits on the upsert and on the
// slower of the two, not on three steps one after the other. A missing
// property is refused before anything is written.
func (r *PostgresRepository) CreateAssetWithProperty(ctx context.Context, asset oam.Asset,
	property oam.Property) (*dbt.Entity, *dbt.EntityTag, error) {
	if property == nil {
		return nil, nil, fmt.Errorf("nil property provided")
	}
	clean.Property(property)
	content, err := property.JSON()
	if err != nil {
		return nil, nil, err
	}

	ctx = relaxed(ctx)
	eid, err := r.upsertAsset(ctx, asset)
	if err != nil {
		return nil, nil, err
	}
	etype := normalizeType(string(asset.AssetType()))
	r.types.put(eid, etype)

	var row tagRow
	j := NewRowJob(ctx, tagEntityText, pgx.NamedArgs{
		"entity_id": eid,
		"ttype":     string(property.PropertyType()),
		"name":      property.Name(),
		"value":     property.Value(),
		"content":   string(content),
	}, func(pr pgx.Row) error {
		return pr.Scan(row.dest()...)
	})
	r.wpool.Submit(j)

	entity, err := r.fetchEntityOfType(ctx, eid, etype)
	terr := j.Wait()
	if err != nil {
		return nil, nil, err
	}
	if terr != nil {
		return entity, nil, terr
	}

	tag, err := row.entityTag()
	if err != nil {
		return entity, nil, err
	}
	tag.Entity = entity
	return entity, tag, nil
}
