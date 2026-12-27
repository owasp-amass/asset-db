// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"context"
	"fmt"
	"strconv"

	"github.com/owasp-amass/asset-db/repository/clean"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// CreateAssetWithProperty implements repository.AssetPropertyWriter: the
// asset is upserted, and then one property on it (its source) is written
// while the asset is read back, so the caller waits on the upsert and on the
// slower of the two, not on the steps one after the other. A missing
// property is refused before anything is written.
func (r *SqliteRepository) CreateAssetWithProperty(ctx context.Context, asset oam.Asset,
	property oam.Property) (*dbt.Entity, *dbt.EntityTag, error) {
	if property == nil {
		return nil, nil, fmt.Errorf("nil property provided")
	}
	clean.Property(property)
	content, err := property.JSON()
	if err != nil {
		return nil, nil, err
	}

	eid, err := r.upsertAsset(ctx, asset)
	if err != nil {
		return nil, nil, err
	}

	type written struct {
		tag *dbt.EntityTag
		err error
	}
	done := make(chan written, 1)
	go func() {
		tid, err := r.tagEntity(ctx, eid, property, string(content))
		if err != nil {
			done <- written{err: err}
			return
		}
		tag, err := r.FindEntityTagById(ctx, strconv.FormatInt(tid, 10))
		done <- written{tag: tag, err: err}
	}()

	entity, err := r.idToEntity(ctx, eid)
	w := <-done
	if err != nil {
		return nil, nil, err
	}
	if w.err != nil || w.tag == nil {
		return entity, nil, w.err
	}
	w.tag.Entity = entity
	return entity, w.tag, nil
}
