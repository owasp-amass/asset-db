// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"

	"github.com/owasp-amass/asset-db/repository/clean"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// CreateEdgeWithProperty implements repository.EdgePropertyWriter: the edge
// and one property on it (its source) are written in one job of the write
// worker, so the caller waits on one batched write instead of two, and the
// upserts return the IDs they wrote instead of reading them back. Both are
// upserts that update an existing row, so RETURNING answers for one already
// stored too.
func (r *SqliteRepository) CreateEdgeWithProperty(ctx context.Context, edge *dbt.Edge,
	property oam.Property) (*dbt.Edge, *dbt.EdgeTag, error) {
	if property == nil {
		return nil, nil, fmt.Errorf("nil property provided")
	}
	clean.Property(property)
	args, err := r.edgeArgs(ctx, edge)
	if err != nil {
		return nil, nil, err
	}
	content, err := property.JSON()
	if err != nil {
		return nil, nil, err
	}

	var edgeID, tagID int64
	done := make(chan error, 1)
	r.ww.Submit(&writeJob{
		Ctx:       ctx,
		Name:      "edge.upsert.returning",
		SQLText:   ensureEdgeText + "\nRETURNING edge_id",
		Args:      args,
		Returning: []any{&edgeID},
		Then: func(tx *sql.Tx) error {
			return tx.QueryRowContext(ctx, tagEdgeText+"\nRETURNING tag_id",
				sql.Named("edge_id", edgeID),
				sql.Named("ttype_name", string(property.PropertyType())),
				sql.Named("property_name", property.Name()),
				sql.Named("property_value", storedValue(property)),
				sql.Named("content", string(content)),
			).Scan(&tagID)
		},
		Result: done,
	})
	if err := <-done; err != nil {
		return nil, nil, fmt.Errorf("failed to upsert edge: %v", err)
	}

	e, err := r.idToEdge(ctx, edgeID)
	if err != nil {
		return nil, nil, err
	}
	tag, err := r.FindEdgeTagById(ctx, strconv.FormatInt(tagID, 10))
	if err != nil {
		return e, nil, err
	}
	tag.Edge = e
	return e, tag, nil
}
