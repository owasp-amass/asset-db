// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/owasp-amass/asset-db/internal/urlkey"
	dbt "github.com/owasp-amass/asset-db/types"
)

// FindEntitiesByURLs returns the URL entities stored for urls, in no set
// order. A URL that is not stored is left out.
func (r *SqliteRepository) FindEntitiesByURLs(ctx context.Context, urls []string) ([]*dbt.Entity, error) {
	if r == nil || r.rpool == nil {
		return nil, errors.New("missing SQLite reader")
	}
	if len(urls) > MaxEntitiesByIds {
		return nil, fmt.Errorf("at most %d URLs may be read at once", MaxEntitiesByIds)
	}
	if len(urls) == 0 {
		return nil, nil
	}

	args := make([]any, 0, len(urls))
	for _, u := range urls {
		args = append(args, urlkey.Key(u))
	}

	query := `SELECT e.entity_id FROM url u JOIN entity e ON e.row_id = u.id
        AND e.etype_id = (SELECT id FROM entity_type_lu WHERE name = 'url' LIMIT 1)
        WHERE u.raw_url IN (` + strings.TrimSuffix(strings.Repeat("?,", len(args)), ",") + `)`
	ch := make(chan *rowsReadResult, 1)
	r.rpool.Submit(&rowsReadJob{Ctx: ctx, Name: fmt.Sprintf("entity.by_urls.%d", len(args)), SQLText: query,
		Args: args, Result: ch})
	var result *rowsReadResult
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case result = <-ch:
	}
	if result.Err != nil {
		return nil, result.Err
	}

	var ids []string
	for result.Rows.Next() {
		var eid int64
		if err := result.Rows.Scan(&eid); err != nil {
			_ = result.Rows.Close()
			return nil, err
		}

		ids = append(ids, strconv.FormatInt(eid, 10))
	}
	err := result.Rows.Err()
	_ = result.Rows.Close()
	if err != nil {
		return nil, err
	}

	return r.FindEntitiesByIds(ctx, ids)
}
