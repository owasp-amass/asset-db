// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"context"
	"database/sql"

	"github.com/owasp-amass/asset-db/internal/namekey"
)

// foldNames gives the names of organizations stored in more than one case
// one key (namekey.Fold).
func (r *SqliteRepository) foldNames(ctx context.Context) error {
	param := func(int) string { return "?" }
	return namekey.Fold(ctx, r.DB, namekey.Dialect{
		AssetTable: "identifier",
		Unfolded:   "(a.unique_id GLOB '*[A-Z]*' OR a.unique_id GLOB '*[^ -~]*')",
		Param:      param,
		Time:       param,
		SameRecord: func(a, b string) string { return a + ".rr_type = " + b + ".rr_type" },
		SameTag: func(a, b string) string {
			return a + ".property_value = " + b + ".property_value AND " + a + ".tag_source = " + b + ".tag_source"
		},
	})
}

// storedName returns the spelling of the name stored under the key, or an
// empty string when there is none.
func (r *SqliteRepository) storedName(ctx context.Context, key string) string {
	ch := make(chan *rowReadResult, 1)
	r.rpool.Submit(&rowReadJob{
		Ctx:     ctx,
		Name:    "asset.identifier.value_by_unique_id",
		SQLText: "SELECT id_value FROM identifier WHERE unique_id = :unique_id LIMIT 1",
		Args:    []any{sql.Named("unique_id", key)},
		Result:  ch,
	})

	var name string
	if result := <-ch; result.Err != nil || result.Row.Scan(&name) != nil {
		return ""
	}
	return name
}
