// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/owasp-amass/asset-db/internal/namekey"
)

// foldNames gives the names of organizations stored in more than one case
// one key (namekey.Fold). It waits for as long as it takes: of the programs
// that open the database after an upgrade, one makes the change.
func (pr *PostgresRepository) foldNames(ctx context.Context) error {
	return namekey.Fold(ctx, pr.DB, namekey.Dialect{
		Schema:     "public.",
		AssetTable: "public.identifier",
		Begin: []string{
			"SET LOCAL lock_timeout = 0",
			"SET LOCAL statement_timeout = 0",
			"SELECT pg_advisory_xact_lock(hashtext('asset-db: names of organizations'))",
		},
		Unfolded: `a.unique_id COLLATE "C" ~ '[A-Z]|[^ -~]'`,
		Param:    func(i int) string { return fmt.Sprintf("$%d", i) },
		Time:     func(i int) string { return fmt.Sprintf("CAST($%d::text AS timestamp)", i) },
		SameRecord: func(a, b string) string {
			return "public.edge_record_type(" + a + ".content) = public.edge_record_type(" + b + ".content)"
		},
		SameTag: func(a, b string) string {
			return "public.tag_value_key(" + a + ".property_value) = public.tag_value_key(" + b +
				".property_value) AND public.tag_source(" + a + ".content) = public.tag_source(" + b + ".content)"
		},
	})
}

// storedName returns the spelling of the name stored under the key, or an
// empty string when there is none.
func (pr *PostgresRepository) storedName(ctx context.Context, key string) string {
	var name string
	j := NewRowJob(ctx, "SELECT id_value FROM public.identifier WHERE unique_id = @key", pgx.NamedArgs{"key": key},
		func(row pgx.Row) error { return row.Scan(&name) })
	pr.rpool.Submit(j)
	if j.Wait() != nil {
		return ""
	}
	return name
}
