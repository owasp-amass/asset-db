// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/asset-db/types"
)

// underDomain selects a domain and the names below it.
const underDomain = `(f.fqdn_norm = :domain OR substr(f.fqdn_norm, -length(:below)) = :below)`

// NamesUnder implements repository.NameReader.
func (r *SqliteRepository) NamesUnder(ctx context.Context, domain string, since time.Time,
	newest int) (types.NamesUnder, error) {
	var out types.NamesUnder
	domain = strings.ToLower(strings.Trim(strings.TrimSpace(domain), "."))
	if domain == "" {
		return out, errors.New("a domain is required")
	}
	// no name is stored after this when no time is asked about
	from := "9999"
	if !since.IsZero() {
		from = since.UTC().Format(changeTimeLayout)
	}

	one := make(chan *rowReadResult, 1)
	r.rpool.Submit(&rowReadJob{Ctx: ctx, Name: "names.under.count",
		SQLText: `SELECT count(*), coalesce(sum(f.created_at >= :since), 0) FROM fqdn f WHERE ` + underDomain,
		Args:    []any{sql.Named("domain", domain), sql.Named("below", "."+domain), sql.Named("since", from)},
		Result:  one})
	res := <-one
	if res.Err != nil {
		return out, res.Err
	}
	if err := res.Row.Scan(&out.Total, &out.New); err != nil || newest <= 0 {
		return out, err
	}

	many := make(chan *rowsReadResult, 1)
	r.rpool.Submit(&rowsReadJob{Ctx: ctx, Name: "names.under.newest",
		SQLText: `SELECT e.entity_id, f.fqdn, f.created_at FROM fqdn f
         JOIN entity_type_lu t ON t.name = 'fqdn'
         JOIN entity e ON e.etype_id = t.id AND e.row_id = f.id
         WHERE ` + underDomain + ` ORDER BY f.created_at DESC, f.id DESC LIMIT :newest`,
		Args:   []any{sql.Named("domain", domain), sql.Named("below", "."+domain), sql.Named("newest", newest)},
		Result: many})
	result := <-many
	if result.Err != nil {
		return out, result.Err
	}
	defer func() { _ = result.Rows.Close() }()

	for result.Rows.Next() {
		var id int64
		var n types.StoredName
		var stored string
		if err := result.Rows.Scan(&id, &n.Name, &stored); err != nil {
			return out, err
		}
		n.ID = strconv.FormatInt(id, 10)
		n.StoredAt, _ = time.Parse(changeTimeLayout, stored)
		out.Newest = append(out.Newest, n)
	}
	return out, result.Rows.Err()
}
