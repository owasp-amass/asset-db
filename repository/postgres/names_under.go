// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/owasp-amass/asset-db/types"
)

// underDomain selects a domain and the names below it, by the index on the
// names written backwards.
const underDomain = `(f.reverse_fqdn = @domain OR f.reverse_fqdn LIKE @below)`

// likeEscaper keeps a name's own _ and % from matching anything.
var likeEscaper = strings.NewReplacer(`\`, `\\`, `_`, `\_`, `%`, `\%`)

// NamesUnder implements repository.NameReader.
func (r *PostgresRepository) NamesUnder(ctx context.Context, domain string, since time.Time,
	newest int) (types.NamesUnder, error) {
	var out types.NamesUnder
	domain = strings.ToLower(strings.Trim(strings.TrimSpace(domain), "."))
	if domain == "" {
		return out, errors.New("a domain is required")
	}

	args := pgx.NamedArgs{"domain": reversed(domain), "below": likeEscaper.Replace(reversed("."+domain)) + "%",
		"since": since.UTC(), "dated": !since.IsZero(), "newest": max(newest, 0)}
	j := NewRowJob(ctx, `SELECT count(*), count(*) FILTER (WHERE @dated::boolean AND f.created_at >= @since::timestamp)
        FROM public.fqdn f WHERE `+underDomain, args, func(row pgx.Row) error {
		return row.Scan(&out.Total, &out.New)
	})
	r.rpool.Submit(j)
	if err := j.Wait(); err != nil || newest <= 0 {
		return out, err
	}

	rows := NewRowsJob(ctx, `SELECT e.entity_id, f.fqdn::text, f.created_at FROM public.fqdn f
        JOIN public.entity_type_lu t ON t.name = 'fqdn'
        JOIN public.entity e ON e.etype_id = t.id AND e.row_id = f.id
        WHERE `+underDomain+` ORDER BY f.created_at DESC, f.id DESC LIMIT @newest::int`, args, func(rows pgx.Rows) error {
		for rows.Next() {
			var id int64
			var n types.StoredName
			if err := rows.Scan(&id, &n.Name, &n.StoredAt); err != nil {
				return err
			}
			n.ID = strconv.FormatInt(id, 10)
			out.Newest = append(out.Newest, n)
		}
		return rows.Err()
	})
	r.rpool.Submit(rows)
	return out, rows.Wait()
}

func reversed(s string) string {
	b := []rune(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}
