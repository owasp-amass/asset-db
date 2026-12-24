// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package repository

import (
	"context"
	"time"

	"github.com/owasp-amass/asset-db/repository/postgres"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	"github.com/owasp-amass/asset-db/types"
)

// NameReader is implemented by repositories that can sum up the host names
// under a domain without loading them.
type NameReader interface {
	// NamesUnder counts the domain and the names below it, those first
	// stored at or after since (none when since is zero), and gives the
	// newest of them.
	NamesUnder(ctx context.Context, domain string, since time.Time, newest int) (types.NamesUnder, error)
}

var (
	_ NameReader = (*postgres.PostgresRepository)(nil)
	_ NameReader = (*sqlite3.SqliteRepository)(nil)
)
