// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"database/sql"
	"sync"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
	pgmigrations "github.com/owasp-amass/asset-db/migrations/postgres"
	"github.com/owasp-amass/asset-db/repository/postgres/testhelpers"
	migrate "github.com/rubenv/sql-migrate"
	"github.com/stretchr/testify/require"
)

// Programs that open the database at once after an upgrade (the engine, the
// MCP server, a command) all open it: one brings it up to date, and the
// others wait for it, whether the database is new or an earlier version's.
func TestManyOpenTheDatabaseAtOnce(t *testing.T) {
	for name, version := range map[string]int{"a new database": 0, "an earlier version's": 46} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			container, err := testhelpers.CreatePostgresContainer(ctx)
			require.NoError(t, err, "starting PostgreSQL")
			defer func() { _ = container.Terminate(ctx) }()

			if version > 0 {
				db, err := sql.Open("pgx", container.ConnectionString)
				require.NoError(t, err, "opening the database")
				src := migrate.EmbedFileSystemMigrationSource{FileSystem: pgmigrations.Migrations(), Root: "/"}
				_, err = migrate.ExecMax(db, "postgres", src, migrate.Up, version)
				require.NoError(t, err, "migrating to the earlier version")
				require.NoError(t, db.Close())
			}

			const programs = 4
			errs := make([]error, programs)
			var wg sync.WaitGroup
			for i := range programs {
				wg.Go(func() {
					repo, err := New(Postgres, container.ConnectionString)
					if errs[i] = err; err == nil {
						_ = repo.Close()
					}
				})
			}
			wg.Wait()
			for _, err := range errs {
				require.NoError(t, err)
			}
		})
	}
}
