// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	sqlitemigrations "github.com/owasp-amass/asset-db/migrations/sqlite3"
	migrate "github.com/rubenv/sql-migrate"
	"github.com/stretchr/testify/require"
)

const openEnv = "ASSETDB_TEST_OPEN"

// TestOpenInAProgramOfItsOwn is what each program of
// TestManyOpenTheDatabaseAtOnce does.
func TestOpenInAProgramOfItsOwn(t *testing.T) {
	path := os.Getenv(openEnv)
	if path == "" {
		t.Skip("run by TestManyOpenTheDatabaseAtOnce")
	}
	repo, err := New(SQLite, path)
	require.NoError(t, err)
	require.NoError(t, repo.Close())
}

// Programs that open the database at once after an upgrade (the engine and
// the commands) all open it: one brings it up to date, and the others wait.
func TestManyOpenTheDatabaseAtOnce(t *testing.T) {
	for name, version := range map[string]int{"a new database": 0, "an earlier version's": 15} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "asset.db")
			if version > 0 {
				db, err := sql.Open(SQLite, path)
				require.NoError(t, err, "opening the database")
				src := migrate.EmbedFileSystemMigrationSource{FileSystem: sqlitemigrations.Migrations(), Root: "/"}
				_, err = migrate.ExecMax(db, "sqlite3", src, migrate.Up, version)
				require.NoError(t, err, "migrating to the earlier version")
				require.NoError(t, db.Close())
			}

			programs := make([]*exec.Cmd, 4)
			outs := make([]string, len(programs))
			done := make(chan int)
			for i := range programs {
				programs[i] = exec.Command(os.Args[0], "-test.run=^TestOpenInAProgramOfItsOwn$")
				programs[i].Env = append(os.Environ(), openEnv+"="+path)
				go func() {
					out, err := programs[i].CombinedOutput()
					if err != nil {
						outs[i] = err.Error() + ": " + string(out)
					}
					done <- i
				}()
			}
			for range programs {
				<-done
			}
			for _, out := range outs {
				require.Empty(t, out)
			}
		})
	}
}
