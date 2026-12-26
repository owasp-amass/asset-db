// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The database opens again whatever the computer's time zone is called: one
// without letters in its name is printed as +0530 +0530.
func TestReopenInATimeZoneWithoutAName(t *testing.T) {
	local := time.Local
	time.Local = time.FixedZone("", 19800)
	t.Cleanup(func() { time.Local = local })

	path := filepath.Join(t.TempDir(), "db.sqlite")
	for range 3 {
		repo, err := New(SQLite, path)
		if err != nil {
			t.Fatal(err)
		}
		if err := repo.Close(); err != nil {
			t.Fatal(err)
		}

		// as an earlier version leaves it
		db, err := sql.Open(SQLite, path)
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.Exec(`UPDATE gorp_migrations SET applied_at = ?`,
			"2026-11-13 17:51:45.116244512 +0530 +0530 m=+12.169086956")
		if err := errors.Join(err, db.Close()); err != nil {
			t.Fatal(err)
		}
	}
}

func setupTempSQLite() (*SqliteRepository, string, error) {
	dir, err := os.MkdirTemp("", "sqlite-test-")
	if err != nil {
		return nil, "", err
	}

	fpath := filepath.Join(dir, "db.sqlite")
	repo, err := New(SQLite, fpath)
	return repo, fpath, err
}

func teardownTempSQLite(repo *SqliteRepository, dir string) {
	if repo != nil {
		_ = repo.Close()
	}
	_ = os.RemoveAll(dir)
}
