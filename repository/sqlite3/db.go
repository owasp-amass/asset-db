// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	sqlitemigrations "github.com/owasp-amass/asset-db/migrations/sqlite3"
	migrate "github.com/rubenv/sql-migrate"
	_ "modernc.org/sqlite"
)

// Normalized Property Graph (NPG) implemented on SQLite

const (
	SQLite                string = "sqlite"
	numberOfReaderWorkers int    = 8
)

// SqliteRepository is a repository implementation.
type SqliteRepository struct {
	DB     *sql.DB
	rodb   *sql.DB
	ww     *writeWorker
	rpool  *readerWorkerPool
	dbtype string
}

// New creates a new instance of the asset database repository.
func New(dbtype, dsn string) (*SqliteRepository, error) {
	var err error
	var repo *SqliteRepository

	switch dbtype {
	case SQLite:
		repo, err = sqliteDatabase(dsn)
	default:
		return nil, fmt.Errorf("unsupported database type: %s", dbtype)
	}
	if err != nil {
		return nil, err
	}

	return repo, nil
}

// sqliteDatabase creates a new SQLite database connection using the provided data source name (dsn).
func sqliteDatabase(dsn string) (*SqliteRepository, error) {
	fdsn := dsn + `?_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)`
	fdsn += `&_pragma=journal_mode(WAL)&_pragma=temp_store(FILE)&_pragma=page_size(4096)&_pragma=cache_size(-64000)`

	db, err := sql.Open(SQLite, fdsn)
	if err != nil {
		return nil, err
	}

	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	// Readers never write (query_only), and each open query holds a
	// connection of its own (readerWorker), so the pool has room for the
	// queries whose rows callers are still reading.
	dbro, err := sql.Open(SQLite, fdsn+`&_pragma=query_only(1)`)
	if err != nil {
		return nil, err
	}

	dbro.SetMaxOpenConns(2 * numberOfReaderWorkers)
	dbro.SetMaxIdleConns(numberOfReaderWorkers)
	dbro.SetConnMaxLifetime(0)

	repo := &SqliteRepository{
		DB:     db,
		rodb:   dbro,
		dbtype: SQLite,
	}

	if err := repo.bringUpToDate(); err != nil {
		return nil, err
	}
	return repo, repo.prepareWorkers()
}

// updateWait bounds how long a program waits for another one to bring the
// database up to date.
const updateWait = 10 * time.Minute

// bringUpToDate makes the changes the database needs. Programs that open it at
// once make them one at a time: SQLite has no lock to wait on for all of them,
// so a program whose change was refused because another one was writing, or
// had made it first, looks again at what is left to do.
func (r *SqliteRepository) bringUpToDate() error {
	for deadline := time.Now().Add(updateWait); ; time.Sleep(50 * time.Millisecond) {
		before := r.migrationsApplied()
		err := r.migrate()
		if err == nil {
			err = r.fillRangeKeys()
		}
		if err == nil {
			err = r.foldNames(context.Background())
		}
		if err == nil || time.Now().After(deadline) {
			return err
		}
		if !strings.Contains(err.Error(), "database is locked") && r.migrationsApplied() == before {
			return err
		}
	}
}

// migrationsApplied is how many migrations the database has had, none when
// it is new.
func (r *SqliteRepository) migrationsApplied() int {
	var n int
	_ = r.DB.QueryRow(`SELECT count(*) FROM gorp_migrations`).Scan(&n)
	return n
}

func (r *SqliteRepository) migrate() error {
	fs := sqlitemigrations.Migrations()
	migsrc := migrate.EmbedFileSystemMigrationSource{
		FileSystem: fs,
		Root:       "/",
	}

	if err := r.trimMigrationTimes(); err != nil {
		return err
	}
	_, err := migrate.Exec(r.DB, "sqlite3", migsrc, migrate.Up)
	return err
}

// trimMigrationTimes cuts the times of the migrations already applied down to
// the second. They are written as Go prints a time, with the time zone's name
// at the end, and a zone without letters in its name (+0530) cannot be read
// back, which would keep the database from being opened again.
func (r *SqliteRepository) trimMigrationTimes() error {
	var tables int
	if err := r.DB.QueryRow(`SELECT count(*) FROM sqlite_master
		WHERE type = 'table' AND name = 'gorp_migrations'`).Scan(&tables); err != nil || tables == 0 {
		return err
	}
	_, err := r.DB.Exec(`UPDATE gorp_migrations SET applied_at = substr(applied_at, 1, 19)
		WHERE length(applied_at) > 19`)
	return err
}

func (r *SqliteRepository) prepareWorkers() error {
	wworker, err := newWriteWorker(r.DB, 20, 500*time.Microsecond)
	if err != nil {
		return err
	}
	r.ww = wworker

	rpool, err := newReaderWorkerPool(r.rodb, numberOfReaderWorkers)
	if err != nil {
		return err
	}
	r.rpool = rpool
	return nil
}

// Close implements the Repository interface.
func (r *SqliteRepository) Close() error {
	if r.rpool != nil {
		r.rpool.Close()
	}
	if r.ww != nil {
		r.ww.Close()
	}
	if r.rodb != nil {
		_ = r.rodb.Close()
	}
	if r.DB != nil {
		return r.DB.Close()
	}
	return errors.New("failed to obtain access to the database handle")
}

// Type implements the Repository interface.
func (r *SqliteRepository) Type() string {
	return r.dbtype
}
