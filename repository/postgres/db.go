// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	postgresmigrations "github.com/owasp-amass/asset-db/migrations/postgres"
	migrate "github.com/rubenv/sql-migrate"
)

// Normalized Property Graph (NPG) implemented on PostgreSQL

const (
	Postgres      string = "postgres"
	numberOfConns int    = 3
)

// PostgresRepository is a repository implementation.
type PostgresRepository struct {
	DB *sql.DB
	// lockDB is a small connection pool reserved for advisory locks
	// (WithCanonicalLock), kept separate from DB and the worker pools so
	// holding a lock across a caller's work never starves the query paths.
	lockDB *sql.DB
	dsn    string
	rpool  *Worker
	rcfg   WorkerConfig
	wpool  *Worker
	wcfg   WorkerConfig
	dbtype string
	cancel context.CancelFunc
	types  *entityTypes
	// wset holds the settings applied to the writer's connections.
	wset *connSettings
}

// New creates a new instance of the asset database repository.
func New(dbtype, dsn string) (*PostgresRepository, error) {
	if dbtype != Postgres {
		return nil, fmt.Errorf("unsupported database type: %s", dbtype)
	}

	rcfg := WorkerConfig{
		PoolMinConns:      1,
		PoolMaxConns:      int32(numberOfConns),
		MaxConnLifetime:   30 * time.Minute,
		MaxConnIdleTime:   5 * time.Minute,
		HealthCheckPeriod: 1 * time.Minute,
		StatementTimeout:  120 * time.Second,
		ApplicationName:   "asset-db reader",
		Direct:            true,
	}

	wcfg := WorkerConfig{
		PoolMinConns:      1,
		PoolMaxConns:      1,
		MaxConnLifetime:   30 * time.Minute,
		MaxConnIdleTime:   5 * time.Minute,
		HealthCheckPeriod: 1 * time.Minute,
		StatementTimeout:  120 * time.Second,
		ApplicationName:   "asset-db writer",
	}

	repo, err := postgresDatabase(dsn, rcfg, wcfg)
	if err != nil {
		return nil, err
	}

	return repo, nil
}

// applyConnParams adds the connection parameters asset-db needs. It merges them
// into whatever query the dsn already carries — a testcontainer ConnectionString
// (and some configured DSNs) include one, so string-appending "?..." would emit
// a second "?" (which pgx cannot parse) and duplicate keys. Parameters the
// caller already set are left as-is; application_name is always asset-db's.
func applyConnParams(dsn string) string {
	defaults := map[string]string{
		"sslmode":                  "disable",
		"statement_cache_capacity": "256",
		"timezone":                 "UTC",
		"connect_timeout":          "5",
		"statement_timeout":        "60000",
		"lock_timeout":             "5000",
	}

	if u, err := url.Parse(dsn); err == nil && (u.Scheme == "postgres" || u.Scheme == "postgresql") {
		q := u.Query()
		for k, v := range defaults {
			if q.Get(k) == "" {
				q.Set(k, v)
			}
		}
		q.Set("application_name", "asset-db")
		u.RawQuery = q.Encode()
		return u.String()
	}

	// Not a URL DSN: append with the correct separator rather than assuming
	// there is no existing query.
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep + "sslmode=disable&statement_cache_capacity=256&timezone=UTC&connect_timeout=5" +
		"&application_name=asset-db&statement_timeout=60000&lock_timeout=5000"
}

// postgresDatabase creates a new PostgreSQL database connection using the provided data source name (dsn).
func postgresDatabase(dsn string, rcfg, wcfg WorkerConfig) (*PostgresRepository, error) {
	dsn = applyConnParams(dsn)

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(30 * time.Second)
	for {
		pctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)

		err = db.PingContext(pctx)
		cancel()
		if err == nil {
			break
		}

		if time.Now().After(deadline) {
			_ = db.Close()
			return nil, err
		}

		time.Sleep(200 * time.Millisecond)
	}

	db.SetMaxOpenConns(1)
	repo := &PostgresRepository{
		DB:     db,
		dsn:    dsn,
		rcfg:   withDefaults(rcfg),
		wcfg:   withDefaults(wcfg),
		dbtype: Postgres,
		types:  newEntityTypes(),
		wset:   newConnSettings(),
	}

	if err := repo.migrate(); err != nil {
		return nil, err
	}
	if err := repo.foldNames(context.Background()); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	r, err := NewWorker(ctx, repo.dsn, repo.rcfg)
	if err != nil {
		cancel()
		return nil, err
	}

	repo.rpool = r

	writer := repo.wcfg
	writer.Settings = repo.wset
	w, err := NewWorker(ctx, repo.dsn, writer)
	if err != nil {
		cancel()
		return nil, err
	}

	repo.wpool = w

	// A small, dedicated pool for advisory locks, so a lock held across a
	// caller's create work never contends with DB or the worker pools.
	ldb, err := sql.Open("pgx", dsn)
	if err != nil {
		cancel()
		return nil, err
	}
	ldb.SetMaxOpenConns(4)
	ldb.SetMaxIdleConns(1)
	ldb.SetConnMaxIdleTime(time.Minute)
	ldb.SetConnMaxLifetime(30 * time.Minute)
	repo.lockDB = ldb

	repo.cancel = cancel
	return repo, nil
}

// migrate brings the database up to date. Programs that open it at once take
// turns, by an advisory lock: the first makes the changes, and the others wait
// for as long as it takes and find them made. It has a connection of its own,
// on which the timeouts of applyConnParams are lifted (a change to a large
// table takes minutes) and with which the lock goes.
func (pr *PostgresRepository) migrate() error {
	db, err := sql.Open("pgx", pr.dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)

	for _, stmt := range []string{
		"SET lock_timeout = 0",
		"SET statement_timeout = 0",
		"SELECT pg_advisory_lock(hashtext('asset-db: migrations'))",
	} {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}

	_, err = migrate.Exec(db, "postgres", migrate.EmbedFileSystemMigrationSource{
		FileSystem: postgresmigrations.Migrations(),
		Root:       "/",
	}, migrate.Up)
	return err
}

// Close implements the Repository interface.
func (pr *PostgresRepository) Close() error {
	if pr.cancel != nil {
		pr.cancel()
	}
	if pr.rpool != nil {
		_ = pr.rpool.Shutdown(context.TODO())
	}
	if pr.wpool != nil {
		_ = pr.wpool.Shutdown(context.TODO())
	}
	if pr.lockDB != nil {
		_ = pr.lockDB.Close()
	}
	if pr.DB != nil {
		return pr.DB.Close()
	}

	return errors.New("failed to obtain access to the database handle")
}

// Type implements the Repository interface.
func (pr *PostgresRepository) Type() string {
	return pr.dbtype
}
