// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	neo4jdb "github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j/config"
	neomigrations "github.com/owasp-amass/asset-db/migrations/neo4j"
)

const Neo4j string = "neo4j"

// NeoRepository is a repository implementation using Neo4j as the underlying DBMS.
type NeoRepository struct {
	DB     neo4jdb.DriverWithContext
	dbname string
}

// New creates a new instance of the asset database repository.
func New(dbtype, dsn string) (*NeoRepository, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return nil, err
	}

	auth := neo4jdb.NoAuth()
	var username, password string
	if u.User != nil {
		username = u.User.Username()
		password, _ = u.User.Password()
		auth = neo4jdb.BasicAuth(username, password, "")
	}
	dbname := strings.TrimPrefix(u.Path, "/")

	newdsn := fmt.Sprintf("%s://%s", u.Scheme, u.Host)
	driver, err := neo4jdb.NewDriverWithContext(newdsn, auth, func(cfg *config.Config) {
		cfg.MaxConnectionPoolSize = 20
		cfg.MaxConnectionLifetime = time.Hour
		cfg.ConnectionLivenessCheckTimeout = 10 * time.Minute
	})
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	neo := &NeoRepository{
		DB:     driver,
		dbname: dbname,
	}
	if err := driver.VerifyConnectivity(ctx); err != nil {
		return neo, err
	}

	// the database must be there before its keys are read
	neomigrations.CreateDatabase(driver, dbname)
	if err := neo.fillRangeKeys(context.Background()); err != nil {
		return neo, err
	}
	return neo, neo.foldNames(context.Background())
}

// DatabaseName returns the name of the database the repository uses; empty
// is the server's default database.
func (neo *NeoRepository) DatabaseName() string {
	return neo.dbname
}

// Type implements the Repository interface.
func (neo *NeoRepository) Type() string {
	return Neo4j
}

// Close implements the Repository interface.
func (neo *NeoRepository) Close() error {
	return neo.DB.Close(context.Background())
}
