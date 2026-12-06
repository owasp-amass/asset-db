//go:build integration

// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"fmt"
	"os"
	"testing"

	neomigrations "github.com/owasp-amass/asset-db/migrations/neo4j"
)

var store *NeoRepository

func TestMain(m *testing.M) {
	var err error
	// a disposable server for these tests, such as the CI job's
	dsn := os.Getenv("ASSETDB_NEO4J_TEST_DSN")
	if dsn == "" {
		dsn = "bolt://neo4j:hackme4fun@localhost:7687/amass"
	}

	store, err = New("neo4j", dsn)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	defer store.Close()

	if err := neomigrations.InitializeSchema(store.DB, store.dbname); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}

	os.Exit(m.Run())
}

func TestGetDBType(t *testing.T) {
	if db := store.Type(); db != Neo4j {
		t.Errorf("Failed to return the correct database type")
	}
}
