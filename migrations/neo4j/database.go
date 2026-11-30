// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"strings"

	neo4jdb "github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// CreateDatabase creates the named database and starts it, if it is not
// there yet. Databases are administered through the system database, and
// only Neo4j Enterprise can create one: on Community edition the commands
// fail, and a database that is missing is reported by the first query on it.
// The default database (an empty name, or neo4j) is always there.
func CreateDatabase(driver neo4jdb.DriverWithContext, dbname string) {
	for _, stmt := range databaseStatements(dbname) {
		_ = executeQuery(driver, "system", stmt)
	}
}

// databaseStatements are the system commands that create and start dbname.
func databaseStatements(dbname string) []string {
	if dbname == "" || strings.EqualFold(dbname, "neo4j") || strings.EqualFold(dbname, "system") {
		return nil
	}

	name := "`" + strings.ReplaceAll(dbname, "`", "``") + "`"
	return []string{
		"CREATE DATABASE " + name + " IF NOT EXISTS WAIT 10 SECONDS",
		"START DATABASE " + name + " WAIT 10 SECONDS",
	}
}
