// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDatabaseStatements(t *testing.T) {
	assert.Empty(t, databaseStatements(""), "the default database needs no commands")
	assert.Empty(t, databaseStatements("neo4j"), "the default database needs no commands")
	assert.Empty(t, databaseStatements("System"), "the system database is never created")

	assert.Equal(t, []string{
		"CREATE DATABASE `amass` IF NOT EXISTS WAIT 10 SECONDS",
		"START DATABASE `amass` WAIT 10 SECONDS",
	}, databaseStatements("amass"), "a named database should be created and started")

	stmts := databaseStatements("a`b DROP DATABASE neo4j")
	assert.Equal(t, "CREATE DATABASE `a``b DROP DATABASE neo4j` IF NOT EXISTS WAIT 10 SECONDS", stmts[0],
		"a backtick in the name must be escaped, so the name stays one identifier")
}
