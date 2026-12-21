// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"regexp"
	"sort"
	"strings"

	neo4jdb "github.com/neo4j/neo4j-go-driver/v5/neo4j"
	oam "github.com/owasp-amass/open-asset-model"
)

var relationTypeRE = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

// RelationTypes are the relationship types of the relations the Open Asset
// Model defines: each relation's label in capitals, as an edge is stored.
func RelationTypes() []string {
	seen := map[string]bool{}
	var out []string
	for _, at := range oam.AssetList {
		for _, label := range oam.GetAssetOutgoingRelations(at) {
			rtype := strings.ToUpper(label)
			if relationTypeRE.MatchString(rtype) && !seen[rtype] {
				seen[rtype] = true
				out = append(out, rtype)
			}
		}
	}

	sort.Strings(out)
	return out
}

// relationTimeIndexes index when each relationship of the model's types was
// last written, so the change reader asks each type for what changed since a
// time and reads only those. Neo4j indexes a relationship property for one
// type at a time; a type the model does not define stays unindexed.
func relationTimeIndexes(driver neo4jdb.DriverWithContext, dbname string) error {
	for _, rtype := range RelationTypes() {
		query := "CREATE INDEX rel_" + strings.ToLower(rtype) + "_updated_at IF NOT EXISTS FOR ()-[r:" +
			rtype + "]-() ON (r.updated_at)"
		if err := executeQuery(driver, dbname, query); err != nil {
			return err
		}
	}
	return nil
}
