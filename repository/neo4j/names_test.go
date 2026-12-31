//go:build integration

// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"context"
	"testing"
	"time"

	neo4jdb "github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"github.com/owasp-amass/asset-db/internal/namekey/namekeytest"
	"github.com/owasp-amass/asset-db/types"
	"github.com/stretchr/testify/require"
)

func TestNamesIgnoreCase(t *testing.T) {
	ctx := context.Background()
	namekeytest.Writes(t, store)
	namekeytest.Fold(t, store, func(entity *types.Entity, idType, name string, first, last time.Time) {
		_, err := neo4jdb.ExecuteQuery(ctx, store.DB, "MATCH (n:Entity {entity_id: $eid}) SET n.unique_id = $key, "+
			"n.id_type = $idtype, n.created_at = $first, n.updated_at = $last", map[string]any{"eid": entity.ID,
			"key": idType + ":" + name, "idtype": idType, "first": timeToNeo4jTime(first), "last": timeToNeo4jTime(last)},
			neo4jdb.EagerResultTransformer, neo4jdb.ExecuteQueryWithDatabase(store.dbname))
		require.NoError(t, err)
	}, func() error { return store.foldNames(ctx) })
}
