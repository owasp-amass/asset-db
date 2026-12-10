// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"context"
	"net/netip"
	"testing"

	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"github.com/stretchr/testify/require"
)

// The entities are counted by type and the edges by label, in lower case;
// the counts are compared before and after, so a shared database's other
// rows do not matter.
func TestSQLiteCounts(t *testing.T) {
	db, dir, err := setupTempSQLite()
	require.NoError(t, err)
	defer teardownTempSQLite(db, dir)
	ctx := context.Background()

	types0, err := db.CountEntitiesByType(ctx)
	require.NoError(t, err)
	labels0, err := db.CountEdgesByLabel(ctx)
	require.NoError(t, err)

	a, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "a.counts.example"})
	require.NoError(t, err)
	b, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "b.counts.example"})
	require.NoError(t, err)
	_, err = db.CreateAsset(ctx, &oamnet.Netblock{CIDR: netip.MustParsePrefix("203.0.113.64/27"), Type: "IPv4"})
	require.NoError(t, err)
	_, err = db.CreateEdge(ctx, &dbt.Edge{Relation: &oamgen.SimpleRelation{Name: "node"},
		FromEntity: a, ToEntity: b})
	require.NoError(t, err)

	types1, err := db.CountEntitiesByType(ctx)
	require.NoError(t, err)
	labels1, err := db.CountEdgesByLabel(ctx)
	require.NoError(t, err)
	require.Equal(t, int64(2), types1["fqdn"]-types0["fqdn"])
	require.Equal(t, int64(1), types1["netblock"]-types0["netblock"])
	require.Equal(t, int64(1), labels1["node"]-labels0["node"])
	require.NotContains(t, types1, "FQDN")
}
