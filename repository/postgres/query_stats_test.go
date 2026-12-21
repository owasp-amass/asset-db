// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"testing"

	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/stretchr/testify/require"
)

// The statistics list the schema's tables and indexes; the query times are
// listed only when pg_stat_statements is loaded, and their absence is said,
// not an error.
func TestPostgresQueryStats(t *testing.T) {
	db := valueFinderRepo(t)
	ctx := context.Background()
	_, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "stats.acme.example"})
	require.NoError(t, err)

	stats, err := db.QueryStats(ctx, 5)
	require.NoError(t, err)

	tables := map[string]bool{}
	for _, tb := range stats.Tables {
		tables[tb.Name] = true
		// a table never analysed has an estimate of -1; the count is not
		require.GreaterOrEqual(t, tb.Rows, int64(0), "rows of %s", tb.Name)
	}
	for _, want := range []string{"entity", "edge", "entity_tag", "edge_tag", "fqdn"} {
		require.True(t, tables[want], "no statistics for table %s", want)
	}
	indexes := map[string]bool{}
	for _, i := range stats.Indexes {
		indexes[i.Name] = true
		require.GreaterOrEqual(t, i.Bytes, int64(0))
	}
	require.True(t, indexes["edge_to_label_idx"], "no statistics for edge_to_label_idx")

	if stats.Recorded {
		require.LessOrEqual(t, len(stats.Statements), 5)
	} else {
		require.NotEmpty(t, stats.NotRecorded)
		require.Empty(t, stats.Statements)
	}
}
