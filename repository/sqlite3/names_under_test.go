// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"context"
	"testing"
	"time"

	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"github.com/stretchr/testify/require"
)

// The names under a domain are counted with the domain itself, those since a
// time apart, and the newest named first; a name that only ends alike is not
// under it.
func TestSQLiteNamesUnder(t *testing.T) {
	db, dir, err := setupTempSQLite()
	require.NoError(t, err)
	defer teardownTempSQLite(db, dir)

	ctx := context.Background()
	for _, n := range []string{"under.example", "www.under.example", "a_b.under.example", "notunder.example", "axb.example"} {
		_, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: n})
		require.NoError(t, err)
	}
	start, err := db.GraphChanges(ctx, time.Time{})
	require.NoError(t, err)
	time.Sleep(50 * time.Millisecond)
	late, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "vpn.www.under.example"})
	require.NoError(t, err)

	got, err := db.NamesUnder(ctx, "Under.example.", start.Now.Add(10*time.Millisecond), 2)
	require.NoError(t, err)
	require.Equal(t, int64(4), got.Total)
	require.Equal(t, int64(1), got.New)
	require.Len(t, got.Newest, 2)
	require.Equal(t, late.ID, got.Newest[0].ID)
	require.Equal(t, "vpn.www.under.example", got.Newest[0].Name)
	require.WithinDuration(t, start.Now, got.Newest[0].StoredAt, time.Minute)

	// no time asks for no new names, and a name _ matches only itself
	got, err = db.NamesUnder(ctx, "a_b.example", time.Time{}, 0)
	require.NoError(t, err)
	require.Zero(t, got.Total)
	got, err = db.NamesUnder(ctx, "under.example", time.Time{}, 0)
	require.NoError(t, err)
	require.Zero(t, got.New)
	require.Empty(t, got.Newest)
	_, err = db.NamesUnder(ctx, " ", time.Time{}, 0)
	require.Error(t, err)
}
