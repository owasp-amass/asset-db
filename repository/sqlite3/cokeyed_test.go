// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"context"
	"testing"
	"time"

	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamacct "github.com/owasp-amass/open-asset-model/account"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oamurl "github.com/owasp-amass/open-asset-model/url"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Organizations that give one website, however each writes it, are grouped,
// and so are those linked to one account. A page of the site is another
// site, and a URL reached by another relation is no website.
func TestSQLiteCoKeyedWebsitesAndAccounts(t *testing.T) {
	db, dir, err := setupTempSQLite()
	require.NoError(t, err)
	defer teardownTempSQLite(db, dir)
	ctx := context.Background()

	var orgs []*dbt.Entity
	for _, name := range []string{"former", "current", "department", "other"} {
		e, err := db.CreateAsset(ctx, &oamorg.Organization{ID: "ck-" + name, Name: name})
		require.NoError(t, err)
		orgs = append(orgs, e)
	}
	link := func(from *dbt.Entity, label string, to oam.Asset) {
		e, err := db.CreateAsset(ctx, to)
		require.NoError(t, err)
		_, err = db.CreateEdge(ctx, &dbt.Edge{Relation: &oamgen.SimpleRelation{Name: label}, FromEntity: from, ToEntity: e})
		require.NoError(t, err)
	}
	site := func(raw, scheme, host, path string) oam.Asset {
		return &oamurl.URL{Raw: raw, Scheme: scheme, Host: host, Path: path}
	}
	link(orgs[0], "website", site("http://www.Example.com/", "http", "www.example.com", "/"))
	link(orgs[1], "website", site("https://example.com/", "https", "example.com", "/"))
	link(orgs[2], "website", site("https://example.com/library", "https", "example.com", "/library"))
	acct := &oamacct.Account{ID: "x:example", Type: "platform_profile", Username: "example"}
	link(orgs[2], "account", acct)
	link(orgs[3], "account", acct)

	groups, err := db.CoKeyedGroups(ctx, oam.Organization, dbt.CoKeyWebsite, "", 50, time.Time{})
	require.NoError(t, err)
	require.Len(t, groups, 1)
	assert.Equal(t, "example.com", groups[0].Key)
	assert.ElementsMatch(t, []string{orgs[0].ID, orgs[1].ID}, groups[0].IDs)

	groups, err = db.CoKeyedGroups(ctx, oam.Organization, dbt.CoKeyAccount, "", 50, time.Time{})
	require.NoError(t, err)
	require.Len(t, groups, 1)
	assert.ElementsMatch(t, []string{orgs[2].ID, orgs[3].ID}, groups[0].IDs)
}
