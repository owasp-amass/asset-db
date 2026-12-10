// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"context"
	"net/netip"
	"testing"
	"time"

	oam "github.com/owasp-amass/open-asset-model"
	oamcontact "github.com/owasp-amass/open-asset-model/contact"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	oamorg "github.com/owasp-amass/open-asset-model/org"
	oampeople "github.com/owasp-amass/open-asset-model/people"
	"github.com/stretchr/testify/require"
)

// A field stored in its own column (an organization's name, a person's
// name, a phone number, a domain name, a network's range) is found by an
// attribute search as a field kept in attrs is.
func TestSQLiteFindEntitiesByAttributeInColumns(t *testing.T) {
	db, dir, err := setupTempSQLite()
	require.NoError(t, err)
	defer teardownTempSQLite(db, dir)
	ctx := context.Background()

	for _, a := range []oam.Asset{
		&oamorg.Organization{ID: "columns-org-1", Name: "Columnar Widgets Cooperative"},
		&oampeople.Person{ID: "columns-person-1", FullName: "Quillon Columnar", FirstName: "Quillon",
			FamilyName: "Columnar"},
		&oamcontact.Phone{Raw: "+1 315 555 0188", E164: "+13155550188", CountryCode: 1},
		&oamdns.FQDN{Name: "www.columnar.example"},
		&oamnet.Netblock{CIDR: netip.MustParsePrefix("203.0.113.128/26"), Type: "IPv4"},
	} {
		_, err := db.CreateAsset(ctx, a)
		require.NoError(t, err)
	}

	for _, c := range []struct {
		atype      oam.AssetType
		key, value string
	}{
		{oam.Organization, "name", "columnar widgets"},
		{oam.Person, "full_name", "quillon col"},
		{oam.Phone, "e164", "3155550188"},
		{oam.FQDN, "name", "columnar.example"},
		{oam.Netblock, "cidr", "203.0.113.128"},
	} {
		ents, _, err := db.FindEntitiesByAttributeAfter(ctx, c.atype, c.key, c.value, true, time.Time{}, "", 5)
		require.NoError(t, err, "%s %s", c.atype, c.key)
		require.Len(t, ents, 1, "%s %s contains %q", c.atype, c.key, c.value)
	}
}
