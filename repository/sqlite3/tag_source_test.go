// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"context"
	"testing"
	"time"

	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The same name and value from two collectors are two tags, and from one
// collector again the same tag; a property that names no collector is a tag
// of its own, as every tag stored before.
func TestTagsPerSource(t *testing.T) {
	db, dir, err := setupTempSQLite()
	require.NoError(t, err)
	defer teardownTempSQLite(db, dir)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	host, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "acme.example"})
	require.NoError(t, err)
	other, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "www.acme.example"})
	require.NoError(t, err)

	ids := map[string]string{}
	for _, src := range []string{"HTTP-Probes", "Crawler", ""} {
		tag, err := db.CreateEntityProperty(ctx, host, &oamgen.SimpleProperty{PropertyName: "title",
			PropertyValue: "Acme", DataSource: src})
		require.NoError(t, err)
		ids[src] = tag.ID
		p, ok := tag.Property.(*oamgen.SimpleProperty)
		require.True(t, ok)
		assert.Equal(t, src, p.DataSource)
	}
	assert.Len(t, map[string]bool{ids["HTTP-Probes"]: true, ids["Crawler"]: true, ids[""]: true}, 3)

	again, err := db.CreateEntityProperty(ctx, host, &oamgen.SimpleProperty{PropertyName: "title",
		PropertyValue: "Acme", DataSource: "HTTP-Probes"})
	require.NoError(t, err)
	assert.Equal(t, ids["HTTP-Probes"], again.ID)

	tags, err := db.FindEntityTags(ctx, host, time.Time{}, "title")
	require.NoError(t, err)
	assert.Len(t, tags, 3)

	// a vulnerability keeps its data source apart from its collector
	vuln, err := db.CreateEntityProperty(ctx, host, &oamplat.VulnProperty{ID: "CVE-2019-00001",
		Description: "x", ReportedBy: "NVD", DataSource: "Vulnerable-Software"})
	require.NoError(t, err)
	v, ok := vuln.Property.(*oamplat.VulnProperty)
	require.True(t, ok)
	assert.Equal(t, "NVD", v.ReportedBy)
	assert.Equal(t, "Vulnerable-Software", v.DataSource)

	// and an edge's tags the same way
	edge, err := db.CreateEdge(ctx, &dbt.Edge{Relation: &oamgen.SimpleRelation{Name: "node"},
		FromEntity: host, ToEntity: other})
	require.NoError(t, err)
	a, err := db.CreateEdgeProperty(ctx, edge, &oamgen.SimpleProperty{PropertyName: "seen", PropertyValue: "yes",
		DataSource: "DNS"})
	require.NoError(t, err)
	b, err := db.CreateEdgeProperty(ctx, edge, &oamgen.SimpleProperty{PropertyName: "seen", PropertyValue: "yes",
		DataSource: "Crawler"})
	require.NoError(t, err)
	c, err := db.CreateEdgeProperty(ctx, edge, &oamgen.SimpleProperty{PropertyName: "seen", PropertyValue: "yes",
		DataSource: "DNS"})
	require.NoError(t, err)
	assert.NotEqual(t, a.ID, b.ID)
	assert.Equal(t, a.ID, c.ID)
}
