//go:build integration

// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"context"
	"testing"
	"time"

	"github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/owasp-amass/open-asset-model/platform"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The same name and value from two collectors are two tags, and from one
// collector again the same tag; a property that names no collector is a tag
// of its own, as every tag stored before.
func TestTagsPerSource(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	host, err := store.CreateAsset(ctx, &dns.FQDN{Name: "tags-per-source.acme.example"})
	require.NoError(t, err)
	other, err := store.CreateAsset(ctx, &dns.FQDN{Name: "www.tags-per-source.acme.example"})
	require.NoError(t, err)

	ids := map[string]string{}
	for _, src := range []string{"HTTP-Probes", "Crawler", ""} {
		tag, err := store.CreateEntityProperty(ctx, host, &general.SimpleProperty{PropertyName: "title",
			PropertyValue: "Acme", DataSource: src})
		require.NoError(t, err)
		ids[src] = tag.ID
		p, ok := tag.Property.(*general.SimpleProperty)
		require.True(t, ok)
		assert.Equal(t, src, p.DataSource)
	}
	assert.Len(t, map[string]bool{ids["HTTP-Probes"]: true, ids["Crawler"]: true, ids[""]: true}, 3)

	again, err := store.CreateEntityProperty(ctx, host, &general.SimpleProperty{PropertyName: "title",
		PropertyValue: "Acme", DataSource: "HTTP-Probes"})
	require.NoError(t, err)
	assert.Equal(t, ids["HTTP-Probes"], again.ID)

	vuln, err := store.CreateEntityProperty(ctx, host, &platform.VulnProperty{ID: "CVE-2019-00001",
		Description: "x", ReportedBy: "NVD", DataSource: "Vulnerable-Software"})
	require.NoError(t, err)
	v, ok := vuln.Property.(*platform.VulnProperty)
	require.True(t, ok)
	assert.Equal(t, "NVD", v.ReportedBy)
	assert.Equal(t, "Vulnerable-Software", v.DataSource)

	edge, err := store.CreateEdge(ctx, &types.Edge{Relation: &general.SimpleRelation{Name: "node"},
		FromEntity: host, ToEntity: other})
	require.NoError(t, err)
	a, err := store.CreateEdgeProperty(ctx, edge, &general.SimpleProperty{PropertyName: "seen",
		PropertyValue: "yes", DataSource: "DNS"})
	require.NoError(t, err)
	b, err := store.CreateEdgeProperty(ctx, edge, &general.SimpleProperty{PropertyName: "seen",
		PropertyValue: "yes", DataSource: "Crawler"})
	require.NoError(t, err)
	c, err := store.CreateEdgeProperty(ctx, edge, &general.SimpleProperty{PropertyName: "seen",
		PropertyValue: "yes", DataSource: "DNS"})
	require.NoError(t, err)
	assert.NotEqual(t, a.ID, b.ID)
	assert.Equal(t, a.ID, c.ID)
}
