// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"context"
	"net/netip"
	"testing"
	"time"

	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"github.com/stretchr/testify/assert"
)

func TestCreateEdgeWithProperty(t *testing.T) {
	db, dir, err := setupTempSQLite()
	assert.NoError(t, err, "Failed to create the sqlite database")
	assert.NotNil(t, db, "Asset database should not be nil")
	defer teardownTempSQLite(db, dir)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	fqdn, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "owasp.org"})
	assert.NoError(t, err, "Failed to create asset for the FQDN")
	ip, err := db.CreateAsset(ctx, &oamnet.IPAddress{Address: netip.MustParseAddr("198.51.100.20"), Type: "IPv4"})
	assert.NoError(t, err, "Failed to create asset for the IPAddress")

	rel := &oamdns.BasicDNSRelation{Name: "dns_record", Header: oamdns.RRHeader{RRType: 1, Class: 1, TTL: 3600}}
	src := &oamgen.SourceProperty{DataSource: "DNS", Confidence: 100}
	edge, tag, err := db.CreateEdgeWithProperty(ctx, &dbt.Edge{Relation: rel, FromEntity: fqdn, ToEntity: ip}, src)
	assert.NoError(t, err, "Failed to create the edge with its property")
	if !assert.NotNil(t, edge, "Edge should not be nil") || !assert.NotNil(t, tag, "Tag should not be nil") {
		return
	}
	assert.Equal(t, fqdn.ID, edge.FromEntity.ID, "The edge should start at the FQDN")
	assert.Equal(t, ip.ID, edge.ToEntity.ID, "The edge should end at the IP address")
	assert.Equal(t, edge.ID, tag.Edge.ID, "The tag should be on the edge")
	assert.Equal(t, "DNS", tag.Property.Name(), "The tag should hold the source")

	tags, err := db.FindEdgeTags(ctx, edge, time.Time{})
	assert.NoError(t, err, "Failed to find the edge's tags")
	assert.Len(t, tags, 1, "The edge should have one tag")

	// a second write of the same edge and property returns the stored rows
	again, againTag, err := db.CreateEdgeWithProperty(ctx, &dbt.Edge{Relation: rel, FromEntity: fqdn, ToEntity: ip}, src)
	assert.NoError(t, err, "Failed to write the edge with its property again")
	if assert.NotNil(t, again, "Edge should not be nil") && assert.NotNil(t, againTag, "Tag should not be nil") {
		assert.Equal(t, edge.ID, again.ID, "The same edge should be returned")
		assert.Equal(t, tag.ID, againTag.ID, "The same tag should be returned")
	}

	// a relationship the OAM does not allow writes nothing
	_, _, err = db.CreateEdgeWithProperty(ctx, &dbt.Edge{Relation: &oamgen.SimpleRelation{Name: "node"},
		FromEntity: ip, ToEntity: fqdn}, src)
	assert.Error(t, err, "An invalid relationship should be refused")
	in, _ := db.IncomingEdges(ctx, fqdn, time.Time{}, "node")
	assert.Empty(t, in, "No edge should be written for an invalid relationship")

	// a missing property is refused before anything is written
	_, _, err = db.CreateEdgeWithProperty(ctx, &dbt.Edge{Relation: rel, FromEntity: fqdn, ToEntity: ip}, nil)
	assert.Error(t, err, "A nil property should be refused")
}
