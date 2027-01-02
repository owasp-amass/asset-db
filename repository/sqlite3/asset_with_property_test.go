// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"context"
	"testing"
	"time"

	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	"github.com/stretchr/testify/assert"
)

func TestCreateAssetWithProperty(t *testing.T) {
	db, dir, err := setupTempSQLite()
	assert.NoError(t, err, "Failed to create the sqlite database")
	assert.NotNil(t, db, "Asset database should not be nil")
	defer teardownTempSQLite(db, dir)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	src := &oamgen.SourceProperty{DataSource: "DNS", Confidence: 100}
	entity, tag, err := db.CreateAssetWithProperty(ctx, &oamdns.FQDN{Name: "owasp.org"}, src)
	assert.NoError(t, err, "Failed to create the asset with its property")
	if !assert.NotNil(t, entity, "Entity should not be nil") || !assert.NotNil(t, tag, "Tag should not be nil") {
		return
	}
	assert.Equal(t, "owasp.org", entity.Asset.Key(), "The entity should hold the asset")
	assert.Equal(t, entity.ID, tag.Entity.ID, "The tag should be on the entity")
	assert.Equal(t, "DNS", tag.Property.Name(), "The tag should hold the source")

	// the asset is the one CreateAsset returns, and its tag is stored
	same, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "owasp.org"})
	assert.NoError(t, err, "Failed to create the asset again")
	if assert.NotNil(t, same, "Entity should not be nil") {
		assert.Equal(t, entity.ID, same.ID, "The same entity should be returned")
	}
	tags, err := db.FindEntityTags(ctx, entity, time.Time{})
	assert.NoError(t, err, "Failed to find the entity's tags")
	assert.Len(t, tags, 1, "The entity should have one tag")

	// a second write of the same asset and property returns the stored rows
	again, againTag, err := db.CreateAssetWithProperty(ctx, &oamdns.FQDN{Name: "owasp.org"}, src)
	assert.NoError(t, err, "Failed to write the asset with its property again")
	if assert.NotNil(t, again, "Entity should not be nil") && assert.NotNil(t, againTag, "Tag should not be nil") {
		assert.Equal(t, entity.ID, again.ID, "The same entity should be returned")
		assert.Equal(t, tag.ID, againTag.ID, "The same tag should be returned")
	}

	// a second source is a second tag on the same asset
	other := &oamgen.SourceProperty{DataSource: "crt.sh", Confidence: 100}
	_, otherTag, err := db.CreateAssetWithProperty(ctx, &oamdns.FQDN{Name: "owasp.org"}, other)
	assert.NoError(t, err, "Failed to write the asset with a second source")
	if assert.NotNil(t, otherTag, "Tag should not be nil") {
		assert.NotEqual(t, tag.ID, otherTag.ID, "A second source should be a second tag")
	}
	tags, err = db.FindEntityTags(ctx, entity, time.Time{})
	assert.NoError(t, err, "Failed to find the entity's tags")
	assert.Len(t, tags, 2, "The entity should carry both sources")

	// an asset the database refuses writes no tag, and a missing property
	// is refused before anything is written
	_, _, err = db.CreateAssetWithProperty(ctx, &oamdns.FQDN{Name: ""}, src)
	assert.Error(t, err, "An invalid asset should be refused")
	_, _, err = db.CreateAssetWithProperty(ctx, &oamdns.FQDN{Name: "www.owasp.org"}, nil)
	assert.Error(t, err, "A nil property should be refused")
	_, err = db.FindEntitiesByContent(ctx, "FQDN", time.Time{}, 1, map[string]any{"name": "www.owasp.org"})
	assert.Error(t, err, "No asset should be written for a nil property")
}
