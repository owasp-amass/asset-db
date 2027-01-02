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
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/owasp-amass/open-asset-model/url"
	"github.com/stretchr/testify/assert"
)

func TestEntityTag(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	entity, err := store.CreateAsset(ctx, &dns.FQDN{Name: "utica.edu"})
	assert.NoError(t, err)

	now := time.Now().Truncate(time.Second)
	prop := &general.SimpleProperty{
		PropertyName:  "test",
		PropertyValue: "foo",
	}

	ct, err := store.CreateEntityProperty(ctx, entity, prop)
	assert.NoError(t, err)
	assert.Equal(t, ct.Property.Name(), prop.PropertyName)
	assert.Equal(t, ct.Property.Value(), prop.PropertyValue)
	assert.Equal(t, oam.SimpleProperty, ct.Property.PropertyType())
	if now.After(ct.CreatedAt) {
		t.Errorf("tag.CreatedAt: %s, expected to be after: %s", ct.CreatedAt.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	}
	if now.After(ct.LastSeen) {
		t.Errorf("tag.LastSeen: %s, expected to be after: %s", ct.LastSeen.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	}

	tag, err := store.FindEntityTagById(ctx, ct.ID)
	assert.NoError(t, err)
	assert.Equal(t, ct.CreatedAt, tag.CreatedAt)
	assert.Equal(t, ct.LastSeen, tag.LastSeen)
	assert.Equal(t, ct.Property.Name(), tag.Property.Name())
	assert.Equal(t, ct.Property.Value(), tag.Property.Value())

	time.Sleep(time.Second)
	ct2, err := store.CreateEntityProperty(ctx, entity, prop)
	assert.NoError(t, err)
	if ct2.LastSeen.UnixNano() < ct.LastSeen.UnixNano() {
		t.Errorf("ct2.LastSeen: %s, ct.LastSeen: %s", ct2.LastSeen.Format(time.RFC3339Nano), ct.LastSeen.Format(time.RFC3339Nano))
	}

	time.Sleep(time.Second)
	prop.PropertyValue = "bar"
	ct3, err := store.CreateEntityProperty(ctx, entity, prop)
	assert.NoError(t, err)
	assert.Equal(t, ct3.Property.Value(), prop.PropertyValue)
	if ct3.CreatedAt.UnixNano() < ct2.CreatedAt.UnixNano() {
		t.Errorf("ct3.CreatedAt: %s, ct2.CreatedAt: %s", ct3.CreatedAt.Format(time.RFC3339Nano), ct2.CreatedAt.Format(time.RFC3339Nano))
	}
	if ct3.LastSeen.UnixNano() < ct2.LastSeen.UnixNano() {
		t.Errorf("ct3.LastSeen: %s, ct2.LastSeen: %s", ct3.LastSeen.Format(time.RFC3339Nano), ct2.LastSeen.Format(time.RFC3339Nano))
	}

	tags, err := store.FindEntityTags(ctx, entity, now, "test")
	assert.NoError(t, err)

	var found bool
	for _, etag := range tags {
		if etag.Property.Value() == prop.PropertyValue {
			found = true
			break
		}
	}
	assert.Equal(t, found, true)

	err = store.DeleteEntityTag(ctx, ct3.ID)
	assert.NoError(t, err)

	_, err = store.FindEntityTagById(ctx, ct3.ID)
	assert.Error(t, err)
}

// TestReadTagsForEntities reads several entities' tags at once, as
// FindEntityTags reads each one's.
func TestReadTagsForEntities(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tagged, err := store.CreateAsset(ctx, &dns.FQDN{Name: "tagged.example"})
	assert.NoError(t, err)
	other, err := store.CreateAsset(ctx, &dns.FQDN{Name: "other.example"})
	assert.NoError(t, err)
	bare, err := store.CreateAsset(ctx, &dns.FQDN{Name: "bare.example"})
	assert.NoError(t, err)

	for _, value := range []string{"one", "two"} {
		_, err = store.CreateEntityProperty(ctx, tagged, &general.SimpleProperty{PropertyName: "batch", PropertyValue: value})
		assert.NoError(t, err)
	}
	_, err = store.CreateEntityProperty(ctx, other, &general.SourceProperty{DataSource: "DNS", Confidence: 80})
	assert.NoError(t, err)

	out, err := store.ReadTagsForEntities(ctx, []string{tagged.ID, bare.ID, other.ID, "no-such-entity"})
	assert.NoError(t, err)
	assert.Len(t, out, 2, "an entity without tags and an ID with no entity are absent")
	for _, e := range []*types.Entity{tagged, other} {
		alone, err := store.FindEntityTags(ctx, e, time.Time{})
		assert.NoError(t, err)
		assert.ElementsMatch(t, alone, out[e.ID])
	}

	_, err = store.ReadTagsForEntities(ctx, make([]string, MaxEntitiesByIds+1))
	assert.Error(t, err, "more IDs than one read takes are refused")
}

// TestFindEntitiesByURLs finds the stored ones of several URLs at once.
func TestFindEntitiesByURLs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	stored, err := store.CreateAsset(ctx, &url.URL{Raw: "https://batch.example/Reports", Scheme: "https",
		Host: "batch.example", Path: "/Reports"})
	assert.NoError(t, err)

	ents, err := store.FindEntitiesByURLs(ctx, []string{"https://BATCH.example/Reports", "https://batch.example/reports"})
	assert.NoError(t, err)
	if assert.Len(t, ents, 1, "the host is matched without case, the path as written") {
		assert.Equal(t, stored.ID, ents[0].ID)
	}

	_, err = store.FindEntitiesByURLs(ctx, make([]string, MaxEntitiesByIds+1))
	assert.Error(t, err, "more URLs than one read takes are refused")
}

func TestEdgeTag(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	e1, err := store.CreateAsset(ctx, &dns.FQDN{Name: "owasp.org"})
	assert.NoError(t, err)

	e2, err := store.CreateAsset(ctx, &dns.FQDN{Name: "www.owasp.org"})
	assert.NoError(t, err)

	edge, err := store.CreateEdge(context.Background(), &types.Edge{
		Relation: &dns.BasicDNSRelation{
			Name:   "dns_record",
			Header: dns.RRHeader{RRType: 5},
		},
		FromEntity: e1,
		ToEntity:   e2,
	})
	assert.NoError(t, err)

	now := time.Now().Truncate(time.Second)
	prop := &general.SimpleProperty{
		PropertyName:  "test",
		PropertyValue: "foo",
	}

	ct, err := store.CreateEdgeProperty(ctx, edge, prop)
	assert.NoError(t, err)
	assert.Equal(t, ct.Property.Name(), prop.PropertyName)
	assert.Equal(t, ct.Property.Value(), prop.PropertyValue)
	assert.Equal(t, oam.SimpleProperty, ct.Property.PropertyType())
	if now.After(ct.CreatedAt) {
		t.Errorf("tag.CreatedAt: %s, expected to be after: %s", ct.CreatedAt.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	}
	if now.After(ct.LastSeen) {
		t.Errorf("tag.LastSeen: %s, expected to be after: %s", ct.LastSeen.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	}

	tag, err := store.FindEdgeTagById(ctx, ct.ID)
	assert.NoError(t, err)
	assert.Equal(t, ct.CreatedAt, tag.CreatedAt)
	assert.Equal(t, ct.LastSeen, tag.LastSeen)
	assert.Equal(t, ct.Property.Name(), tag.Property.Name())
	assert.Equal(t, ct.Property.Value(), tag.Property.Value())

	time.Sleep(time.Second)
	ct2, err := store.CreateEdgeProperty(ctx, edge, prop)
	assert.NoError(t, err)
	if ct2.LastSeen.UnixNano() < ct.LastSeen.UnixNano() {
		t.Errorf("ct2.LastSeen: %s, ct.LastSeen: %s", ct2.LastSeen.Format(time.RFC3339Nano), ct.LastSeen.Format(time.RFC3339Nano))
	}

	time.Sleep(time.Second)
	prop.PropertyValue = "bar"
	ct3, err := store.CreateEdgeProperty(ctx, edge, prop)
	assert.NoError(t, err)
	assert.Equal(t, ct3.Property.Value(), prop.PropertyValue)
	if ct3.CreatedAt.UnixNano() < ct2.CreatedAt.UnixNano() {
		t.Errorf("ct3.CreatedAt: %s, ct2.CreatedAt: %s", ct3.CreatedAt.Format(time.RFC3339Nano), ct2.CreatedAt.Format(time.RFC3339Nano))
	}
	if ct3.LastSeen.UnixNano() < ct2.LastSeen.UnixNano() {
		t.Errorf("ct3.LastSeen: %s, ct2.LastSeen: %s", ct3.LastSeen.Format(time.RFC3339Nano), ct2.LastSeen.Format(time.RFC3339Nano))
	}

	tags, err := store.FindEdgeTags(ctx, edge, now, "test")
	assert.NoError(t, err)

	var found bool
	for _, etag := range tags {
		if etag.Property.Value() == prop.PropertyValue {
			found = true
			break
		}
	}
	assert.Equal(t, found, true)

	err = store.DeleteEdgeTag(ctx, ct3.ID)
	assert.NoError(t, err)

	_, err = store.FindEdgeTagById(ctx, ct3.ID)
	assert.Error(t, err)
}
