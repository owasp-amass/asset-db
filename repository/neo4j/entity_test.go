//go:build integration

// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/dns"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"github.com/owasp-amass/open-asset-model/org"
	"github.com/stretchr/testify/assert"
)

func TestCreateEntity(t *testing.T) {
	entity, err := store.CreateEntity(context.Background(), &types.Entity{
		Asset: &dns.FQDN{
			Name: "create1.entity",
		},
	})
	assert.NoError(t, err)

	time.Sleep(250 * time.Millisecond)
	newer, err := store.CreateEntity(context.Background(), &types.Entity{
		Asset: &dns.FQDN{
			Name: "create1.entity",
		},
	})
	assert.NoError(t, err)

	if entity.ID != newer.ID || entity.Asset.AssetType() != newer.Asset.AssetType() {
		t.Errorf("Failed to prevent duplicate entities from being created")
	}
	if fqdn1, ok := entity.Asset.(*dns.FQDN); !ok {
		t.Errorf("Failed to type assert the first asset")
	} else if fqdn2, ok := newer.Asset.(*dns.FQDN); !ok {
		t.Errorf("Failed to type assert the second asset")
	} else if fqdn1.Name != fqdn2.Name {
		t.Errorf("Failed to keep the asset the same")
	}

	assert.Equal(t, entity.CreatedAt, newer.CreatedAt)
	if !entity.LastSeen.Before(newer.LastSeen) {
		t.Errorf("Failed to update the LastSeen timestamp")
	}

	time.Sleep(250 * time.Millisecond)
	second, err := store.CreateEntity(context.Background(), &types.Entity{
		Asset: &dns.FQDN{
			Name: "create2.entity",
		},
	})
	assert.NoError(t, err)

	assert.NotEqual(t, entity.ID, second.ID)
	if !second.CreatedAt.After(newer.LastSeen) {
		t.Errorf("Failed to assign the second entity an accurate creation time")
	}
}

func TestFindEntityById(t *testing.T) {
	entity, err := store.CreateEntity(context.Background(), &types.Entity{
		Asset: &dns.FQDN{
			Name: "find1.entity",
		},
	})
	assert.NoError(t, err)

	same, err := store.FindEntityById(context.Background(), entity.ID)
	assert.NoError(t, err)
	assert.Equal(t, entity.ID, same.ID)

	if fqdn1, ok := entity.Asset.(*dns.FQDN); !ok {
		t.Errorf("Failed to type assert the first asset")
	} else if fqdn2, ok := same.Asset.(*dns.FQDN); !ok {
		t.Errorf("Failed to type assert the second asset")
	} else if fqdn1.Name != fqdn2.Name {
		t.Errorf("Failed to return an entity with the correct name")
	}
}

func TestFindEntitiesByContent(t *testing.T) {
	fqdn := &dns.FQDN{Name: "findcontent.entity"}

	_, err := store.FindEntitiesByContent(context.Background(), oam.FQDN, time.Time{}, 0, types.ContentFilters{"name": fqdn.Name})
	assert.Error(t, err)

	entity, err := store.CreateAsset(context.Background(), fqdn)
	assert.NoError(t, err)

	e, err := store.FindEntitiesByContent(context.Background(), oam.FQDN, entity.CreatedAt.Add(-1*time.Second), 0, types.ContentFilters{"name": fqdn.Name})
	assert.NoError(t, err)
	same := e[0]
	assert.Equal(t, entity.ID, same.ID)

	if fqdn1, ok := entity.Asset.(*dns.FQDN); !ok {
		t.Errorf("Failed to type assert the first asset")
	} else if fqdn2, ok := same.Asset.(*dns.FQDN); !ok {
		t.Errorf("Failed to type assert the second asset")
	} else if fqdn1.Name != fqdn2.Name {
		t.Errorf("Failed to return an entity with the correct name")
	}

	_, err = store.FindEntitiesByContent(context.Background(), oam.FQDN, entity.CreatedAt.Add(250*time.Millisecond), 0, types.ContentFilters{"name": fqdn.Name})
	assert.Error(t, err)
}

func TestFindEntitiesByType(t *testing.T) {
	now := time.Now()

	for i := 1; i <= 10; i++ {
		addr, err := netip.ParseAddr(fmt.Sprintf("192.168.1.%d", i))
		assert.NoError(t, err)

		_, err = store.CreateAsset(context.Background(), &oamnet.IPAddress{
			Address: addr,
			Type:    "IPv4",
		})
		assert.NoError(t, err)
	}

	entities, err := store.FindEntitiesByType(context.Background(), oam.IPAddress, time.Time{}, 0)
	assert.NoError(t, err)

	if len(entities) < 10 {
		t.Errorf("Failed to return the correct number of entities")
	}

	for i := 1; i <= 10; i++ {
		_, err := store.CreateAsset(context.Background(), &org.Organization{ID: fmt.Sprintf("findtype%d", i),
			Name: fmt.Sprintf("findtype%d.entity", i)})
		assert.NoError(t, err)
	}

	entities, err = store.FindEntitiesByType(context.Background(), oam.Organization, now, 0)
	assert.NoError(t, err)

	if len(entities) < 10 {
		t.Errorf("Failed to return the correct number of entities")
	}
}

func TestDeleteEntity(t *testing.T) {
	entity, err := store.CreateEntity(context.Background(), &types.Entity{
		Asset: &dns.FQDN{
			Name: "delete.entity",
		},
	})
	assert.NoError(t, err)

	err = store.DeleteEntity(context.Background(), entity.ID)
	assert.NoError(t, err)

	_, err = store.FindEntityById(context.Background(), entity.ID)
	assert.Error(t, err)
}
