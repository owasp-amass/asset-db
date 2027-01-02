// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/owasp-amass/asset-db/internal/namekey/namekeytest"
	"github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNamesIgnoreCase(t *testing.T) {
	ctx := context.Background()
	container, db, err := setupContainerAndPostgresRepo()
	require.NoError(t, err)
	defer func() { _ = db.Close(); _ = container.Terminate(ctx) }()

	namekeytest.Writes(t, db)
	old := func(entity *types.Entity, idType, name string, first, last time.Time) {
		_, err := db.DB.Exec(`UPDATE public.identifier SET unique_id = $1, id_type = $2, created_at = $3, updated_at = $4
			WHERE id = (SELECT row_id FROM public.entity WHERE entity_id = $5)`,
			idType+":"+name, idType, first, last, entity.ID)
		require.NoError(t, err)
		_, err = db.DB.Exec(`UPDATE public.entity SET natural_key = $1, created_at = $2, updated_at = $3
			WHERE entity_id = $4`, idType+":"+name, first, last, entity.ID)
		require.NoError(t, err)
	}
	namekeytest.Fold(t, db, old, func() error { return db.foldNames(ctx) })

	// several programs open the database after an upgrade: one makes the change
	for _, name := range []string{"SHARED ACME", "Shared Acme"} {
		ent, err := db.CreateAsset(ctx, &general.Identifier{UniqueID: "shared_name:" + name, ID: name, Type: "shared_name"})
		require.NoError(t, err)
		old(ent, general.LegalName, name, time.Now().UTC(), time.Now().UTC())
	}
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Go(func() {
			opened, err := New(Postgres, container.ConnectionString)
			if errs[i] = err; err == nil {
				_ = opened.Close()
			}
		})
	}
	wg.Wait()
	for _, err := range errs {
		assert.NoError(t, err)
	}
	var stored int
	require.NoError(t, db.DB.QueryRow(`SELECT count(*) FROM public.identifier
		WHERE unique_id = 'legal_name:shared acme' AND id_value = 'Shared Acme'`).Scan(&stored))
	assert.Equal(t, 1, stored)
}

// Two sources can report a name for the first time at once, each in its own
// case: both writes are kept, as one name.
func TestNameWrittenAtOnce(t *testing.T) {
	ctx := context.Background()
	container, db, err := setupContainerAndPostgresRepo()
	require.NoError(t, err)
	defer func() { _ = db.Close(); _ = container.Terminate(ctx) }()

	ids := make([]string, 20)
	var wg sync.WaitGroup
	for i := range ids {
		wg.Go(func() {
			name := []string{"ONCE ACME", "Once Acme", "once acme"}[i%3]
			ent, err := db.CreateAsset(ctx, &general.Identifier{UniqueID: "org_name:" + name, ID: name,
				Type: general.OrganizationName})
			if assert.NoError(t, err) {
				ids[i] = ent.ID
			}
		})
	}
	wg.Wait()
	for _, id := range ids {
		assert.Equal(t, ids[0], id)
	}
}
