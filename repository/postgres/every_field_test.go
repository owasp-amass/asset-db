// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/owasp-amass/asset-db/internal/fieldtest"
	"github.com/stretchr/testify/require"
)

func TestEveryFieldIsReadBack(t *testing.T) {
	container, db, err := setupContainerAndPostgresRepo()
	require.NoError(t, err, "Failed to start the postgres database")
	defer func() { _ = container.Terminate(context.Background()) }()

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	fieldtest.EveryFieldIsReadBack(t, ctx, db)
}
