// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"context"
	"testing"
	"time"

	"github.com/owasp-amass/asset-db/internal/fieldtest"
	"github.com/stretchr/testify/require"
)

func TestEveryFieldIsReadBack(t *testing.T) {
	db, dir, err := setupTempSQLite()
	require.NoError(t, err, "Failed to create the sqlite database")
	defer teardownTempSQLite(db, dir)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	fieldtest.EveryFieldIsReadBack(t, ctx, db)
}
