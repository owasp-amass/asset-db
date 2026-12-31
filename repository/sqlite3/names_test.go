// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"database/sql"
	"testing"
	"time"

	"github.com/owasp-amass/asset-db/internal/namekey/namekeytest"
	"github.com/owasp-amass/asset-db/types"
	"github.com/stretchr/testify/require"
)

func TestNamesIgnoreCase(t *testing.T) {
	db, dir, err := setupTempSQLite()
	require.NoError(t, err)
	defer teardownTempSQLite(db, dir)

	// the repository's writer holds its one connection
	raw, err := sql.Open(SQLite, dir+"?_pragma=busy_timeout(5000)")
	require.NoError(t, err)
	defer func() { _ = raw.Close() }()

	namekeytest.Writes(t, db)
	namekeytest.Fold(t, db, func(entity *types.Entity, idType, name string, first, last time.Time) {
		from, to := first.Format("2006-01-02 15:04:05"), last.Format("2006-01-02 15:04:05")
		for _, s := range []struct {
			stmt string
			args []any
		}{
			{`UPDATE identifier SET unique_id = ?, id_type = ?, created_at = ?, updated_at = ?
				WHERE id = (SELECT row_id FROM entity WHERE entity_id = ?)`,
				[]any{idType + ":" + name, idType, from, to, entity.ID}},
			{`UPDATE entity SET natural_key = ?, created_at = ?, updated_at = ? WHERE entity_id = ?`,
				[]any{idType + ":" + name, from, to, entity.ID}},
		} {
			_, err := raw.Exec(s.stmt, s.args...)
			require.NoError(t, err)
		}
	}, func() error {
		opened, err := New(SQLite, dir)
		if err != nil {
			return err
		}
		return opened.Close()
	})
}
