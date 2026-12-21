// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A claim and the counts of the work not done read the items not done by
// their own index (migration 049), not past every done item: with
// whole-table reads turned off, each plan names it.
func TestPostgresWorkPlansSkipDoneItems(t *testing.T) {
	db := valueFinderRepo(t)
	ctx := context.Background()

	conn, err := db.DB.Conn(ctx)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_, err = conn.ExecContext(ctx, "SET enable_seqscan = off")
	require.NoError(t, err)
	defer func() { _, _ = conn.ExecContext(ctx, "RESET enable_seqscan") }()

	params := strings.NewReplacer("@queue", "$1", "@kind", "$2")
	for name, query := range map[string]string{
		"claim":  params.Replace(workClaimableText) + " LIMIT 5",
		"counts": params.Replace(workCountsText),
	} {
		args := []any{"plan-queue", "FQDN"}
		if name == "counts" {
			args = args[:1]
		}
		rows, err := conn.QueryContext(ctx, "EXPLAIN "+query, args...)
		require.NoError(t, err, name)

		var plan strings.Builder
		for rows.Next() {
			var line string
			require.NoError(t, rows.Scan(&line))
			plan.WriteString(line + "\n")
		}
		require.NoError(t, rows.Err())
		_ = rows.Close()
		assert.Contains(t, plan.String(), "idx_work_item_pending", "the plan for the %s", name)
	}
}
