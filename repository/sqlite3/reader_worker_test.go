// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

// A read made right after a write sees the write, also while callers have
// not finished reading the rows of earlier queries. Every reader worker is
// given such a query here, so whichever worker takes the read that follows
// a write, it has one open. A worker that ran the read on the connection of
// its open query answered from that query's snapshot, taken before the
// write, and creating an asset failed with "no rows in result set".
func TestReadsAfterAWriteSeeItWhileOtherRowsAreOpen(t *testing.T) {
	db, dir, err := setupTempSQLite()
	if err != nil {
		t.Fatalf("opening a temporary SQLite database: %v", err)
	}
	defer teardownTempSQLite(db, dir)
	ctx := context.Background()

	for i := range 3 {
		if _, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: fmt.Sprintf("seed%d.example", i)}); err != nil {
			t.Fatalf("creating a seed name: %v", err)
		}
	}

	// one query on each reader worker, its first row read and the rest not
	var open []*sql.Rows
	defer func() {
		for _, rows := range open {
			_ = rows.Close()
		}
	}()
	for range numberOfReaderWorkers {
		ch := make(chan *rowsReadResult, 1)
		db.rpool.Submit(&rowsReadJob{
			Ctx:     ctx,
			Name:    "test.open_rows",
			SQLText: `SELECT entity_id FROM entity ORDER BY entity_id`,
			Result:  ch,
		})
		res := <-ch
		if res.Err != nil {
			t.Fatalf("opening rows on a reader: %v", res.Err)
		}
		open = append(open, res.Rows)
		if !res.Rows.Next() {
			t.Fatalf("the open query returned no row: %v", res.Rows.Err())
		}
	}

	for i := range 2 * numberOfReaderWorkers {
		name := fmt.Sprintf("new%d.example", i)
		ent, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: name})
		if err != nil {
			t.Fatalf("creating %s while every reader has rows open: %v", name, err)
		}
		if got, ok := ent.Asset.(*oamdns.FQDN); !ok || got.Name != name {
			t.Fatalf("created %s, read back %+v", name, ent.Asset)
		}
	}
}
