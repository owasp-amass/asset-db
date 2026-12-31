// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package namekey

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
)

// Dialect is what the SQL databases say differently.
type Dialect struct {
	// Schema comes before a table's name, and AssetTable is the name an
	// entity gives the table of Identifiers.
	Schema, AssetTable string
	// Begin is run at the start of the change, so that of several programs
	// opening the database one makes it and the others wait.
	Begin []string
	// Unfolded is a condition that a unique_id with a letter in capitals
	// meets. It may meet others: each is looked at.
	Unfolded string
	// Param is the i-th parameter of a statement, and Time one that holds a
	// time as text.
	Param, Time func(i int) string
	// SameRecord compares the DNS record type of two edges, and SameTag the
	// value and the collector of two tags, by their aliases.
	SameRecord, SameTag func(a, b string) string
}

// row is a stored name with its entity.
type row struct {
	id, entity            int64
	key, name, idType     string
	seen, first, assetNow string
}

// Fold stores the names of organizations written before their keys ignored
// case, or by another tool, under the key they have now, and makes one of
// those that differ in nothing else: the first one stored, with the better
// spelling and the relations, sources and other tags of each.
func Fold(ctx context.Context, db *sql.DB, d Dialect) error {
	stale, err := unfolded(ctx, db, d)
	if err != nil || len(stale) == 0 {
		return err
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, stmt := range d.Begin {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	// another program may have changed them while this one waited
	if stale, err = unfolded(ctx, tx, d); err != nil || len(stale) == 0 {
		return err
	}

	groups := map[string][]row{}
	var keys []string
	for _, r := range stale {
		key := Key(r.idType, r.name)
		if _, ok := groups[key]; !ok {
			keys = append(keys, key)
		}
		groups[key] = append(groups[key], r)
	}
	f := folder{ctx: ctx, tx: tx, d: d}
	for _, key := range keys {
		// one stored under the key already is of the group too
		folded, err := names(ctx, tx, d, "a.unique_id = "+d.Param(1), key)
		if err != nil {
			return err
		}
		f.group(key, append(groups[key], folded...))
	}
	// what a reader keeps of the graph is out of date
	f.exec("UPDATE " + d.Schema + "graph_change SET deletions = deletions + 1 WHERE id = 1")
	if f.err != nil {
		return fmt.Errorf("giving the names of organizations one key: %w", f.err)
	}
	return tx.Commit()
}

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// unfolded returns the names not stored under their key.
func unfolded(ctx context.Context, q queryer, d Dialect) ([]row, error) {
	rows, err := names(ctx, q, d, "a.id_type IN ('"+strings.Join(nameTypes, "', '")+"') AND "+d.Unfolded)
	return slices.DeleteFunc(rows, func(r row) bool { return r.key == Key(r.idType, r.name) }), err
}

func names(ctx context.Context, q queryer, d Dialect, where string, args ...any) ([]row, error) {
	rows, err := q.QueryContext(ctx, `SELECT a.id, e.entity_id, a.unique_id, a.id_value, a.id_type,
		CAST(e.created_at AS TEXT), CAST(e.updated_at AS TEXT), CAST(a.updated_at AS TEXT)
		FROM `+d.Schema+`identifier a
		JOIN `+d.Schema+`entity e ON e.row_id = a.id AND e.table_name = '`+d.AssetTable+`'
		WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.entity, &r.key, &r.name, &r.idType, &r.first, &r.seen, &r.assetNow); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// folder makes the changes of one Fold; after an error it makes no more.
type folder struct {
	ctx context.Context
	tx  *sql.Tx
	d   Dialect
	err error
}

func (f *folder) exec(stmt string, args ...any) {
	if f.err == nil {
		_, f.err = f.tx.ExecContext(f.ctx, stmt, args...)
	}
}

// group makes one name of those that share the key.
func (f *folder) group(key string, group []row) {
	slices.SortFunc(group, func(a, b row) int { return int(a.entity - b.entity) })
	kept := group[0]
	for _, gone := range group[1:] {
		kept.name = Spelling(kept.name, gone.name)
		kept.first = min(kept.first, gone.first)
		kept.seen = max(kept.seen, gone.seen)
		kept.assetNow = max(kept.assetNow, gone.assetNow)
		f.edges(gone.entity, kept.entity)
		f.tags("entity_tag", "entity_id", gone.entity, kept.entity)
		f.exec(fmt.Sprintf("DELETE FROM %sentity WHERE entity_id = %d", f.d.Schema, gone.entity))
		f.exec(fmt.Sprintf("DELETE FROM %sidentifier WHERE id = %d", f.d.Schema, gone.id))
	}

	f.exec(fmt.Sprintf("UPDATE %sidentifier SET unique_id = %s, id_value = %s, updated_at = %s WHERE id = %d",
		f.d.Schema, f.d.Param(1), f.d.Param(2), f.d.Time(3), kept.id), key, kept.name, kept.assetNow)
	// last: a trigger marks the entity of a changed asset as seen now
	f.exec(fmt.Sprintf("UPDATE %sentity SET natural_key = %s, created_at = %s, updated_at = %s WHERE entity_id = %d",
		f.d.Schema, f.d.Param(1), f.d.Time(2), f.d.Time(3), kept.entity), key, kept.first, kept.seen)
}

// edges moves the edges of an entity to the one kept. An edge that one has
// already takes the tags of the other.
func (f *folder) edges(gone, kept int64) {
	edge := f.d.Schema + "edge"
	f.exec(fmt.Sprintf("DELETE FROM %s WHERE (from_entity_id = %d AND to_entity_id = %d) OR "+
		"(from_entity_id = %d AND to_entity_id = %d)", edge, gone, kept, kept, gone))

	for _, end := range [][2]string{{"from_entity_id", "to_entity_id"}, {"to_entity_id", "from_entity_id"}} {
		here, there := end[0], end[1]
		for _, twin := range f.pairs(fmt.Sprintf(`SELECT g.edge_id, k.edge_id FROM %s g JOIN %s k
			ON k.%s = %d AND k.%s = g.%s AND k.etype_id = g.etype_id AND k.label = g.label AND %s
			WHERE g.%s = %d`, edge, edge, here, kept, there, there, f.d.SameRecord("g", "k"), here, gone)) {
			f.tags("edge_tag", "edge_id", twin[0], twin[1])
			f.exec(fmt.Sprintf(`UPDATE %s SET
				created_at = (SELECT min(t.created_at) FROM %s t WHERE t.edge_id IN (%d, %d)),
				updated_at = (SELECT max(t.updated_at) FROM %s t WHERE t.edge_id IN (%d, %d))
				WHERE edge_id = %d`, edge, edge, twin[0], twin[1], edge, twin[0], twin[1], twin[1]))
			f.exec(fmt.Sprintf("DELETE FROM %s WHERE edge_id = %d", edge, twin[0]))
		}
		f.exec(fmt.Sprintf("UPDATE %s SET %s = %d WHERE %s = %d", edge, here, kept, here, gone))
	}
}

func (f *folder) pairs(query string) [][2]int64 {
	if f.err != nil {
		return nil
	}
	rows, err := f.tx.QueryContext(f.ctx, query)
	if err != nil {
		f.err = err
		return nil
	}
	defer func() { _ = rows.Close() }()

	var out [][2]int64
	for rows.Next() {
		var p [2]int64
		if f.err = rows.Scan(&p[0], &p[1]); f.err != nil {
			return nil
		}
		out = append(out, p)
	}
	f.err = rows.Err()
	return out
}

// tags moves the tags of an entity or an edge to the one kept. Of a tag both
// have, the one seen last stays, first seen when the earlier one was.
func (f *folder) tags(table, owner string, gone, kept int64) {
	t := f.d.Schema + table
	same := fmt.Sprintf("o.ttype_id = %s.ttype_id AND o.property_name = %s.property_name AND %s",
		table, table, f.d.SameTag("o", table))
	f.exec(fmt.Sprintf("UPDATE %s SET created_at = (SELECT min(o.created_at) FROM %s o WHERE o.%s IN (%d, %d) AND %s) "+
		"WHERE %s IN (%d, %d)", t, t, owner, gone, kept, same, owner, gone, kept))
	f.exec(fmt.Sprintf("DELETE FROM %s WHERE %s = %d AND EXISTS (SELECT 1 FROM %s o WHERE o.%s = %d AND %s "+
		"AND o.updated_at > %s.updated_at)", t, owner, kept, t, owner, gone, same, table))
	f.exec(fmt.Sprintf("DELETE FROM %s WHERE %s = %d AND EXISTS (SELECT 1 FROM %s o WHERE o.%s = %d AND %s)",
		t, owner, gone, t, owner, kept, same))
	f.exec(fmt.Sprintf("UPDATE %s SET %s = %d WHERE %s = %d", t, owner, kept, owner, gone))
}
