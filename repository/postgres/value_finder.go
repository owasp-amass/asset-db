// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/asset-db/internal/valuequery"
	"github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
)

// FindEntitiesByTagValue implements repository.ValueFinder.
func (r *PostgresRepository) FindEntitiesByTagValue(ctx context.Context, atype oam.AssetType, name, value string, contains bool, since time.Time, limit int) ([]*types.Entity, bool, error) {
	return r.FindEntitiesByTagValueAfter(ctx, atype, name, value, contains, since, "", limit)
}

// FindEntitiesByTagValueAfter implements repository.ValueFinder.
func (r *PostgresRepository) FindEntitiesByTagValueAfter(ctx context.Context, atype oam.AssetType, name, value string,
	contains bool, since time.Time, after string, limit int) ([]*types.Entity, bool, error) {
	if r == nil || r.DB == nil {
		return nil, false, errors.New("missing PostgreSQL reader")
	}
	if err := valuequery.Check(atype, name, value, limit); err != nil {
		return nil, false, err
	}
	afterID, err := valuequery.After(after)
	if err != nil {
		return nil, false, err
	}

	// An exact value matches the index on the value's SHA-256 (values can be
	// longer than a B-tree entry); lower(property_value) LIKE matches the
	// trigram index on the same expression.
	match, arg := "public.tag_value_key(g.property_value) = public.tag_value_key($3::text) AND g.property_value = $3",
		any(value)
	if contains {
		match, arg = `lower(g.property_value) LIKE $3 ESCAPE '\'`, valuequery.LikePattern(value)
	}

	args := []any{normalizeType(string(atype)), name, arg}
	query := `SELECT DISTINCT e.entity_id FROM public.entity_tag g
        JOIN public.entity e ON e.entity_id = g.entity_id
        JOIN public.entity_type_lu t ON t.id = e.etype_id AND t.name = $1
        WHERE g.property_name = $2 AND ` + match
	if !since.IsZero() {
		args = append(args, since.UTC())
		query += fmt.Sprintf(" AND g.updated_at >= $%d", len(args))
	}
	if afterID > 0 {
		args = append(args, afterID)
		query += fmt.Sprintf(" AND e.entity_id > $%d", len(args))
	}

	args = append(args, limit+1)
	return r.entitiesByID(ctx, query+fmt.Sprintf(" ORDER BY e.entity_id LIMIT $%d", len(args)), args, limit)
}

// FindEntitiesByAttribute implements repository.ValueFinder.
func (r *PostgresRepository) FindEntitiesByAttribute(ctx context.Context, atype oam.AssetType, key, value string, contains bool, since time.Time, limit int) ([]*types.Entity, bool, error) {
	return r.FindEntitiesByAttributeAfter(ctx, atype, key, value, contains, since, "", limit)
}

// FindEntitiesByAttributeAfter implements repository.ValueFinder.
func (r *PostgresRepository) FindEntitiesByAttributeAfter(ctx context.Context, atype oam.AssetType, key, value string,
	contains bool, since time.Time, after string, limit int) ([]*types.Entity, bool, error) {
	if r == nil || r.DB == nil {
		return nil, false, errors.New("missing PostgreSQL reader")
	}
	if err := valuequery.Check(atype, key, value, limit); err != nil {
		return nil, false, err
	}
	afterID, err := valuequery.After(after)
	if err != nil {
		return nil, false, err
	}
	if err := valuequery.CheckKey(key); err != nil {
		return nil, false, err
	}

	table := assetTable(atype)
	if table == "" {
		return nil, false, fmt.Errorf("unknown asset type %q", atype)
	}

	// Most asset fields are stored in dedicated columns (an organization's
	// name in org_name, an FQDN in fqdn, Identifier.id in id_value), so attrs
	// does not carry them; query the column so the search matches. Everything
	// else lives in attrs, where the (attrs->>'key') index applies.
	query, arg := attributeQuery(table, key, value, contains)
	args := []any{table, arg}
	if !since.IsZero() {
		args = append(args, since.UTC())
		query += fmt.Sprintf(" AND e.updated_at >= $%d", len(args))
	}
	if afterID > 0 {
		args = append(args, afterID)
		query += fmt.Sprintf(" AND e.entity_id > $%d", len(args))
	}

	args = append(args, limit+1)
	return r.entitiesByID(ctx, query+fmt.Sprintf(" ORDER BY e.entity_id LIMIT $%d", len(args)), args, limit)
}

// attributeQuery selects the entities of a table's assets whose field key
// equals value, or contains it, ready for more conditions: $1 is the table's
// type name and $2 the value or its LIKE pattern, returned.
//
// A contains-search finds its matches first, by the field's trigram index,
// and orders only those. Asked to order every entity and stop at the limit,
// the planner walks the entities in order and reads each one's asset, which
// on a large store reads every asset when the matches are few or many.
func attributeQuery(table, key, value string, contains bool) (string, any) {
	valueExpr := attributeExpr(table, key)
	if !contains {
		// A citext column compared as citext keeps its index: cast to text,
		// it is read whole.
		cond := fmt.Sprintf("(%s) = $2", valueExpr)
		if col := promotedColumn(table, key); citextColumns[table][col] {
			cond = fmt.Sprintf("a.%s = $2::citext", col)
		}
		return fmt.Sprintf(`SELECT e.entity_id FROM public.entity e
        JOIN public.entity_type_lu t ON t.id = e.etype_id AND t.name = $1
        JOIN public.%s a ON a.id = e.row_id
        WHERE %s`, table, cond), value
	}

	return fmt.Sprintf(`WITH m AS MATERIALIZED (SELECT a.id FROM public.%s a
        WHERE lower(%s) LIKE $2 ESCAPE '\')
        SELECT e.entity_id FROM public.entity e
        JOIN public.entity_type_lu t ON t.id = e.etype_id AND t.name = $1
        JOIN m ON m.id = e.row_id
        WHERE TRUE`, table, valueExpr), valuequery.LikePattern(value)
}

// assetTable returns the table of an OAM asset type, or "" for an unknown
// type.
func assetTable(atype oam.AssetType) string {
	for _, t := range oam.AssetList {
		if strings.EqualFold(string(t), string(atype)) {
			return normalizeType(string(t))
		}
	}

	return ""
}

// citextColumns are the promoted columns stored as citext (compared without
// regard to case), by table.
var citextColumns = map[string]map[string]bool{
	"fqdn":         {"fqdn": true},
	"domainrecord": {"domain": true, "whois_server": true},
	"autnumrecord": {"whois_server": true},
	"ipnetrecord":  {"whois_server": true},
}

// attributeColumns maps the OAM fields the writer stores in dedicated
// columns, by table, to those columns; a field not listed lives in attrs.
// It mirrors the columns FindEntitiesByContent filters on, so a value search
// matches wherever the field is stored.
var attributeColumns = map[string]map[string]string{
	"account": {"unique_id": "unique_id", "account_type": "account_type", "username": "username",
		"account_number": "account_number"},
	"autnumrecord":     {"number": "asn", "handle": "handle", "name": "record_name", "whois_server": "whois_server"},
	"autonomoussystem": {"number": "asn"},
	"contactrecord":    {"discovered_at": "discovered_at"},
	"domainrecord": {"domain": "domain", "name": "record_name", "extension": "extension", "punycode": "punycode",
		"id": "object_id", "whois_server": "whois_server"},
	"file":          {"url": "file_url", "name": "basename", "type": "file_type"},
	"fqdn":          {"name": "fqdn"},
	"fundstransfer": {"unique_id": "unique_id", "amount": "amount", "reference_number": "reference_number"},
	"geolocation":   {"unique_id": "unique_id", "latitude": "latitude", "longitude": "longitude"},
	"identifier":    {"unique_id": "unique_id", "id": "id_value", "id_type": "id_type"},
	"ipaddress":     {"address": "ip_address"},
	"ipnetrecord": {"cidr": "record_cidr", "handle": "handle", "name": "record_name", "start_address": "start_address",
		"end_address": "end_address", "whois_server": "whois_server", "parent_handle": "parent_handle"},
	"netblock": {"cidr": "netblock_cidr"},
	"organization": {"unique_id": "unique_id", "name": "org_name", "legal_name": "legal_name",
		"jurisdiction": "jurisdiction", "registration_id": "registration_id"},
	"person":         {"unique_id": "unique_id", "full_name": "full_name", "first_name": "first_name", "family_name": "family_name"},
	"phone":          {"e164": "e164", "country_code": "country_code"},
	"product":        {"unique_id": "unique_id", "product_name": "product_name", "product_type": "product_type"},
	"productrelease": {"name": "release_name"},
	"service":        {"unique_id": "unique_id", "service_type": "service_type"},
	"storagebucket": {"unique_id": "unique_id", "bucket_name": "bucket_name", "provider": "provider",
		"service": "service", "exists": "bucket_exists", "public": "is_public"},
	"streetaddress": {"address": "street_address", "building": "building", "building_number": "building_number",
		"province": "province", "street_name": "street_name", "unit": "unit", "locality": "locality", "city": "city",
		"country": "country", "postal_code": "postal_code"},
	"tlscertificate": {"serial_number": "serial_number", "subject_common_name": "subject_common_name"},
	"url":            {"url": "raw_url", "scheme": "scheme"},
}

// promotedColumn returns the column that holds an OAM field of a table, or
// "" when the field lives in attrs.
func promotedColumn(table, key string) string {
	return attributeColumns[table][key]
}

// attributeExpr is the SQL expression of an OAM field of a table, as text:
// its column when the writer stores it in one (a column may hold a number or
// an address), else its value in attrs.
func attributeExpr(table, key string) string {
	if col := promotedColumn(table, key); col != "" {
		return "(a." + col + ")::text"
	}
	return fmt.Sprintf("a.attrs->>'%s'", key)
}

// entitiesByID runs a query selecting entity IDs and loads up to limit of
// them, reporting whether more matched.
func (r *PostgresRepository) entitiesByID(ctx context.Context, query string, args []any, limit int) ([]*types.Entity, bool, error) {
	rows, err := r.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, err
	}

	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, false, err
		}

		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, false, err
	}

	_ = rows.Close()
	more := len(ids) > limit
	if more {
		ids = ids[:limit]
	}

	// the entities in one read, in the query's order
	strs := make([]string, 0, len(ids))
	for _, id := range ids {
		strs = append(strs, strconv.FormatInt(id, 10))
	}
	ents, err := r.FindEntitiesByIds(ctx, strs)
	if err != nil {
		return nil, false, err
	}

	byID := make(map[string]*types.Entity, len(ents))
	for _, e := range ents {
		byID[e.ID] = e
	}

	out := make([]*types.Entity, 0, len(strs))
	for _, id := range strs {
		if e, ok := byID[id]; ok {
			out = append(out, e)
		}
	}

	return out, more, nil
}
