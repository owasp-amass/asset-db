// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"context"
	"errors"
	"fmt"
	"time"

	neo4jdb "github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"github.com/owasp-amass/asset-db/types"
)

// ReadTagsForEntities reads every tag of many entities in one query, by
// entity ID, each entity's most recently seen first. An entity without tags
// is absent.
func (neo *NeoRepository) ReadTagsForEntities(ctx context.Context, ids []string) (map[string][]*types.EntityTag, error) {
	if neo == nil || neo.DB == nil {
		return nil, errors.New("missing Neo4j repository")
	}
	if len(ids) > MaxEntitiesByIds {
		return nil, fmt.Errorf("at most %d entity IDs may be read at once", MaxEntitiesByIds)
	}

	out := make(map[string][]*types.EntityTag, len(ids))
	if len(ids) == 0 {
		return out, nil
	}

	tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	result, err := neo4jdb.ExecuteQuery(tctx, neo.DB,
		"MATCH (p:EntityTag) WHERE p.entity_id IN $ids RETURN p ORDER BY p.entity_id, p.updated_at DESC, p.tag_id DESC",
		map[string]any{"ids": ids},
		neo4jdb.EagerResultTransformer,
		neo4jdb.ExecuteQueryWithDatabase(neo.dbname),
	)
	if err != nil {
		return nil, err
	}

	for _, record := range result.Records {
		node, isnil, err := neo4jdb.GetRecordValue[neo4jdb.Node](record, "p")
		if err != nil {
			return nil, err
		}
		if isnil {
			return nil, errors.New("the record value for the node is nil")
		}

		// a tag of a property the model lacks is left out, as FindEntityTags does
		if tag, err := nodeToEntityTag(node); err == nil {
			out[tag.Entity.ID] = append(out[tag.Entity.ID], tag)
		}
	}

	return out, nil
}
