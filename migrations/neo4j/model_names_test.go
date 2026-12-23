// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"slices"
	"testing"

	oam "github.com/owasp-amass/open-asset-model"
	"github.com/stretchr/testify/assert"
)

// A relationship moves from a type the model no longer has to one it has.
func TestRenamedRelationsFollowTheModel(t *testing.T) {
	types := RelationTypes()
	for _, r := range renamedRelations {
		assert.NotContains(t, types, r.from, "%s is still a relation of the model", r.from)
		assert.Contains(t, types, r.to, "%s is not a relation of the model", r.to)
		if r.destination != "Entity" {
			assert.True(t, slices.Contains(oam.AssetList, oam.AssetType(r.destination)),
				"%s is not an asset type", r.destination)
		}
	}
}
