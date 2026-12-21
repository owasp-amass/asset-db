// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The model's relation types are its labels in capitals, each once, in
// order, and each fit to name a relationship type and an index.
func TestRelationTypes(t *testing.T) {
	types := RelationTypes()
	require.NotEmpty(t, types)
	assert.True(t, sort.StringsAreSorted(types))
	assert.Contains(t, types, "NODE")
	assert.Contains(t, types, "DNS_RECORD")

	seen := map[string]bool{}
	for _, rtype := range types {
		assert.False(t, seen[rtype], "%s twice", rtype)
		seen[rtype] = true
		assert.Regexp(t, `^[A-Z_][A-Z0-9_]*$`, rtype)
	}
}
