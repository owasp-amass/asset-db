// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// The change query asks each relationship type on its own, so a type's
// updated_at index serves it, and leaves out a type that cannot be named.
func TestChangedEntitiesQuery(t *testing.T) {
	q := changedEntitiesQuery([]string{"NODE", "DNS_RECORD", "bad type"})

	assert.Contains(t, q, "-[r:NODE]->")
	assert.Contains(t, q, "-[r:DNS_RECORD]->")
	assert.NotContains(t, q, "bad type")
	assert.NotContains(t, q, "-[r]->(b:Entity) WHERE r.updated_at", "no untyped read of every relationship")
	assert.Equal(t, 5, strings.Count(q, "UNION"), "four fixed parts and two types")
	assert.True(t, strings.HasSuffix(q, "RETURN DISTINCT id"))
}
