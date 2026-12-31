// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package namekey

import (
	"testing"

	"github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/stretchr/testify/assert"
)

func TestIdentifier(t *testing.T) {
	none := func(string) string { return "" }
	for name, c := range map[string]struct {
		in     general.Identifier
		stored string
		key    string
		id     string
	}{
		"a new name keeps its spelling": {general.Identifier{UniqueID: "org_name:Acme Corp", ID: "Acme Corp",
			Type: general.OrganizationName}, "", "org_name:acme corp", "Acme Corp"},
		"capitals give way to a mixed spelling": {general.Identifier{UniqueID: "legal_name:Acme Corp", ID: "Acme Corp",
			Type: general.LegalName}, "ACME CORP", "legal_name:acme corp", "Acme Corp"},
		"a mixed spelling stays": {general.Identifier{UniqueID: "org_name:ACME CORP", ID: "ACME CORP",
			Type: general.OrganizationName}, "Acme Corp", "org_name:acme corp", "Acme Corp"},
		"the first of two mixed spellings stays": {general.Identifier{UniqueID: "org_name:ACME Corp", ID: "ACME Corp",
			Type: general.OrganizationName}, "Acme Corp", "org_name:acme corp", "Acme Corp"},
		"letters outside ASCII have a case too": {general.Identifier{UniqueID: "org_name:ÉCOLE Acme", ID: "ÉCOLE Acme",
			Type: general.OrganizationName}, "", "org_name:école acme", "ÉCOLE Acme"},
		"another identifier is kept as given": {general.Identifier{UniqueID: "tag_manager_id:GTM-AbC", ID: "GTM-AbC",
			Type: "tag_manager_id"}, "gtm-abc", "tag_manager_id:GTM-AbC", "GTM-AbC"},
	} {
		in := c.in
		got := Identifier(&in, func(string) string { return c.stored })
		assert.Equal(t, c.key, got.UniqueID, name)
		assert.Equal(t, c.id, got.ID, name)
		assert.Equal(t, c.in, in, "%s: the identifier given is not changed", name)
	}
	assert.Nil(t, Identifier(nil, none))
}

func TestFilters(t *testing.T) {
	for name, c := range map[string]struct{ in, want types.ContentFilters }{
		"by key":       {types.ContentFilters{"unique_id": "org_name:ACME: Corp"}, types.ContentFilters{"unique_id": "org_name:acme: corp"}},
		"by name":      {types.ContentFilters{"id": "Acme", "id_type": "legal_name"}, types.ContentFilters{"unique_id": "legal_name:acme", "id_type": "legal_name"}},
		"another type": {types.ContentFilters{"id": "AbC", "id_type": "lei"}, types.ContentFilters{"id": "AbC", "id_type": "lei"}},
		"another key":  {types.ContentFilters{"unique_id": "lei:AbC"}, types.ContentFilters{"unique_id": "lei:AbC"}},
		"only an ID":   {types.ContentFilters{"id": "AbC"}, types.ContentFilters{"id": "AbC"}},
	} {
		before := len(c.in)
		assert.Equal(t, c.want, Filters(c.in), name)
		assert.Len(t, c.in, before, "%s: the filters given are not changed", name)
	}
	assert.Empty(t, Filters(nil))
}
