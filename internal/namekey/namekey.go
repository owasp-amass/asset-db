// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package namekey gives the key an organization's name is stored under. A
// name is the same name in capitals: "Acme Corp" and "ACME CORP" are one
// Identifier, which every source that reports either vouches for. So the key
// of an org_name or legal_name Identifier ignores case, and its ID keeps the
// name as it was written. Every other type of Identifier is kept as given:
// case can tell two of them apart.
package namekey

import (
	"maps"
	"slices"
	"strings"

	"github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/general"
)

// nameTypes are the types of Identifier that hold an organization's name.
var nameTypes = []string{general.OrganizationName, general.LegalName}

// Types returns the types of Identifier that hold an organization's name.
func Types() []string { return slices.Clone(nameTypes) }

// Key is the unique ID of the Identifier of the type that holds the name.
func Key(idType, name string) string {
	return idType + ":" + strings.ToLower(name)
}

// Identifier returns the identifier as it is to be stored. A name gets its
// key, and the better spelling of its own and the one stored under the key,
// which stored returns, or an empty string when there is none. The
// identifier given is not changed.
func Identifier(a *general.Identifier, stored func(key string) string) *general.Identifier {
	if a == nil || a.ID == "" || !slices.Contains(nameTypes, a.Type) {
		return a
	}
	out := *a
	out.UniqueID = Key(a.Type, a.ID)
	out.ID = Spelling(stored(out.UniqueID), a.ID)
	return &out
}

// Spelling returns the spelling to keep of a name stored in one and given in
// another. The first one stays, unless it is all in capitals or all in small
// letters and the other is not.
func Spelling(stored, given string) string {
	if stored == "" || (!mixed(stored) && mixed(given)) {
		return given
	}
	return stored
}

func mixed(name string) bool {
	return name != strings.ToLower(name) && name != strings.ToUpper(name)
}

// Filters returns the filters of a search for Identifiers, with a name asked
// for by its key, so it is found in any case. The filters given are not
// changed.
func Filters(filters types.ContentFilters) types.ContentFilters {
	out := maps.Clone(filters)
	idType, _ := out["id_type"].(string)
	if name, ok := out["id"].(string); ok && slices.Contains(nameTypes, idType) {
		if _, both := out["unique_id"]; !both {
			out["unique_id"] = Key(idType, name)
			delete(out, "id")
		}
	}
	if id, ok := out["unique_id"].(string); ok {
		if t, name, found := strings.Cut(id, ":"); found && slices.Contains(nameTypes, t) {
			out["unique_id"] = Key(t, name)
		}
	}
	return out
}
