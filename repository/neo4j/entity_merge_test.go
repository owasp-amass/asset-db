// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"net/netip"
	"testing"

	oam "github.com/owasp-amass/open-asset-model"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"github.com/owasp-amass/open-asset-model/org"
	"github.com/owasp-amass/open-asset-model/platform"
	"github.com/stretchr/testify/assert"
)

// A newer sighting changes what it says and leaves the rest, as in the SQL
// databases.
func TestMergedAsset(t *testing.T) {
	addr := &oamnet.IPAddress{Address: netip.MustParseAddr("192.0.2.1"), Type: "IPv4"}
	for _, tt := range []struct{ stored, newer, want oam.Asset }{
		{&org.Organization{ID: "1", Name: "Acme", Industry: "retail", Active: true, Headcount: 5},
			&org.Organization{ID: "1", Name: "ACME", LegalName: "Acme Inc", Headcount: 7},
			&org.Organization{ID: "1", Name: "ACME", LegalName: "Acme Inc", Industry: "retail", Active: true, Headcount: 7}},
		{&platform.CloudResource{ID: "1", Name: "files", Exists: true, Public: true},
			&platform.CloudResource{ID: "1", Name: "files", Exists: false},
			&platform.CloudResource{ID: "1", Name: "files"}},
		{addr, addr, addr},
	} {
		got, err := mergedAsset(tt.stored, tt.newer)
		assert.NoError(t, err)
		assert.Equal(t, tt.want, got)
	}
}
