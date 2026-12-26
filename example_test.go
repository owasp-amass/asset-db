// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package assetdb_test

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"

	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	"github.com/owasp-amass/asset-db/triples"
	"github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/network"
)

// The example README.md shows, with its database in a temporary directory.
func Example() {
	dir, err := os.MkdirTemp("", "assetdb")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	ctx := context.Background()
	db, err := assetdb.New(sqlite3.SQLite, filepath.Join(dir, "assets.sqlite"))
	if err != nil {
		log.Print(err)
		return
	}
	defer func() { _ = db.Close() }()

	name, err := db.CreateAsset(ctx, &dns.FQDN{Name: "www.example.com"})
	if err != nil {
		log.Print(err)
		return
	}
	addr, err := db.CreateAsset(ctx, &network.IPAddress{Address: netip.MustParseAddr("192.0.2.10"), Type: "IPv4"})
	if err != nil {
		log.Print(err)
		return
	}
	if _, err := db.CreateEdge(ctx, &types.Edge{
		Relation:   &dns.BasicDNSRelation{Name: "dns_record", Header: dns.RRHeader{RRType: 1, Class: 1, TTL: 300}},
		FromEntity: name,
		ToEntity:   addr,
	}); err != nil {
		log.Print(err)
		return
	}

	step, err := triples.ParseTriple("<fqdn:www.example.com> - <*:dns_record> -> <ipaddress:*>")
	if err != nil {
		log.Print(err)
		return
	}
	found, err := triples.Extract(db, []*triples.Triple{step})
	if err != nil {
		log.Print(err)
		return
	}
	for _, link := range found.Nodes[0].Relations {
		fmt.Println(found.Nodes[0].Asset.Key(), "->", link.Node.Asset.Key())
	}
	// Output:
	// www.example.com -> 192.0.2.10
}
