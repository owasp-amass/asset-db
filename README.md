<p align="center">
  <img src="docs/images/assetdb_banner.png" alt="Asset Database: the attack surface, stored as a graph" width="720">
</p>

# Asset Database

[![Go Reference](https://pkg.go.dev/badge/github.com/owasp-amass/asset-db.svg)](https://pkg.go.dev/github.com/owasp-amass/asset-db)
[![CI](https://github.com/owasp-amass/asset-db/actions/workflows/ci.yml/badge.svg)](https://github.com/owasp-amass/asset-db/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![Discord](https://img.shields.io/discord/433729817918308352.svg?logo=discord&label=Discord)](https://discord.gg/ANTyEDUXt5)

**Stores an attack surface as a graph, and lets any tool read and add to it.**

The Asset Database is a Go library that keeps the assets, relationships and
properties of the
[Open Asset Model](https://github.com/owasp-amass/open-asset-model) in
PostgreSQL, SQLite or Neo4j. [OWASP Amass](https://github.com/owasp-amass/amass)
collects into it, and your own scanners can share the same graph.

## What you get

- **One API, three databases.** The same `Repository` interface works with
  PostgreSQL, SQLite and Neo4j. The schema is created, and later migrated, when
  you open the database.
- **History on everything.** Each asset, relationship and property has the time
  it was first stored and the time it was last seen.
- **Sources kept.** Properties record which data source reported a fact, and how
  much it is trusted.
- **A small query language.** [Triples](https://owasp-amass.github.io/docs/asset_db/triples/)
  walk the graph a step at a time, with wildcards, regular expressions and dates.
- **Collection runs.** Tools can record what they looked for and when, so "not
  found" is told apart from "not looked for".
- **Checked on the way in.** Collected data is written by strangers. An asset
  whose fields break the rules (control characters, invalid text, a host name
  DNS could not hold) is refused, and evidence is stored without what
  databases disagree on.

| Database | Use it for |
| --- | --- |
| PostgreSQL | Several engines or tools on one database, and large graphs |
| SQLite | One machine and one file, with nothing to install |
| Neo4j | Exploring the graph with Cypher |

## Quick start

```bash
go get github.com/owasp-amass/asset-db
```

This stores a name and its address, links them, and asks where the name points:

```go
package main

import (
	"context"
	"fmt"
	"log"
	"net/netip"

	assetdb "github.com/owasp-amass/asset-db"
	"github.com/owasp-amass/asset-db/repository/sqlite3"
	"github.com/owasp-amass/asset-db/triples"
	"github.com/owasp-amass/asset-db/types"
	"github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/network"
)

func main() {
	ctx := context.Background()
	db, err := assetdb.New(sqlite3.SQLite, "assets.sqlite")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	name, err := db.CreateAsset(ctx, &dns.FQDN{Name: "www.example.com"})
	if err != nil {
		log.Fatal(err)
	}
	addr, err := db.CreateAsset(ctx, &network.IPAddress{Address: netip.MustParseAddr("192.0.2.10"), Type: "IPv4"})
	if err != nil {
		log.Fatal(err)
	}
	if _, err := db.CreateEdge(ctx, &types.Edge{
		Relation:   &dns.BasicDNSRelation{Name: "dns_record", Header: dns.RRHeader{RRType: 1, Class: 1, TTL: 300}},
		FromEntity: name,
		ToEntity:   addr,
	}); err != nil {
		log.Fatal(err)
	}

	step, err := triples.ParseTriple("<fqdn:www.example.com> - <*:dns_record> -> <ipaddress:*>")
	if err != nil {
		log.Fatal(err)
	}
	found, err := triples.Extract(db, []*triples.Triple{step})
	if err != nil {
		log.Fatal(err)
	}
	for _, node := range found.Nodes {
		for _, link := range node.Relations {
			fmt.Println(node.Asset.Key(), "->", link.Node.Asset.Key())
		}
	}
}
```

```text
www.example.com -> 192.0.2.10
```

## Run it with PostgreSQL

The `Dockerfile` builds PostgreSQL with the database, user and extensions the
library needs. Choose your own passwords:

```bash
docker build -t assetdb .
docker run -d --name assetdb -p 127.0.0.1:5432:5432 \
  -e POSTGRES_PASSWORD=change-me -e AMASS_DB=assetdb \
  -e AMASS_USER=amass -e AMASS_PASSWORD=change-me-too assetdb
```

To use a PostgreSQL server you already run, follow the
[user guide](docs/USER_GUIDE.md), which lists the extensions and grants. For the
whole Amass framework with this database, use
[amass-docker-compose](https://github.com/owasp-amass/amass-docker-compose).

## Documentation

- [Asset Database](https://owasp-amass.github.io/docs/asset_db/): how it stores
  the model, and how to connect to it
- [Triples](https://owasp-amass.github.io/docs/asset_db/triples/): the query
  language
- [User guide](docs/USER_GUIDE.md): your own PostgreSQL server, collection runs
  and address ranges
- [Go reference](https://pkg.go.dev/github.com/owasp-amass/asset-db)

## Contributing

Bug reports and ideas are welcome as
[issues](https://github.com/owasp-amass/asset-db/issues), and questions on
[Discord](https://discord.gg/ANTyEDUXt5). The
[contributing guide](docs/CONTRIBUTING.md) explains how to send a change.

## License

[Apache License 2.0](LICENSE). Copyright © Jeff Foley 2017-2027.
