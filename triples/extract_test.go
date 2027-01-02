// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package triples

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/asset-db/repository/sqlite3"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamcert "github.com/owasp-amass/open-asset-model/certificate"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"github.com/stretchr/testify/assert"
)

func TestExtract(t *testing.T) {
	now := time.Now()

	db, dir, err := setupTempSQLite()
	assert.NoError(t, err, "Failed to create the sqlite database")
	assert.NotNil(t, db, "Asset database should not be nil")
	defer teardownTempSQLite(db, dir)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	// create assets and relations for testing
	fentity, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "owasp.org"})
	assert.NoError(t, err, "Failed to create FQDN asset")
	assert.NotNil(t, fentity, "FQDN entity should not be nil")
	sentity, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "www.owasp.org"})
	assert.NoError(t, err, "Failed to create subdomain asset")
	assert.NotNil(t, sentity, "Subdomain entity should not be nil")
	edge, err := db.CreateEdge(ctx, &dbt.Edge{
		Relation:   oamgen.SimpleRelation{Name: "node"},
		FromEntity: fentity,
		ToEntity:   sentity,
	})
	assert.NoError(t, err, "Failed to create edge")
	assert.NotNil(t, edge, "Edge should not be nil")

	// create a triple to successfully extract associations
	triple, err := ParseTriple("<fqdn:owasp.org> - <*:node> -> <fqdn:www.owasp.org>")
	assert.NoError(t, err, "Failed to parse triple")
	assert.NotNil(t, triple, "Parsed triple should not be nil")
	assert.Equal(t, DirectionOutgoing, triple.Direction, "Triple direction should be outgoing")

	// extract associations from the database using the triple
	results, err := Extract(db, []*Triple{triple})
	assert.NoError(t, err, "Failed to extract associations")
	assert.NotNil(t, results, "Results should not be nil")

	// verify the extracted associations
	assert.NotNil(t, results.Nodes[0], "Results first node should not be nil")
	assert.Equal(t, oam.FQDN, results.Nodes[0].Type, "Results first node type should be FQDN")
	assert.Equal(t, "owasp.org", results.Nodes[0].Asset.Key(), "Results first node key should be 'owasp.org'")
	assert.Equal(t, 1, len(results.Nodes[0].Relations), "Results first node should have one relation")
	assert.Equal(t, oam.SimpleRelation, results.Nodes[0].Relations[0].Type, "Relation type should be SimpleRelation")
	assert.Equal(t, "node", results.Nodes[0].Relations[0].Relation.Label(), "Relation label should be 'node'")
	assert.NotNil(t, results.Nodes[0].Relations[0].Node, "Relation node should not be nil")
	assert.Equal(t, oam.FQDN, results.Nodes[0].Relations[0].Node.Type, "Relation node type should be FQDN")
	assert.Equal(t, "www.owasp.org", results.Nodes[0].Relations[0].Node.Asset.Key(), "Relation node key should be 'www.owasp.org'")
	assert.Equal(t, 0, len(results.Nodes[0].Relations[0].Node.Relations), "Relation node should have no relations")

	// create a triple that will fail to extract associations
	triple, err = ParseTriple("<fqdn:owasp.org> - <*> -> <fqdn:netsec.owasp.org>")
	assert.NoError(t, err, "Failed to parse the second triple")
	assert.NotNil(t, triple, "Parsed second triple should not be nil")

	// attempt to extract associations from the database using the second triple
	results, err = Extract(db, []*Triple{triple})
	assert.Error(t, err, "Expected an error when extracting associations with the second triple")
	assert.Nil(t, results, "Results should be nil when an error occurs")

	// create another triple that will fail to extract associations
	triple, err = ParseTriple("<fqdn:owasp.org> - <*:dns_record> -> <*>")
	assert.NoError(t, err, "Failed to parse the third triple")
	assert.NotNil(t, triple, "Parsed third triple should not be nil")

	// attempt to extract associations from the database using the third triple
	results, err = Extract(db, []*Triple{triple})
	assert.Error(t, err, "Expected an error when extracting associations with the third triple")
	assert.Nil(t, results, "Results should be nil when an error occurs")

	// add a new asset and relation to the database
	nentity, err := db.CreateAsset(ctx, &oamnet.IPAddress{Address: netip.MustParseAddr("192.168.1.2"), Type: "IPv4"})
	assert.NoError(t, err, "Failed to create IP address asset")
	assert.NotNil(t, nentity, "IP address entity should not be nil")
	edge, err = db.CreateEdge(ctx, &dbt.Edge{
		Relation: oamdns.BasicDNSRelation{
			Name: "dns_record",
			Header: oamdns.RRHeader{
				RRType: 1,
				Class:  1,
				TTL:    3600,
			},
		},
		FromEntity: sentity,
		ToEntity:   nentity,
	})
	assert.NoError(t, err, "Failed to create edge for IP address")
	assert.NotNil(t, edge, "Edge for IP address should not be nil")

	// create a triple to successfully extract associations with the new asset
	tstr := fmt.Sprintf("<fqdn:www.owasp.org,since:%s> - <*:dns_record,header.rr_type:1> -> <ipaddress:#/192.*/#>", now.Format(time.DateOnly))
	triple, err = ParseTriple(tstr)
	assert.NoError(t, err, "Failed to parse the fourth triple")
	assert.NotNil(t, triple, "Parsed fourth triple should not be nil")
	assert.Equal(t, DirectionOutgoing, triple.Direction, "Fourth triple direction should be outgoing")

	// extract associations from the database using the fourth triple
	results, err = Extract(db, []*Triple{triple})
	assert.NoError(t, err, "Failed to extract associations with the fourth triple")
	assert.NotNil(t, results, "Results should not be nil for the fourth triple")
}

func TestPredAndObject(t *testing.T) {
	now := time.Now()

	db, dir, err := setupTempSQLite()
	assert.NoError(t, err, "Failed to create the sqlite database")
	assert.NotNil(t, db, "Asset database should not be nil")
	defer teardownTempSQLite(db, dir)

	ipstr := "192.168.1.1"
	cidr := "192.168.1.0/24"
	ctx := context.Background()
	// create an asset and relations for an FQDN that resolves to an IP address
	fentity, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "owasp.org"})
	assert.NoError(t, err, "Failed to create FQDN asset")
	assert.NotNil(t, fentity, "FQDN entity should not be nil")
	ipentity, err := db.CreateAsset(ctx, &oamnet.IPAddress{Address: netip.MustParseAddr(ipstr), Type: "IPv4"})
	assert.NoError(t, err, "Failed to create the fqdn asset")
	assert.NotNil(t, ipentity, "The entity should not be nil")
	edge1, err := db.CreateEdge(ctx, &dbt.Edge{
		Relation: oamdns.BasicDNSRelation{
			Name: "dns_record",
			Header: oamdns.RRHeader{
				RRType: 1,
				Class:  1,
				TTL:    3600,
			},
		},
		FromEntity: fentity,
		ToEntity:   ipentity,
	})
	assert.NoError(t, err, "Failed to create edge")
	assert.NotNil(t, edge1, "Edge should not be nil")
	nentity, err := db.CreateAsset(ctx, &oamnet.Netblock{CIDR: netip.MustParsePrefix(cidr), Type: "IPv4"})
	assert.NoError(t, err, "Failed to create the netblock asset")
	assert.NotNil(t, nentity, "The netblock entity should not be nil")
	edge2, err := db.CreateEdge(ctx, &dbt.Edge{
		Relation:   oamgen.SimpleRelation{Name: "contains"},
		FromEntity: nentity,
		ToEntity:   ipentity,
	})
	assert.NoError(t, err, "Failed to create the contains edge")
	assert.NotNil(t, edge2, "The contains edge should not be nil")

	// create a triple that will fail to extract associations
	triple, err := ParseTriple("<fqdn:owasp.org> - <basicdnsrelation:*,header.rr_type:28> -> <*>")
	assert.NoError(t, err, "Failed to parse the first triple")
	assert.NotNil(t, triple, "Parsed first triple should not be nil")

	// test for failure when the triple does not match the associations
	links, err := predAndObject(db, fentity, triple)
	assert.Error(t, err, "Expect failure when the triple does not match the associations")
	assert.Nil(t, links, "The result should be nil when an error is returned")

	// create a triple that will successfully extract the associations
	tstr := fmt.Sprintf("<fqdn:owasp.org> - <*,since:%s> -> <ipaddress:%s>", now.Format(time.DateOnly), ipstr)
	triple, err = ParseTriple(tstr)
	assert.NoError(t, err, "Failed to parse the second triple")
	assert.NotNil(t, triple, "Parsed second triple should not be nil")

	// test for success when the triple properly matches the associations
	links, err = predAndObject(db, fentity, triple)
	assert.NoError(t, err, "Expected to extract an edge")
	assert.Equal(t, 1, len(links), "Expected one edge to be returned")

	// create a triple that will succeed to extract the associations with a since value
	tstr = fmt.Sprintf("<*><-<simplerelation:contains,since:%s>-<netblock:#/192.*/24/#>", now.Format(time.DateOnly))
	triple, err = ParseTriple(tstr)
	assert.NoError(t, err, "Failed to parse the third triple")
	assert.NotNil(t, triple, "Parsed third triple should not be nil")

	// test for success when the triple does match the associations
	links, err = predAndObject(db, ipentity, triple)
	assert.NoError(t, err, "Expected to extract an edge")
	assert.Equal(t, 1, len(links), "Expected one edge to be returned")

	// create a triple that will fail to extract the associations
	triple, err = ParseTriple("<*><-<*:#/con.*/#>-<ipaddress:*>")
	assert.NoError(t, err, "Failed to parse the fourth triple")
	assert.NotNil(t, triple, "Parsed fourth triple should not be nil")

	// test for failure when the triple does not match the associations
	links, err = predAndObject(db, ipentity, triple)
	assert.Error(t, err, "Expected to fail the extraction")
	assert.Nil(t, links, "The result should be nil when an error is returned")
}

func TestFindSubject(t *testing.T) {
	db, dir, err := setupTempSQLite()
	assert.NoError(t, err, "Failed to create the sqlite database")
	assert.NotNil(t, db, "Asset database should not be nil")
	defer teardownTempSQLite(db, dir)

	ipstr := "192.168.1.2"
	ctx := context.Background()
	// add a new asset to the database
	nentity, err := db.CreateAsset(ctx, &oamnet.IPAddress{Address: netip.MustParseAddr(ipstr), Type: "IPv4"})
	assert.NoError(t, err, "Failed to create IP address asset")
	assert.NotNil(t, nentity, "IP address entity should not be nil")

	// a nil subject is refused
	assert.Error(t, eachSubject(db, nil, func(*dbt.Entity) { t.Error("a nil subject has no entity") }))

	// attempt to find an invalid subject in the database
	entity, err := findSubject(db, &Node{
		Type: oam.IPAddress,
		Key:  "192.168.1.TWO",
	})
	assert.Error(t, err, "Expected an error when finding an invalid subject")
	assert.Nil(t, entity, "Entity should be nil when an error occurs")

	// attempt to find a subject that does not exist
	entity, err = findSubject(db, &Node{
		Type: oam.IPAddress,
		Key:  "192.168.1.1",
	})
	assert.Error(t, err, "Expected an error when finding a non-existent subject")
	assert.Nil(t, entity, "Entity should be nil when an error occurs")

	// attempt to find a valid subject in the database
	entity, err = findSubject(db, &Node{
		Type: oam.IPAddress,
		Key:  ipstr,
	})
	assert.NoError(t, err, "Failed to find a valid subject")
	assert.NotNil(t, entity, "Entity should not be nil for a valid subject")
	assert.Equal(t, ipstr, entity.Asset.Key(), "Entity key should match the subject key")
}

func TestEntityPropsMatch(t *testing.T) {
	now := time.Now()

	db, dir, err := setupTempSQLite()
	assert.NoError(t, err, "Failed to create the sqlite database")
	assert.NotNil(t, db, "Asset database should not be nil")
	defer teardownTempSQLite(db, dir)

	ctx := context.Background()
	// create an asset and property for testing
	fentity, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "owasp.org"})
	assert.NoError(t, err, "Failed to create FQDN asset")
	assert.NotNil(t, fentity, "FQDN entity should not be nil")

	// test for success and an empty property list when no properties are specified and none are associated
	props, ok := entityPropsMatch(db, fentity, nil)
	assert.True(t, ok, "Expected entity properties to match when no properties are specified")
	assert.Equal(t, 0, len(props), "Expected no matching properties when none are associated")

	// test for failure when a property is specified that is not associated
	p, err := parseProperty("[sourceproperty:test,confidence:100]")
	assert.NoError(t, err, "Failed to parse property")
	assert.NotNil(t, p, "Parsed property should not be nil")
	props, ok = entityPropsMatch(db, fentity, []*Property{p})
	assert.False(t, ok, "Expected entity properties not to match when a non-associated property is specified")
	assert.Equal(t, 0, len(props), "Expected no matching properties when none are associated")

	pname := "test"
	// add a property to the entity and test for success when that property is specified
	tag, err := db.CreateEntityProperty(ctx, fentity, &oamgen.SourceProperty{DataSource: pname, Confidence: 100})
	assert.NoError(t, err, "Failed to create entity property")
	assert.NotNil(t, tag, "Entity property should not be nil")
	props, ok = entityPropsMatch(db, fentity, []*Property{p})
	assert.True(t, ok, "Expected entity properties to match when the associated property is specified")
	assert.Equal(t, 1, len(props), "Expected one matching property when the associated property is specified")
	assert.Equal(t, pname, props[0].Property.Name(), "Property name should match the associated property name")
	assert.Equal(t, "100", props[0].Property.Value(), "Property confidence should match the associated property confidence")

	// add another property to the entity and test for success when both properties are specified
	pname2 := "test2"
	p2, err := parseProperty("[sourceproperty:test2,confidence:100]")
	assert.NoError(t, err, "Failed to parse second property")
	assert.NotNil(t, p2, "Parsed second property should not be nil")
	tag, err = db.CreateEntityProperty(ctx, fentity, &oamgen.SourceProperty{DataSource: pname2, Confidence: 100})
	assert.NoError(t, err, "Failed to create second entity property")
	assert.NotNil(t, tag, "Second entity property should not be nil")
	props, ok = entityPropsMatch(db, fentity, []*Property{p, p2})
	assert.True(t, ok, "Expected entity properties to match when both associated properties are specified")
	assert.Equal(t, 2, len(props), "Expected two matching properties when both associated properties are specified")

	// test for success when only one property specification is provided
	p3, err := parseProperty("[sourceproperty:#/test.*/#,confidence:100,since:" + now.Format(time.DateOnly) + "]")
	assert.NoError(t, err, "Failed to parse third property")
	assert.NotNil(t, p3, "Parsed third property should not be nil")
	props, ok = entityPropsMatch(db, fentity, []*Property{p3})
	assert.True(t, ok, "Expected entity properties to match when the specification matches both associated properties")
	assert.Equal(t, 2, len(props), "Expected two matching properties when the specification matches both associated properties")
}

func TestEdgePropsMatch(t *testing.T) {
	now := time.Now()

	db, dir, err := setupTempSQLite()
	assert.NoError(t, err, "Failed to create the sqlite database")
	assert.NotNil(t, db, "Asset database should not be nil")
	defer teardownTempSQLite(db, dir)

	ipstr := "192.168.1.1"
	ctx := context.Background()
	// create an asset and relations for an FQDN that resolves to an IP address
	fentity, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "owasp.org"})
	assert.NoError(t, err, "Failed to create FQDN asset")
	assert.NotNil(t, fentity, "FQDN entity should not be nil")
	nentity, err := db.CreateAsset(ctx, &oamnet.IPAddress{Address: netip.MustParseAddr(ipstr), Type: "IPv4"})
	assert.NoError(t, err, "Failed to create subdomain asset")
	assert.NotNil(t, nentity, "Subdomain entity should not be nil")
	edge1, err := db.CreateEdge(ctx, &dbt.Edge{
		Relation: oamdns.BasicDNSRelation{
			Name: "dns_record",
			Header: oamdns.RRHeader{
				RRType: 1,
				Class:  1,
				TTL:    3600,
			},
		},
		FromEntity: fentity,
		ToEntity:   nentity,
	})
	assert.NoError(t, err, "Failed to create edge")
	assert.NotNil(t, edge1, "Edge should not be nil")

	// test for success and an empty property list when no properties are specified and none are associated
	props, ok := edgePropsMatch(db, edge1, nil)
	assert.True(t, ok, "Expected edge properties to match when no properties are specified")
	assert.Equal(t, 0, len(props), "Expected no matching properties when none are associated")

	pname := "test"
	// test for failure when a property is specified that is not associated
	p, err := parseProperty("[sourceproperty:test,confidence:100]")
	assert.NoError(t, err, "Failed to parse property")
	assert.NotNil(t, p, "Parsed property should not be nil")
	props, ok = edgePropsMatch(db, edge1, []*Property{p})
	assert.False(t, ok, "Expected edge properties not to match when a non-associated property is specified")
	assert.Equal(t, 0, len(props), "Expected no matching properties when none are associated")

	// add a property to the edge and test for success when that property is specified
	tag, err := db.CreateEdgeProperty(ctx, edge1, &oamgen.SourceProperty{DataSource: pname, Confidence: 100})
	assert.NoError(t, err, "Failed to create edge property")
	assert.NotNil(t, tag, "Edge property should not be nil")
	props, ok = edgePropsMatch(db, edge1, []*Property{p})
	assert.True(t, ok, "Expected edge properties to match when the associated property is specified")
	assert.Equal(t, 1, len(props), "Expected one matching property when the associated property is specified")
	assert.Equal(t, pname, props[0].Property.Name(), "Property name should match the associated property name")
	assert.Equal(t, "100", props[0].Property.Value(), "Property confidence should match the associated property confidence")

	// add another property to the edge and test for success when both properties are specified
	pname2 := "test2"
	p2, err := parseProperty("[sourceproperty:test2,confidence:100]")
	assert.NoError(t, err, "Failed to parse second property")
	assert.NotNil(t, p2, "Parsed second property should not be nil")
	tag, err = db.CreateEdgeProperty(ctx, edge1, &oamgen.SourceProperty{DataSource: pname2, Confidence: 100})
	assert.NoError(t, err, "Failed to create second edge property")
	assert.NotNil(t, tag, "Second edge property should not be nil")
	props, ok = edgePropsMatch(db, edge1, []*Property{p, p2})
	assert.True(t, ok, "Expected edge properties to match when both associated properties are specified")
	assert.Equal(t, 2, len(props), "Expected two matching properties when both associated properties are specified")

	// test for success when only one property specification is provided
	p3, err := parseProperty("[sourceproperty:#/test.*/#,confidence:100,since:" + now.Format(time.DateOnly) + "]")
	assert.NoError(t, err, "Failed to parse third property")
	assert.NotNil(t, p3, "Parsed third property should not be nil")
	props, ok = edgePropsMatch(db, edge1, []*Property{p3})
	assert.True(t, ok, "Expected edge properties to match when the specification matches both associated properties")
	assert.Equal(t, 2, len(props), "Expected two matching properties when the specification matches both associated properties")
}

func setupTempSQLite() (*sqlite3.SqliteRepository, string, error) {
	dir, err := os.MkdirTemp("", "sqlite-test-")
	if err != nil {
		return nil, "", err
	}

	fpath := filepath.Join(dir, "db.sqlite")
	repo, err := sqlite3.New(sqlite3.SQLite, fpath)
	return repo, fpath, err
}

func teardownTempSQLite(repo *sqlite3.SqliteRepository, dir string) {
	if repo != nil {
		_ = repo.Close()
	}
	_ = os.RemoveAll(dir)
}

// Two issuers can give certificates the same serial number: a triple that
// names one by its key starts at that one.
func TestExtractFromCertificateByKey(t *testing.T) {
	db, dir, err := setupTempSQLite()
	assert.NoError(t, err, "Failed to create the sqlite database")
	defer teardownTempSQLite(db, dir)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	keys := map[string]string{}
	for _, issuer := range []string{"Acme Issuing CA", "Other Issuing CA"} {
		cert := &oamcert.TLSCertificate{Version: "3", SerialNumber: "01", SubjectCommonName: "www.example.com",
			IssuerCommonName: issuer, NotBefore: "2026-01-01T00:00:00Z", NotAfter: "2027-01-01T00:00:00Z"}
		from, err := db.CreateAsset(ctx, cert)
		assert.NoError(t, err, "Failed to create the certificate of %s", issuer)
		to, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: "www.example.com"})
		assert.NoError(t, err, "Failed to create the FQDN")
		_, err = db.CreateEdge(ctx, &dbt.Edge{Relation: oamgen.SimpleRelation{Name: "common_name"},
			FromEntity: from, ToEntity: to})
		assert.NoError(t, err, "Failed to create the edge")
		keys[cert.Key()] = from.ID
	}
	assert.Len(t, keys, 2, "each certificate has its own key")

	for key, id := range keys {
		results, err := Extract(db, []*Triple{{
			Subject:   &Node{Key: key, Type: oam.TLSCertificate},
			Predicate: &Predicate{Label: "common_name", Type: "*"},
			Object:    &Node{Key: "*", Type: oam.FQDN},
			Direction: DirectionOutgoing,
		}})
		if assert.NoError(t, err, key) {
			assert.Equal(t, id, results.Nodes[0].ID, "the walk starts at the certificate %s names", key)
		}
	}
}

// A pattern or a wildcard in the first subject starts a walk at every asset
// it matches, and those a complete walk leads from are the results.
func TestExtractFromEverySubject(t *testing.T) {
	db, dir, err := setupTempSQLite()
	if err != nil {
		t.Fatal(err)
	}
	defer teardownTempSQLite(db, dir)

	ctx := context.Background()
	addr, err := db.CreateAsset(ctx, &oamnet.IPAddress{Address: netip.MustParseAddr("192.0.2.1"), Type: "IPv4"})
	if err != nil {
		t.Fatal(err)
	}
	for name, resolves := range map[string]bool{"www.example.com": true, "vpn.example.com": true,
		"unused.example.com": false, "www.example.net": true} {
		ent, err := db.CreateAsset(ctx, &oamdns.FQDN{Name: name})
		if err == nil && resolves {
			_, err = db.CreateEdge(ctx, &dbt.Edge{Relation: &oamdns.BasicDNSRelation{Name: "dns_record",
				Header: oamdns.RRHeader{RRType: 1, Class: 1}}, FromEntity: ent, ToEntity: addr})
		}
		if err != nil {
			t.Fatal(err)
		}
	}

	for triple, want := range map[string]string{
		`<fqdn:#/.*\.example\.com/#> - <*:dns_record> -> <ipaddress:*>`:         "vpn.example.com www.example.com",
		"<fqdn:*> - <*:dns_record> -> <ipaddress:*>":                            "vpn.example.com www.example.com www.example.net",
		"<fqdn:www.example.com> - <*:dns_record> -> <ipaddress:*>":              "www.example.com",
		"<ipaddress:#/192\\.0\\.2\\..*/#> <- <*:dns_record> - <fqdn:www.*>":     "",
		"<ipaddress:#/192\\.0\\.2\\..*/#> <- <*:dns_record> - <fqdn:#/www.*/#>": "192.0.2.1",
		`<fqdn:#/.*\.example\.org/#> - <*:dns_record> -> <ipaddress:*>`:         "",
		"<fqdn:unused.example.com> - <*:dns_record> -> <ipaddress:*>":           "",
	} {
		step, err := ParseTriple(triple)
		if err != nil {
			t.Fatal(triple, err)
		}
		var got []string
		results, err := Extract(db, []*Triple{step})
		if err == nil {
			for _, n := range results.Nodes {
				got = append(got, n.Asset.Key())
			}
		}
		slices.Sort(got)
		if strings.Join(got, " ") != want || (err != nil) != (want == "") {
			t.Errorf("%s starts at %v (%v), want %q", triple, got, err, want)
		}
	}
}
