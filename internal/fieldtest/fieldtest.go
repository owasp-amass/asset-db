// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package fieldtest checks that a repository gives back every field of every
// asset type it stores. A column or an attribute that is written and never
// read is lost without an error, which only a comparison of all of them
// shows.
package fieldtest

import (
	"context"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/account"
	"github.com/owasp-amass/open-asset-model/certificate"
	"github.com/owasp-amass/open-asset-model/contact"
	"github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/file"
	"github.com/owasp-amass/open-asset-model/financial"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/owasp-amass/open-asset-model/network"
	"github.com/owasp-amass/open-asset-model/org"
	"github.com/owasp-amass/open-asset-model/people"
	"github.com/owasp-amass/open-asset-model/platform"
	"github.com/owasp-amass/open-asset-model/registration"
	"github.com/owasp-amass/open-asset-model/url"
)

// Repository is what the check needs of one.
type Repository interface {
	CreateAsset(ctx context.Context, asset oam.Asset) (*types.Entity, error)
	FindEntityById(ctx context.Context, id string) (*types.Entity, error)
	CreateEntityProperty(ctx context.Context, entity *types.Entity, property oam.Property) (*types.EntityTag, error)
	FindEntityTags(ctx context.Context, entity *types.Entity, since time.Time, names ...string) ([]*types.EntityTag, error)
	CreateEdge(ctx context.Context, edge *types.Edge) (*types.Edge, error)
	FindEdgeById(ctx context.Context, id string) (*types.Edge, error)
	CreateEdgeProperty(ctx context.Context, edge *types.Edge, property oam.Property) (*types.EdgeTag, error)
	FindEdgeTags(ctx context.Context, edge *types.Edge, since time.Time, names ...string) ([]*types.EdgeTag, error)
}

// EveryFieldIsReadBack stores one asset, property and relation of every type
// with every field filled in, reads each again and compares the two field by
// field.
func EveryFieldIsReadBack(t *testing.T, ctx context.Context, repo Repository) {
	t.Helper()

	stored := map[oam.AssetType]*types.Entity{}
	for _, want := range assets() {
		name := string(want.AssetType())
		e, err := repo.CreateAsset(ctx, want)
		if err != nil {
			t.Errorf("%s: not stored: %v", name, err)
			continue
		}
		stored[want.AssetType()] = e
		found, err := repo.FindEntityById(ctx, e.ID)
		if err != nil {
			t.Errorf("%s: not found: %v", name, err)
			continue
		}
		compare(t, name, found.Asset, want)
	}
	every(t, oam.AssetList, stored)
	if t.Failed() {
		return
	}

	name, service := stored[oam.FQDN], stored[oam.Service]
	target, err := repo.CreateAsset(ctx, &dns.FQDN{Name: "fields-target.example.com"})
	if err != nil {
		t.Fatalf("the name the DNS records point at: %v", err)
	}
	edges := map[oam.RelationType]*types.Edge{}
	for _, r := range relations() {
		to := target
		switch r.RelationType() {
		case oam.PortRelation:
			to = service
		case oam.SimpleRelation:
			to = stored[oam.DomainRecord]
		}
		e, err := repo.CreateEdge(ctx, &types.Edge{Relation: r, FromEntity: name, ToEntity: to})
		if err != nil {
			t.Errorf("%s: not stored: %v", r.RelationType(), err)
			continue
		}
		edges[r.RelationType()] = e
		found, err := repo.FindEdgeById(ctx, e.ID)
		if err != nil {
			t.Errorf("%s: not found: %v", r.RelationType(), err)
			continue
		}
		compare(t, string(r.RelationType()), found.Relation, r)
	}
	every(t, oam.RelationList, edges)
	if t.Failed() {
		return
	}

	seen := map[oam.PropertyType]bool{}
	edge := edges[oam.SimpleRelation]
	for _, p := range properties() {
		kind := p.PropertyType()
		seen[kind] = true
		if _, err := repo.CreateEntityProperty(ctx, name, p); err != nil {
			t.Errorf("%s: not stored on an asset: %v", kind, err)
			continue
		}
		if _, err := repo.CreateEdgeProperty(ctx, edge, p); err != nil {
			t.Errorf("%s: not stored on a relation: %v", kind, err)
			continue
		}
		var got []oam.Property
		ets, err := repo.FindEntityTags(ctx, name, time.Time{})
		if err != nil {
			t.Errorf("%s: not found on an asset: %v", kind, err)
		}
		for _, et := range ets {
			if et.Property.PropertyType() == kind {
				got = append(got, et.Property)
			}
		}
		eds, err := repo.FindEdgeTags(ctx, edge, time.Time{})
		if err != nil {
			t.Errorf("%s: not found on a relation: %v", kind, err)
		}
		for _, ed := range eds {
			if ed.Property.PropertyType() == kind {
				got = append(got, ed.Property)
			}
		}
		if len(got) != 2 {
			t.Errorf("%s: read back %d, stored one on an asset and one on a relation", kind, len(got))
		}
		for _, g := range got {
			compare(t, string(kind), g, p)
		}
	}
	every(t, oam.PropertyList, seen)
}

// every checks that the test stores one of each of the model's types.
func every[T ~string, V any](t *testing.T, list []T, stored map[T]V) {
	t.Helper()
	for _, k := range list {
		if _, ok := stored[k]; !ok {
			t.Errorf("%s: the test stores none", k)
		}
	}
}

// compare checks each exported field of what was read against what was
// stored, which must have a value for every one.
func compare(t *testing.T, name string, read, stored any) {
	t.Helper()
	got, want := reflect.ValueOf(read).Elem(), reflect.ValueOf(stored).Elem()
	for i := range want.NumField() {
		f := want.Type().Field(i)
		switch g, w := got.Field(i), want.Field(i); {
		case !f.IsExported():
		case w.IsZero():
			t.Errorf("%s.%s: the test gives it no value", name, f.Name)
		case !same(g.Interface(), w.Interface()):
			t.Errorf("%s.%s: stored %v, read back %v", name, f.Name, w, g)
		}
	}
}

// same reports whether two values of a field are equal. A time is the same
// with and without its final Z: the PostgreSQL columns hold UTC and leave it
// out.
func same(got, want any) bool {
	g, ok := got.(string)
	w, _ := want.(string)
	if ok {
		return strings.TrimSuffix(g, "Z") == strings.TrimSuffix(w, "Z")
	}
	return reflect.DeepEqual(got, want)
}

const (
	created = "2020-01-02T03:04:05Z"
	updated = "2021-02-03T04:05:06Z"
	expires = "2028-03-04T05:06:07Z"
)

// assets are one asset of every type, each with every field filled in.
func assets() []oam.Asset {
	return []oam.Asset{
		&account.Account{ID: "fields-account", Type: "checking", Username: "acme", Number: "5550100", Balance: 12.5,
			Active: true},
		&certificate.TLSCertificate{Version: "3", SerialNumber: "fields-5550101", SubjectCommonName: "www.example.com",
			IssuerCommonName: "Example CA", NotBefore: created, NotAfter: expires, KeyUsage: []string{"Digital Signature"},
			ExtendedKeyUsage: []string{"TLS Web Server Authentication"}, SignatureAlgorithm: "SHA256-RSA",
			PublicKeyAlgorithm: "RSA", IsCA: true, CRLDistributionPoints: []string{"http://crl.example.com/ca.crl"},
			SubjectKeyID: "aabb", AuthorityKeyID: "ccdd", PublicKeySHA256: strings.Repeat("ab", 32), PublicKeyBits: 2048},
		&platform.CloudResource{ID: "s3:fields-example", Name: "fields-example", Provider: "Example Cloud", Service: "s3",
			Exists: true, Public: true},
		&contact.ContactRecord{DiscoveredAt: "fields-contact"},
		&contact.GeoLocation{Latitude: 43.1009, Longitude: -75.2327, Altitude: 150, Uncertainty: 8},
		&contact.Phone{Type: "regular", Raw: "+1 315 555 0100 x7", E164: "+13155550100", Country: "US", CountryCode: 1,
			Extension: "7"},
		&contact.StreetAddress{Address: "1 Main St Ste 2 Utica NY 13502 US", Building: "Main Hall", BuildingNumber: "1",
			StreetName: "Main St", Unit: "Ste 2", POBox: "PO Box 3", City: "Utica", Locality: "Downtown", Province: "NY",
			Country: "US", PostalCode: "13502"},
		&dns.FQDN{Name: "fields.example.com"},
		&file.File{URL: "https://www.example.com/fields.pdf", Name: "fields.pdf", Type: "application/pdf", Size: 1234},
		&financial.FundsTransfer{ID: "fields-transfer", Amount: 99.5, ReferenceNumber: "ref-1", Currency: "USD",
			Method: "ACH", ExchangeDate: created, ExchangeRate: 1.25},
		&general.Identifier{UniqueID: "email:fields@example.com", ID: "fields@example.com", Type: "email",
			CreatedDate: created, UpdatedDate: updated, ExpirationDate: expires, Status: "active"},
		&network.AutonomousSystem{Number: 64496},
		&network.IPAddress{Address: netip.MustParseAddr("198.51.100.5"), Type: "IPv4"},
		&network.Netblock{CIDR: netip.MustParsePrefix("198.51.100.0/24"), Type: "IPv4"},
		&org.Organization{ID: "fields-org", Name: "Acme Fields", LegalName: "Acme Fields Inc", FoundingDate: created,
			Jurisdiction: "US-NY", RegistrationID: "5550102", Industry: "Software", TargetMarkets: []string{"Education"},
			Active: true, NonProfit: true, Headcount: 10},
		&people.Person{ID: "fields-person", FullName: "Example Q Person", GivenName: "Example", MiddleName: "Q",
			FamilyName: "Person", BirthDate: created, Gender: "unspecified"},
		&platform.Product{ID: "fields-product", Name: "Acme Widget", Type: "Application", Category: "Tools",
			Description: "A widget", CountryOfOrigin: "US"},
		// a release has a day, not a time
		&platform.ProductRelease{Name: "Acme Widget 1.2", ReleaseDate: "2020-01-02"},
		&platform.Service{ID: "fields-service", Type: "web-service", Output: "hello", OutputLen: 5,
			Attributes: map[string][]string{"Server": {"example"}}},
		&registration.AutnumRecord{Raw: "raw", Number: 64496, Handle: "AS64496", Name: "ACME-AS",
			WhoisServer: "whois.example.com", CreatedDate: created, UpdatedDate: updated, Status: []string{"active"}},
		&registration.DomainRecord{Raw: "raw", ID: "D5550103", Domain: "fields-example.com", Punycode: "fields-example.com",
			Name: "fields-example", Extension: "com", WhoisServer: "whois.example.com", CreatedDate: created,
			UpdatedDate: updated, ExpirationDate: expires, Status: []string{"ok"}, DNSSEC: true},
		&registration.IPNetRecord{Raw: "raw", CIDR: netip.MustParsePrefix("198.51.100.0/24"), Handle: "NET-198-51-100-0-1",
			StartAddress: netip.MustParseAddr("198.51.100.0"), EndAddress: netip.MustParseAddr("198.51.100.255"),
			Type: "IPv4", Name: "ACME-NET", Method: "allocation", Country: "US", ParentHandle: "NET-198-51-0-0-1",
			WhoisServer: "whois.example.com", CreatedDate: created, UpdatedDate: updated, Status: []string{"active"}},
		&url.URL{Raw: "https://u:p@fields.example.com:8443/a?b=c#d", Scheme: "https", Username: "u", Password: "p",
			Host: "fields.example.com", Port: 8443, Path: "/a", Options: "b=c", Fragment: "d"},
	}
}

// relations are one relation of every type a name can have.
func relations() []oam.Relation {
	return []oam.Relation{
		&general.SimpleRelation{Name: "registration"},
		&general.PortRelation{Name: "port", Port: 443, Protocol: "tcp"},
		&dns.BasicDNSRelation{Name: "dns_record", Header: dns.RRHeader{RRType: 5, Class: 1, TTL: 300}},
		&dns.PrefDNSRelation{Name: "dns_record", Header: dns.RRHeader{RRType: 15, Class: 1, TTL: 301}, Preference: 5},
		&dns.SRVDNSRelation{Name: "dns_record", Header: dns.RRHeader{RRType: 33, Class: 1, TTL: 302}, Priority: 1,
			Weight: 2, Port: 5060},
	}
}

// properties are one property of every type.
func properties() []oam.Property {
	return []oam.Property{
		&general.SimpleProperty{PropertyName: "title", PropertyValue: "Example", DataSource: "Example Source"},
		&general.SourceProperty{DataSource: "Example Source", Confidence: 80},
		&dns.DNSRecordProperty{PropertyName: "dns_record", Header: dns.RRHeader{RRType: 16, Class: 1, TTL: 300},
			Data: "v=spf1 -all", DataSource: "Example Source"},
		&url.HTTPResponseProperty{StatusCode: 200, Headers: map[string][]string{"Server": {"example"}},
			DataSource: "Example Source"},
		&platform.VulnProperty{ID: "CVE-2026-0001", Description: "A flaw", ReportedBy: "Example Feed", Category: "web",
			Enumeration: "CWE-79", Reference: "https://www.example.com/advisory", DataSource: "Example Source"},
	}
}
