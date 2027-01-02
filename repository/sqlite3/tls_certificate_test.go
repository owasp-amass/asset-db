// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"context"
	"strconv"
	"testing"
	"time"

	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamcert "github.com/owasp-amass/open-asset-model/certificate"
	"github.com/stretchr/testify/assert"
)

func TestCreateAssetForTLSCertificate(t *testing.T) {
	db, dir, err := setupTempSQLite()
	assert.NoError(t, err, "Failed to create the sqlite database")
	assert.NotNil(t, db, "Asset database should not be nil")
	defer teardownTempSQLite(db, dir)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	before := time.Now()
	time.Sleep(100 * time.Millisecond)
	version := "3"
	serialNumber := "1234567890"
	subcommonname := "www.fake-domain.com"
	isscommonname := "Fake Issuer CA"
	notbefore := time.Now().Add(-1 * time.Hour).UTC().Format("2006-01-02T15:04:05Z07:00")
	notafter := time.Now().Add(365 * 24 * time.Hour).UTC().Format("2006-01-02T15:04:05Z07:00")
	keyusages := []string{oamcert.KeyUsageDigitalSignature, oamcert.KeyUsageKeyEncipherment}
	extkeyusages := []string{oamcert.ExtendedKeyUsageServerAuth, oamcert.ExtendedKeyUsageClientAuth}
	sigalgorithm := "SHA256-RSA"
	pubkeyalgorithm := "RSA"
	isca := false
	crld := []string{"http://crl.fake-domain.com/fake.crl"}
	skid := "FAKE1234567890SKID"
	aki := "FAKE1234567890AKI"

	certificate, err := db.CreateAsset(ctx, &oamcert.TLSCertificate{
		Version:               version,
		SerialNumber:          serialNumber,
		SubjectCommonName:     subcommonname,
		IssuerCommonName:      isscommonname,
		NotBefore:             notbefore,
		NotAfter:              notafter,
		KeyUsage:              keyusages,
		ExtendedKeyUsage:      extkeyusages,
		SignatureAlgorithm:    sigalgorithm,
		PublicKeyAlgorithm:    pubkeyalgorithm,
		IsCA:                  isca,
		CRLDistributionPoints: crld,
		SubjectKeyID:          skid,
		AuthorityKeyID:        aki,
	})
	assert.NoError(t, err, "Failed to create asset for the TLSCertificate")
	assert.NotNil(t, certificate, "Entity for the TLSCertificate should not be nil")
	time.Sleep(100 * time.Millisecond)
	after := time.Now()

	assert.WithinRange(t, certificate.CreatedAt, before, after, "TLSCertificate entity CreatedAt is incorrect")
	assert.WithinRange(t, certificate.LastSeen, before, after, "TLSCertificate entity LastSeen is incorrect")

	id, err := strconv.ParseInt(certificate.ID, 10, 64)
	assert.NoError(t, err, "TLSCertificate entity ID is not a valid integer")
	assert.Greater(t, id, int64(0), "TLSCertificate entity ID is not greater than zero")

	found, err := db.FindEntityById(ctx, certificate.ID)
	assert.NoError(t, err, "Failed to find entity by ID for the TLSCertificate")
	assert.NotNil(t, found, "Entity found by ID for the TLSCertificate should not be nil")
	assert.Equal(t, certificate.CreatedAt, found.CreatedAt, "Entity CreatedAt found by ID for the TLSCertificate does not match")
	assert.Equal(t, certificate.LastSeen, found.LastSeen, "Entity LastSeen found by ID for the TLSCertificate does not match")

	certificate2, ok := found.Asset.(*oamcert.TLSCertificate)
	assert.True(t, ok, "TLSCertificate found by ID is not of type *oampcert.TLSCertificate")
	assert.Equal(t, found.ID, certificate.ID, "TLSCertificate found by Entity ID does not have matching IDs")
	assert.Equal(t, certificate2.SerialNumber, serialNumber, "TLSCertificate found by ID does not have matching UniqueID")
	assert.Equal(t, certificate2.SubjectCommonName, subcommonname, "TLSCertificate found by ID does not have matching Type")
	assert.Equal(t, certificate2.IssuerCommonName, isscommonname, "TLSCertificate found by ID does not have matching Output")
	assert.Equal(t, certificate2.NotBefore, notbefore, "TLSCertificate found by ID does not have matching OutputLen")
	assert.Equal(t, certificate2.NotAfter, notafter, "TLSCertificate found by ID does not have matching Attributes")

	err = db.DeleteEntity(ctx, certificate.ID)
	assert.NoError(t, err, "Failed to delete entity by ID for the TLSCertificate")

	_, err = db.FindEntityById(ctx, certificate.ID)
	assert.Error(t, err, "Expected error when finding deleted entity by ID for the TLSCertificate")
}

func TestFindEntitiesByContentForTLSCertificate(t *testing.T) {
	db, dir, err := setupTempSQLite()
	assert.NoError(t, err, "Failed to create the sqlite database")
	assert.NotNil(t, db, "Asset database should not be nil")
	defer teardownTempSQLite(db, dir)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	before := time.Now()
	time.Sleep(100 * time.Millisecond)
	version := "3"
	serialNumber := "1234567890"
	subcommonname := "www.fake-domain.com"
	isscommonname := "Fake Issuer CA"
	notbefore := time.Now().Add(-1 * time.Hour).UTC().Format("2006-01-02T15:04:05Z07:00")
	notafter := time.Now().Add(365 * 24 * time.Hour).UTC().Format("2006-01-02T15:04:05Z07:00")
	keyusages := []string{oamcert.KeyUsageDigitalSignature, oamcert.KeyUsageKeyEncipherment}
	extkeyusages := []string{oamcert.ExtendedKeyUsageServerAuth, oamcert.ExtendedKeyUsageClientAuth}
	sigalgorithm := "SHA256-RSA"
	pubkeyalgorithm := "RSA"
	isca := false
	crld := []string{"http://crl.fake-domain.com/fake.crl"}
	skid := "FAKE1234567890SKID"
	aki := "FAKE1234567890AKI"

	certificate, err := db.CreateAsset(ctx, &oamcert.TLSCertificate{
		Version:               version,
		SerialNumber:          serialNumber,
		SubjectCommonName:     subcommonname,
		IssuerCommonName:      isscommonname,
		NotBefore:             notbefore,
		NotAfter:              notafter,
		KeyUsage:              keyusages,
		ExtendedKeyUsage:      extkeyusages,
		SignatureAlgorithm:    sigalgorithm,
		PublicKeyAlgorithm:    pubkeyalgorithm,
		IsCA:                  isca,
		CRLDistributionPoints: crld,
		SubjectKeyID:          skid,
		AuthorityKeyID:        aki,
	})
	assert.NoError(t, err, "Failed to create asset for the TLSCertificate")
	assert.NotNil(t, certificate, "Entity for the TLSCertificate should not be nil")
	time.Sleep(100 * time.Millisecond)
	after := time.Now()

	_, err = db.FindEntitiesByContent(ctx, oam.TLSCertificate, after, 1, dbt.ContentFilters{
		"serial_number": serialNumber,
	})
	assert.Error(t, err, "Expected error when finding entity with CreatedAt after its creation time")

	ents, err := db.FindEntitiesByContent(ctx, oam.TLSCertificate, before, 1, dbt.ContentFilters{
		"serial_number": serialNumber,
	})
	assert.NoError(t, err, "Failed to find entity by content for the TLSCertificate")
	found := ents[0]
	assert.NotNil(t, found, "Entity found by content for the TLSCertificate should not be nil")

	certificate2, ok := found.Asset.(*oamcert.TLSCertificate)
	assert.True(t, ok, "TLSCertificate found by content is not of type *oamcert.TLSCertificate")
	assert.Equal(t, found.ID, certificate.ID, "TLSCertificate found by content does not have matching IDs")
	assert.Equal(t, certificate2.Version, version, "TLSCertificate found by content does not have matching version")
	assert.Equal(t, certificate2.SerialNumber, serialNumber, "TLSCertificate found by content does not have matching serial number")
	assert.Equal(t, certificate2.SubjectCommonName, subcommonname, "TLSCertificate found by content does not have matching subject common name")
	assert.Equal(t, certificate2.IssuerCommonName, isscommonname, "TLSCertificate found by content does not have matching issuer common name")
	assert.Equal(t, certificate2.NotBefore, notbefore, "TLSCertificate found by content does not have matching not before")
	assert.Equal(t, certificate2.NotAfter, notafter, "TLSCertificate found by content does not have matching not after")
	assert.Equal(t, certificate2.KeyUsage, keyusages, "TLSCertificate found by content does not have matching key usages")
	assert.Equal(t, certificate2.ExtendedKeyUsage, extkeyusages, "TLSCertificate found by content does not have matching ext key usages")
	assert.Equal(t, certificate2.SignatureAlgorithm, sigalgorithm, "TLSCertificate found by content does not have matching signature algorithm")
	assert.Equal(t, certificate2.PublicKeyAlgorithm, pubkeyalgorithm, "TLSCertificate found by content does not have matching public key algorithm")
	assert.Equal(t, certificate2.IsCA, isca, "TLSCertificate found by content does not have matching is CA")
	assert.Equal(t, certificate2.CRLDistributionPoints, crld, "TLSCertificate found by content does not have matching CRL distribution points")
	assert.Equal(t, certificate2.SubjectKeyID, skid, "TLSCertificate found by content does not have matching subject key ID")
	assert.Equal(t, certificate2.AuthorityKeyID, aki, "TLSCertificate found by content does not have matching authority key ID")

	for k, v := range map[string]string{
		"serial_number":       serialNumber,
		"subject_common_name": subcommonname,
	} {
		ents, err := db.FindEntitiesByContent(ctx, oam.TLSCertificate, before, 0, dbt.ContentFilters{k: v})
		assert.NoError(t, err, "Failed to find entities by content for the TLSCertificate")
		assert.Len(t, ents, 1, "Expected to find exactly one entity by content for the TLSCertificate")
	}
}

func TestFindEntitiesByTypeForTLSCertificate(t *testing.T) {
	db, dir, err := setupTempSQLite()
	assert.NoError(t, err, "Failed to create the sqlite database")
	assert.NotNil(t, db, "Asset database should not be nil")
	defer teardownTempSQLite(db, dir)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	since1 := time.Now()
	notbefore := since1.UTC().Format("2006-01-02T15:04:05Z07:00")
	notafter := since1.Add(24 * time.Hour).UTC().Format("2006-01-02T15:04:05Z07:00")
	time.Sleep(100 * time.Millisecond)

	key1 := "Fake1"
	atype := oam.TLSCertificate
	atypestr := "TLSCertificate"
	ent, err := db.CreateAsset(ctx, &oamcert.TLSCertificate{
		Version:           "3",
		SerialNumber:      key1,
		SubjectCommonName: "fake name 1",
		IssuerCommonName:  "fake name 1",
		NotBefore:         notbefore,
		NotAfter:          notafter,
	})
	assert.NoError(t, err, "Failed to create asset for the first %s", atypestr)
	assert.NotNil(t, ent, "Entity for the first %s should not be nil", atypestr)

	time.Sleep(100 * time.Millisecond)
	after1 := time.Now()
	time.Sleep(500 * time.Millisecond)
	since23 := time.Now()
	time.Sleep(100 * time.Millisecond)

	key2 := "Fake2"
	ent, err = db.CreateAsset(ctx, &oamcert.TLSCertificate{
		Version:           "3",
		SerialNumber:      key2,
		SubjectCommonName: "fake name 2",
		IssuerCommonName:  "fake name 2",
		NotBefore:         notbefore,
		NotAfter:          notafter,
	})
	assert.NoError(t, err, "Failed to create asset for the second %s", atypestr)
	assert.NotNil(t, ent, "Entity for the second %s should not be nil", atypestr)

	key3 := "Fake3"
	ent, err = db.CreateAsset(ctx, &oamcert.TLSCertificate{
		Version:           "3",
		SerialNumber:      key3,
		SubjectCommonName: "fake name 3",
		IssuerCommonName:  "fake name 3",
		NotBefore:         notbefore,
		NotAfter:          notafter,
	})
	assert.NoError(t, err, "Failed to create asset for the third %s", atypestr)
	assert.NotNil(t, ent, "Entity for the third %s should not be nil", atypestr)

	time.Sleep(100 * time.Millisecond)
	after23 := time.Now()

	for k, v := range map[string]struct {
		since    time.Time
		limit    int
		expected []string
	}{
		"find all since1": {
			since:    since1,
			limit:    3,
			expected: []string{key3, key2, key1},
		},
		"one out of all": {
			since:    since1,
			limit:    1,
			expected: []string{key3},
		},
		"two out of all": {
			since:    since1,
			limit:    2,
			expected: []string{key3, key2},
		},
		"find all after1": {
			since:    after1,
			limit:    3,
			expected: []string{key3, key2},
		},
		"one out of two and three": {
			since:    since23,
			limit:    1,
			expected: []string{key3},
		},
		"zero entities after23": {
			since:    after23,
			limit:    3,
			expected: []string{},
		},
		"no since returns error": {
			since:    time.Time{},
			limit:    0,
			expected: []string{},
		},
	} {
		ents, err := db.FindEntitiesByType(ctx, atype, v.since, v.limit)

		var got []string
		for _, ent := range ents {
			got = append(got, ent.Asset.Key())
		}

		if len(v.expected) > 0 {
			assert.NoError(t, err, "The %s test failed for %s: expected %v: got: %v", k, atypestr, v.expected, got)
		} else {
			assert.Error(t, err, "The %s test failed for %s: zero findings should return an error", k, atypestr)
		}

		assert.Len(t, ents, len(v.expected),
			"The %s test expected to find exactly %d entities for %s: got: %d", k, v.limit, atypestr, len(ents),
		)
	}
}

// A certificate that names its subject only in the subject alternative name
// extension, and its issuer only by other attributes, is stored; a later
// write without a subject common name keeps the one already stored.
func TestTLSCertificateWithoutCommonNames(t *testing.T) {
	db, dir, err := setupTempSQLite()
	assert.NoError(t, err, "Failed to create the sqlite database")
	defer teardownTempSQLite(db, dir)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	cert := func(serial, subject string) *oamcert.TLSCertificate {
		return &oamcert.TLSCertificate{
			Version:           "3",
			SerialNumber:      serial,
			SubjectCommonName: subject,
			NotBefore:         time.Now().Add(-time.Hour).UTC().Format("2006-01-02T15:04:05Z07:00"),
			NotAfter:          time.Now().Add(24 * time.Hour).UTC().Format("2006-01-02T15:04:05Z07:00"),
		}
	}

	e, err := db.CreateAsset(ctx, cert("4242", ""))
	assert.NoError(t, err, "a certificate without common names was refused")
	if assert.NotNil(t, e, "the certificate entity should not be nil") {
		found, err := db.FindEntityById(ctx, e.ID)
		assert.NoError(t, err, "the certificate without common names could not be read back")
		if c, ok := found.Asset.(*oamcert.TLSCertificate); assert.True(t, ok, "the asset is not a TLSCertificate") {
			assert.Equal(t, "4242", c.SerialNumber, "the serial number did not round-trip")
			assert.Empty(t, c.SubjectCommonName, "the subject common name should be empty")
			assert.Empty(t, c.IssuerCommonName, "the issuer common name should be empty")
		}
	}

	named, err := db.CreateAsset(ctx, cert("4343", "www.example.com"))
	assert.NoError(t, err, "a certificate with a subject common name was refused")
	_, err = db.CreateAsset(ctx, cert("4343", ""))
	assert.NoError(t, err, "a second write of the certificate was refused")
	found, err := db.FindEntityById(ctx, named.ID)
	assert.NoError(t, err, "the named certificate could not be read back")
	assert.Equal(t, "www.example.com", found.Asset.(*oamcert.TLSCertificate).SubjectCommonName,
		"a write without a subject common name erased the stored one")
}

func TestTLSCertificatePublicKeyHashRoundTrip(t *testing.T) {
	db, dir, err := setupTempSQLite()
	assert.NoError(t, err, "Failed to create the sqlite database")
	defer teardownTempSQLite(db, dir)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	notbefore := time.Now().Add(-time.Hour).UTC().Format("2006-01-02T15:04:05Z07:00")
	notafter := time.Now().Add(24 * time.Hour).UTC().Format("2006-01-02T15:04:05Z07:00")
	hash := "1f2e3d4c5b6a79887766554433221100ffeeddccbbaa99887766554433221100"

	ent, err := db.CreateAsset(ctx, &oamcert.TLSCertificate{
		Version:           "3",
		SerialNumber:      "77",
		SubjectCommonName: "www.example.com",
		NotBefore:         notbefore,
		NotAfter:          notafter,
		PublicKeySHA256:   hash,
	})
	assert.NoError(t, err, "Failed to create the TLSCertificate")

	found, err := db.FindEntityById(ctx, ent.ID)
	assert.NoError(t, err, "Failed to find the TLSCertificate by ID")
	c, ok := found.Asset.(*oamcert.TLSCertificate)
	assert.True(t, ok, "found asset is not a TLSCertificate")
	assert.Equal(t, hash, c.PublicKeySHA256, "PublicKeySHA256 did not round-trip")

	// The ownership signal finds certificates by this attribute.
	ents, _, err := db.FindEntitiesByAttribute(ctx, oam.TLSCertificate, "public_key_sha256", hash, false, time.Time{}, 10)
	assert.NoError(t, err, "FindEntitiesByAttribute on public_key_sha256 failed")
	assert.Len(t, ents, 1, "the certificate was not found by its public key hash")
}
