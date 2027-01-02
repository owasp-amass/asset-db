// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	neo4jdb "github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"github.com/owasp-amass/open-asset-model/contact"
	"github.com/owasp-amass/open-asset-model/org"
	"github.com/owasp-amass/open-asset-model/people"
)

func nodeToStreetAddress(node neo4jdb.Node) (*contact.StreetAddress, error) {
	addr, err := neo4jdb.GetProperty[string](node, "address")
	if err != nil {
		return nil, err
	}

	building, err := neo4jdb.GetProperty[string](node, "building")
	if err != nil {
		return nil, err
	}

	bnum, err := neo4jdb.GetProperty[string](node, "building_number")
	if err != nil {
		return nil, err
	}

	street, err := neo4jdb.GetProperty[string](node, "street_name")
	if err != nil {
		return nil, err
	}

	unit, err := neo4jdb.GetProperty[string](node, "unit")
	if err != nil {
		return nil, err
	}

	pobox, err := neo4jdb.GetProperty[string](node, "po_box")
	if err != nil {
		return nil, err
	}

	city, err := neo4jdb.GetProperty[string](node, "city")
	if err != nil {
		return nil, err
	}

	locality, err := neo4jdb.GetProperty[string](node, "locality")
	if err != nil {
		return nil, err
	}

	province, err := neo4jdb.GetProperty[string](node, "province")
	if err != nil {
		return nil, err
	}

	country, err := neo4jdb.GetProperty[string](node, "country")
	if err != nil {
		return nil, err
	}

	postal, err := neo4jdb.GetProperty[string](node, "postal_code")
	if err != nil {
		return nil, err
	}

	return &contact.StreetAddress{
		Address:        addr,
		Building:       building,
		BuildingNumber: bnum,
		StreetName:     street,
		Unit:           unit,
		POBox:          pobox,
		City:           city,
		Locality:       locality,
		Province:       province,
		Country:        country,
		PostalCode:     postal,
	}, nil
}

func nodeToOrganization(node neo4jdb.Node) (*org.Organization, error) {
	id, err := neo4jdb.GetProperty[string](node, "unique_id")
	if err != nil {
		return nil, err
	}

	name, err := neo4jdb.GetProperty[string](node, "name")
	if err != nil {
		return nil, err
	}

	lname, err := neo4jdb.GetProperty[string](node, "legal_name")
	if err != nil {
		return nil, err
	}

	date, err := neo4jdb.GetProperty[string](node, "founding_date")
	if err != nil {
		return nil, err
	}

	juris, err := neo4jdb.GetProperty[string](node, "jurisdiction")
	if err != nil {
		return nil, err
	}

	regid, err := neo4jdb.GetProperty[string](node, "registration_id")
	if err != nil {
		return nil, err
	}

	industry, err := neo4jdb.GetProperty[string](node, "industry")
	if err != nil {
		return nil, err
	}

	active, err := neo4jdb.GetProperty[bool](node, "active")
	if err != nil {
		return nil, err
	}

	nonprofit, err := neo4jdb.GetProperty[bool](node, "non_profit")
	if err != nil {
		return nil, err
	}

	// target_markets was added later; a node written before it, or for an
	// organization with none, lacks the property
	list, _ := neo4jdb.GetProperty[[]any](node, "target_markets")
	var markets []string
	for _, v := range list {
		if s, ok := v.(string); ok {
			markets = append(markets, s)
		}
	}

	num, err := neo4jdb.GetProperty[int64](node, "headcount")
	if err != nil {
		return nil, err
	}
	employees := int(num)

	return &org.Organization{
		ID:             id,
		Name:           name,
		LegalName:      lname,
		FoundingDate:   date,
		Jurisdiction:   juris,
		RegistrationID: regid,
		Industry:       industry,
		TargetMarkets:  markets,
		Active:         active,
		NonProfit:      nonprofit,
		Headcount:      employees,
	}, nil
}

func nodeToPerson(node neo4jdb.Node) (*people.Person, error) {
	id, err := neo4jdb.GetProperty[string](node, "unique_id")
	if err != nil {
		return nil, err
	}

	full, err := neo4jdb.GetProperty[string](node, "full_name")
	if err != nil {
		return nil, err
	}

	first, err := neo4jdb.GetProperty[string](node, "given_name")
	if err != nil {
		return nil, err
	}

	middle, err := neo4jdb.GetProperty[string](node, "middle_name")
	if err != nil {
		return nil, err
	}

	family, err := neo4jdb.GetProperty[string](node, "family_name")
	if err != nil {
		return nil, err
	}

	birth, err := neo4jdb.GetProperty[string](node, "birth_date")
	if err != nil {
		return nil, err
	}

	gender, err := neo4jdb.GetProperty[string](node, "gender")
	if err != nil {
		return nil, err
	}

	return &people.Person{
		ID:         id,
		FullName:   full,
		GivenName:  first,
		MiddleName: middle,
		FamilyName: family,
		BirthDate:  birth,
		Gender:     gender,
	}, nil
}

func nodeToPhone(node neo4jdb.Node) (*contact.Phone, error) {
	ptype, err := neo4jdb.GetProperty[string](node, "type")
	if err != nil {
		return nil, err
	}

	raw, err := neo4jdb.GetProperty[string](node, "raw")
	if err != nil {
		return nil, err
	}

	e164, err := neo4jdb.GetProperty[string](node, "e164")
	if err != nil {
		return nil, err
	}

	abbrev, err := neo4jdb.GetProperty[string](node, "country")
	if err != nil {
		return nil, err
	}

	code, err := neo4jdb.GetProperty[int64](node, "country_code")
	if err != nil {
		return nil, err
	}
	cc := int(code)

	ext, err := neo4jdb.GetProperty[string](node, "extension")
	if err != nil {
		return nil, err
	}

	return &contact.Phone{
		Type:        ptype,
		Raw:         raw,
		E164:        e164,
		Country:     abbrev,
		CountryCode: cc,
		Extension:   ext,
	}, nil
}
