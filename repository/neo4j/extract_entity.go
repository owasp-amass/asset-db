// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"errors"

	neo4jdb "github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/account"
	"github.com/owasp-amass/open-asset-model/contact"
	"github.com/owasp-amass/open-asset-model/file"
	"github.com/owasp-amass/open-asset-model/financial"
	"github.com/owasp-amass/open-asset-model/general"
)

func nodeToEntity(node neo4jdb.Node) (*types.Entity, error) {
	id, err := neo4jdb.GetProperty[string](node, "entity_id")
	if err != nil {
		return nil, err
	}

	t, err := neo4jdb.GetProperty[neo4jdb.LocalDateTime](node, "created_at")
	if err != nil {
		return nil, err
	}
	created := neo4jTimeToTime(t)

	t, err = neo4jdb.GetProperty[neo4jdb.LocalDateTime](node, "updated_at")
	if err != nil {
		return nil, err
	}
	updated := neo4jTimeToTime(t)

	etype, err := neo4jdb.GetProperty[string](node, "etype")
	if err != nil {
		return nil, err
	}
	atype := oam.AssetType(etype)

	var asset oam.Asset
	switch atype {
	case oam.Account:
		asset, err = nodeToAccount(node)
	case oam.AutnumRecord:
		asset, err = nodeToAutnumRecord(node)
	case oam.AutonomousSystem:
		asset, err = nodeToAutonomousSystem(node)
	case oam.ContactRecord:
		asset, err = nodeToContactRecord(node)
	case oam.DomainRecord:
		asset, err = nodeToDomainRecord(node)
	case oam.File:
		asset, err = nodeToFile(node)
	case oam.FQDN:
		asset, err = nodeToFQDN(node)
	case oam.FundsTransfer:
		asset, err = nodeToFundsTransfer(node)
	case oam.GeoLocation:
		asset, err = nodeToGeoLocation(node)
	case oam.Identifier:
		asset, err = nodeToIdentifier(node)
	case oam.IPAddress:
		asset, err = nodeToIPAddress(node)
	case oam.IPNetRecord:
		asset, err = nodeToIPNetRecord(node)
	case oam.StreetAddress:
		asset, err = nodeToStreetAddress(node)
	case oam.Netblock:
		asset, err = nodeToNetblock(node)
	case oam.Organization:
		asset, err = nodeToOrganization(node)
	case oam.Person:
		asset, err = nodeToPerson(node)
	case oam.Phone:
		asset, err = nodeToPhone(node)
	case oam.Product:
		asset, err = nodeToProduct(node)
	case oam.ProductRelease:
		asset, err = nodeToProductRelease(node)
	case oam.Service:
		asset, err = nodeToService(node)
	case oam.CloudResource:
		asset, err = nodeToCloudResource(node)
	case oam.TLSCertificate:
		asset, err = nodeToTLSCertificate(node)
	case oam.URL:
		asset, err = nodeToURL(node)
	}
	if err != nil {
		return nil, err
	}
	if asset == nil {
		return nil, errors.New("asset type not supported")
	}

	return &types.Entity{
		ID:        id,
		CreatedAt: created,
		LastSeen:  updated,
		Asset:     asset,
	}, nil
}

func nodeToAccount(node neo4jdb.Node) (*account.Account, error) {
	id, err := neo4jdb.GetProperty[string](node, "unique_id")
	if err != nil {
		return nil, err
	}

	atype, err := neo4jdb.GetProperty[string](node, "account_type")
	if err != nil {
		return nil, err
	}

	user, err := neo4jdb.GetProperty[string](node, "username")
	if err != nil {
		return nil, err
	}

	number, err := neo4jdb.GetProperty[string](node, "account_number")
	if err != nil {
		return nil, err
	}

	balance, err := neo4jdb.GetProperty[float64](node, "balance")
	if err != nil {
		return nil, err
	}

	active, err := neo4jdb.GetProperty[bool](node, "active")
	if err != nil {
		return nil, err
	}

	return &account.Account{
		ID:       id,
		Type:     atype,
		Username: user,
		Number:   number,
		Balance:  balance,
		Active:   active,
	}, nil
}

func nodeToContactRecord(node neo4jdb.Node) (*contact.ContactRecord, error) {
	discovered, err := neo4jdb.GetProperty[string](node, "discovered_at")
	if err != nil {
		return nil, err
	}

	return &contact.ContactRecord{DiscoveredAt: discovered}, nil
}

func nodeToFile(node neo4jdb.Node) (*file.File, error) {
	url, err := neo4jdb.GetProperty[string](node, "url")
	if err != nil {
		return nil, err
	}

	name, err := neo4jdb.GetProperty[string](node, "name")
	if err != nil {
		return nil, err
	}

	ftype, err := neo4jdb.GetProperty[string](node, "type")
	if err != nil {
		return nil, err
	}

	// size was added later; a node stored before it has none
	var size int64
	if v, ok := node.Props["size"].(int64); ok {
		size = v
	}

	return &file.File{
		URL:  url,
		Name: name,
		Type: ftype,
		Size: size,
	}, nil
}

func nodeToFundsTransfer(node neo4jdb.Node) (*financial.FundsTransfer, error) {
	id, err := neo4jdb.GetProperty[string](node, "unique_id")
	if err != nil {
		return nil, err
	}

	amount, err := neo4jdb.GetProperty[float64](node, "amount")
	if err != nil {
		return nil, err
	}

	ref, err := neo4jdb.GetProperty[string](node, "reference_number")
	if err != nil {
		return nil, err
	}

	currency, err := neo4jdb.GetProperty[string](node, "currency")
	if err != nil {
		return nil, err
	}

	method, err := neo4jdb.GetProperty[string](node, "transfer_method")
	if err != nil {
		return nil, err
	}

	date, err := neo4jdb.GetProperty[string](node, "exchange_date")
	if err != nil {
		return nil, err
	}

	rate, err := neo4jdb.GetProperty[float64](node, "exchange_rate")
	if err != nil {
		return nil, err
	}

	return &financial.FundsTransfer{
		ID:              id,
		Amount:          amount,
		ReferenceNumber: ref,
		Currency:        currency,
		Method:          method,
		ExchangeDate:    date,
		ExchangeRate:    rate,
	}, nil
}

func nodeToGeoLocation(node neo4jdb.Node) (*contact.GeoLocation, error) {
	lat, err := neo4jdb.GetProperty[float64](node, "latitude")
	if err != nil {
		return nil, err
	}

	lon, err := neo4jdb.GetProperty[float64](node, "longitude")
	if err != nil {
		return nil, err
	}

	alt, err := neo4jdb.GetProperty[float64](node, "altitude")
	if err != nil {
		return nil, err
	}

	u, err := neo4jdb.GetProperty[float64](node, "uncertainty")
	if err != nil {
		return nil, err
	}

	return &contact.GeoLocation{
		Latitude:    lat,
		Longitude:   lon,
		Altitude:    alt,
		Uncertainty: u,
	}, nil
}

func nodeToIdentifier(node neo4jdb.Node) (*general.Identifier, error) {
	uid, err := neo4jdb.GetProperty[string](node, "unique_id")
	if err != nil {
		return nil, err
	}

	eid, err := neo4jdb.GetProperty[string](node, "id")
	if err != nil {
		return nil, err
	}

	idtype, err := neo4jdb.GetProperty[string](node, "id_type")
	if err != nil {
		return nil, err
	}

	cd, err := neo4jdb.GetProperty[string](node, "created_date")
	if err != nil {
		return nil, err
	}

	ud, err := neo4jdb.GetProperty[string](node, "updated_date")
	if err != nil {
		return nil, err
	}

	ed, err := neo4jdb.GetProperty[string](node, "expiration_date")
	if err != nil {
		return nil, err
	}

	status, err := neo4jdb.GetProperty[string](node, "status")
	if err != nil {
		return nil, err
	}

	return &general.Identifier{
		UniqueID:       uid,
		ID:             eid,
		Type:           idtype,
		CreatedDate:    cd,
		UpdatedDate:    ud,
		ExpirationDate: ed,
		Status:         status,
	}, nil
}
