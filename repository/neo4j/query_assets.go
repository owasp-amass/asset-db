// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"encoding/json"
	"errors"
	"github.com/owasp-amass/asset-db/internal/iprange"
	"github.com/owasp-amass/asset-db/internal/urlkey"

	"github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/account"
	oamcert "github.com/owasp-amass/open-asset-model/certificate"
	"github.com/owasp-amass/open-asset-model/contact"
	"github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/file"
	"github.com/owasp-amass/open-asset-model/financial"
	"github.com/owasp-amass/open-asset-model/general"
	oamnet "github.com/owasp-amass/open-asset-model/network"
	"github.com/owasp-amass/open-asset-model/org"
	"github.com/owasp-amass/open-asset-model/people"
	"github.com/owasp-amass/open-asset-model/platform"
	oamreg "github.com/owasp-amass/open-asset-model/registration"
	"github.com/owasp-amass/open-asset-model/url"
)

func entityPropsMap(entity *types.Entity) (map[string]interface{}, error) {
	if entity == nil {
		return nil, errors.New("the entity is nil")
	}
	if entity.Asset == nil {
		return nil, errors.New("the asset is nil")
	}

	m := make(map[string]interface{})
	// begin populating the map of parameters
	m["etype"] = entity.Asset.AssetType()
	m["entity_id"] = entity.ID
	m["created_at"] = timeToNeo4jTime(entity.CreatedAt)
	m["updated_at"] = timeToNeo4jTime(entity.LastSeen)

	switch v := entity.Asset.(type) {
	case *account.Account:
		m["unique_id"] = v.ID
		m["type"] = v.Type
		m["username"] = v.Username
		m["number"] = v.Number
		m["balance"] = v.Balance
		m["active"] = v.Active
	case *oamreg.AutnumRecord:
		m["raw"] = v.Raw
		m["number"] = int64(v.Number)
		m["handle"] = v.Handle
		m["name"] = v.Name
		m["whois_server"] = v.WhoisServer
		m["created_date"] = v.CreatedDate
		m["updated_date"] = v.UpdatedDate
		m["status"] = v.Status
	case *oamnet.AutonomousSystem:
		m["number"] = int64(v.Number)
	case *contact.ContactRecord:
		m["discovered_at"] = v.DiscoveredAt
	case *oamreg.DomainRecord:
		m["raw"] = v.Raw
		m["id"] = v.ID
		m["domain"] = v.Domain
		m["punycode"] = v.Punycode
		m["name"] = v.Name
		m["extension"] = v.Extension
		m["whois_server"] = v.WhoisServer
		m["created_date"] = v.CreatedDate
		m["updated_date"] = v.UpdatedDate
		m["expiration_date"] = v.ExpirationDate
		m["status"] = v.Status
		m["dnssec"] = v.DNSSEC
	case *file.File:
		m["url"] = urlkey.Key(v.URL)
		m["name"] = v.Name
		m["type"] = v.Type
		m["size"] = v.Size
	case *dns.FQDN:
		m["name"] = v.Name
	case *financial.FundsTransfer:
		m["unique_id"] = v.ID
		m["amount"] = v.Amount
		m["reference_number"] = v.ReferenceNumber
		m["currency"] = v.Currency
		m["method"] = v.Method
		m["exchange_date"] = v.ExchangeDate
		m["exchange_rate"] = v.ExchangeRate
	case *contact.GeoLocation:
		m["unique_id"] = v.Key()
		m["latitude"] = v.Latitude
		m["longitude"] = v.Longitude
		m["altitude"] = v.Altitude
		m["uncertainty"] = v.Uncertainty
	case *general.Identifier:
		m["unique_id"] = v.UniqueID
		m["id"] = v.ID
		m["type"] = v.Type
		m["created_date"] = v.CreatedDate
		m["updated_date"] = v.UpdatedDate
		m["expiration_date"] = v.ExpirationDate
		m["status"] = v.Status
	case *oamnet.IPAddress:
		m["address"] = v.Address.String()
		m["type"] = v.Type
		// a key that sorts as the address, for range searches
		m["ip_key"] = iprange.Hex(iprange.Key(v.Address))
	case *oamreg.IPNetRecord:
		m["raw"] = v.Raw
		m["cidr"] = v.CIDR.String()
		m["handle"] = v.Handle
		m["start_address"] = v.StartAddress.String()
		m["end_address"] = v.EndAddress.String()
		m["type"] = v.Type
		m["name"] = v.Name
		m["method"] = v.Method
		m["country"] = v.Country
		m["parent_handle"] = v.ParentHandle
		m["whois_server"] = v.WhoisServer
		m["created_date"] = v.CreatedDate
		m["updated_date"] = v.UpdatedDate
		m["status"] = v.Status
	case *contact.StreetAddress:
		m["address"] = v.Address
		m["building"] = v.Building
		m["building_number"] = v.BuildingNumber
		m["street_name"] = v.StreetName
		m["unit"] = v.Unit
		m["po_box"] = v.POBox
		m["city"] = v.City
		m["locality"] = v.Locality
		m["province"] = v.Province
		m["country"] = v.Country
		m["postal_code"] = v.PostalCode
	case *oamnet.Netblock:
		m["cidr"] = v.CIDR.String()
		m["type"] = v.Type
		first, last := iprange.Range(v.CIDR)
		m["first_key"], m["last_key"] = iprange.Hex(first), iprange.Hex(last)
	case *org.Organization:
		m["unique_id"] = v.ID
		m["name"] = v.Name
		m["legal_name"] = v.LegalName
		m["founding_date"] = v.FoundingDate
		m["jurisdiction"] = v.Jurisdiction
		m["registration_id"] = v.RegistrationID
		m["industry"] = v.Industry
		m["target_markets"] = v.TargetMarkets
		m["active"] = v.Active
		m["non_profit"] = v.NonProfit
		m["headcount"] = int64(v.Headcount)
	case *people.Person:
		m["unique_id"] = v.ID
		m["full_name"] = v.FullName
		m["given_name"] = v.GivenName
		m["middle_name"] = v.MiddleName
		m["family_name"] = v.FamilyName
		m["birth_date"] = v.BirthDate
		m["gender"] = v.Gender
	case *contact.Phone:
		m["type"] = v.Type
		m["raw"] = v.Raw
		m["e164"] = v.E164
		m["country"] = v.Country
		m["country_code"] = int64(v.CountryCode)
		m["extension"] = v.Extension
	case *platform.Product:
		m["unique_id"] = v.ID
		m["name"] = v.Name
		m["type"] = v.Type
		m["category"] = v.Category
		m["description"] = v.Description
		m["country_of_origin"] = v.CountryOfOrigin
	case *platform.ProductRelease:
		m["name"] = v.Name
		m["release_date"] = v.ReleaseDate
	case *platform.Service:
		m["unique_id"] = v.ID
		m["type"] = v.Type
		m["output"] = v.Output
		m["output_length"] = int64(v.OutputLen)
		m["attributes"] = ""
		if v.Attributes != nil {
			attrs, err := json.Marshal(v.Attributes)
			if err != nil {
				return nil, err
			}
			m["attributes"] = string(attrs)
		}
	case *platform.CloudResource:
		m["unique_id"] = v.ID
		m["name"] = v.Name
		m["provider"] = v.Provider
		m["service"] = v.Service
		m["exists"] = v.Exists
		m["public"] = v.Public
	case *oamcert.TLSCertificate:
		m["version"] = v.Version
		m["serial_number"] = v.SerialNumber
		m["subject_common_name"] = v.SubjectCommonName
		m["issuer_common_name"] = v.IssuerCommonName
		m["not_before"] = v.NotBefore
		m["not_after"] = v.NotAfter
		m["key_usage"] = v.KeyUsage
		m["extended_key_usage"] = v.ExtendedKeyUsage
		m["signature_algorithm"] = v.SignatureAlgorithm
		m["public_key_algorithm"] = v.PublicKeyAlgorithm
		m["is_ca"] = v.IsCA
		m["crl_distribution_points"] = v.CRLDistributionPoints
		m["subject_key_id"] = v.SubjectKeyID
		m["authority_key_id"] = v.AuthorityKeyID
		m["public_key_sha256"] = v.PublicKeySHA256
		m["public_key_bits"] = v.PublicKeyBits
	case *url.URL:
		m["url"] = urlkey.Key(v.Raw)
		m["scheme"] = v.Scheme
		m["username"] = v.Username
		m["password"] = v.Password
		m["host"] = v.Host
		m["port"] = int64(v.Port)
		m["path"] = v.Path
		m["options"] = v.Options
		m["fragment"] = v.Fragment
	default:
		return nil, errors.New("asset type not supported")
	}

	return m, nil
}

func defaultContentFilter(asset oam.Asset) (types.ContentFilters, error) {
	filter := make(types.ContentFilters)

	switch v := asset.(type) {
	case *account.Account:
		filter["unique_id"] = v.ID
	case *oamreg.AutnumRecord:
		filter["handle"] = v.Handle
	case *oamnet.AutonomousSystem:
		filter["number"] = v.Number
	case *contact.ContactRecord:
		filter["discovered_at"] = v.DiscoveredAt
	case *oamreg.DomainRecord:
		filter["domain"] = v.Domain
	case *file.File:
		filter["url"] = urlkey.Key(v.URL)
	case *dns.FQDN:
		filter["name"] = v.Name
	case *financial.FundsTransfer:
		filter["unique_id"] = v.ID
	case *contact.GeoLocation:
		filter["unique_id"] = v.Key()
	case *general.Identifier:
		filter["unique_id"] = v.UniqueID
	case *oamnet.IPAddress:
		filter["address"] = v.Address.String()
	case *oamreg.IPNetRecord:
		filter["handle"] = v.Handle
	case *contact.StreetAddress:
		filter["address"] = v.Address
	case *oamnet.Netblock:
		filter["cidr"] = v.CIDR.String()
	case *org.Organization:
		filter["unique_id"] = v.ID
	case *people.Person:
		filter["unique_id"] = v.ID
	case *contact.Phone:
		// a phone is its number, however it was written (Phone.Key)
		if v.E164 != "" {
			filter["e164"] = v.E164
		} else {
			filter["raw"] = v.Raw
		}
	case *platform.Product:
		filter["unique_id"] = v.ID
	case *platform.ProductRelease:
		filter["name"] = v.Name
	case *platform.Service:
		filter["unique_id"] = v.ID
	case *platform.CloudResource:
		filter["unique_id"] = v.ID
	case *oamcert.TLSCertificate:
		// a serial number is unique per issuer only (RFC 5280)
		filter["serial_number"] = v.SerialNumber
		filter["issuer_common_name"] = v.IssuerCommonName
		filter["authority_key_id"] = v.AuthorityKeyID
		filter["subject_key_id"] = v.SubjectKeyID
	case *url.URL:
		filter["url"] = urlkey.Key(v.Raw)
	}
	if len(filter) == 0 {
		return nil, errors.New("asset type not supported")
	}

	return filter, nil
}
