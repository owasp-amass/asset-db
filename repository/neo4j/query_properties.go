// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"encoding/json"
	"errors"

	"github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/owasp-amass/open-asset-model/platform"
	"github.com/owasp-amass/open-asset-model/url"
)

func entityTagPropsMap(tag *types.EntityTag) (map[string]interface{}, error) {
	if tag == nil {
		return nil, errors.New("the entity tag is nil")
	}
	if tag.Property == nil {
		return nil, errors.New("the property is nil")
	}

	m := make(map[string]interface{})
	// begin populating the map of parameters
	m["ttype"] = tag.Property.PropertyType()
	m["tag_id"] = tag.ID
	m["created_at"] = timeToNeo4jTime(tag.CreatedAt)
	m["updated_at"] = timeToNeo4jTime(tag.LastSeen)
	m["entity_id"] = tag.Entity.ID

	// Add the properties of the property
	props, err := propertyPropsMap(tag.Property)
	if err != nil {
		return nil, err
	}

	for k, v := range props {
		m[k] = v
	}

	return m, nil
}

func edgeTagPropsMap(tag *types.EdgeTag) (map[string]interface{}, error) {
	if tag == nil {
		return nil, errors.New("the edge tag is nil")
	}
	if tag.Property == nil {
		return nil, errors.New("the property is nil")
	}

	m := make(map[string]interface{})
	// begin populating the map of parameters
	m["ttype"] = tag.Property.PropertyType()
	m["tag_id"] = tag.ID
	m["created_at"] = timeToNeo4jTime(tag.CreatedAt)
	m["updated_at"] = timeToNeo4jTime(tag.LastSeen)
	m["edge_id"] = tag.Edge.ID

	// Add the properties of the property
	props, err := propertyPropsMap(tag.Property)
	if err != nil {
		return nil, err
	}

	for k, v := range props {
		m[k] = v
	}

	return m, nil
}

func propertyPropsMap(prop oam.Property) (map[string]interface{}, error) {
	m := make(map[string]interface{})

	// begin populating the map of parameters
	switch v := prop.(type) {
	case *dns.DNSRecordProperty:
		m["property_name"] = v.PropertyName
		m["header_rrtype"] = v.Header.RRType
		m["header_class"] = v.Header.Class
		m["header_ttl"] = v.Header.TTL
		m["data"] = v.Data
		m["data_source"] = v.DataSource
	case *general.SimpleProperty:
		m["property_name"] = v.PropertyName
		m["property_value"] = v.PropertyValue
		m["data_source"] = v.DataSource
	case *general.SourceProperty:
		m["data_source"] = v.DataSource
		m["confidence"] = v.Confidence
	case *platform.VulnProperty:
		m["vuln_id"] = v.ID
		m["description"] = v.Description
		m["category"] = v.Category
		m["enumeration"] = v.Enumeration
		m["reference"] = v.Reference
		m["reported_by"] = v.ReportedBy
		m["data_source"] = v.DataSource
	case *url.HTTPResponseProperty:
		m["property_name"] = v.Name()
		m["property_value"] = v.Value()
		m["status_code"] = v.StatusCode
		m["data_source"] = v.DataSource
		if len(v.Headers) > 0 {
			headers, err := json.Marshal(v.Headers)
			if err != nil {
				return nil, err
			}
			m["headers"] = string(headers)
		}
	default:
		return nil, errors.New("property type not supported")
	}

	return m, nil
}
