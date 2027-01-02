// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"encoding/json"
	"errors"

	neo4jdb "github.com/neo4j/neo4j-go-driver/v5/neo4j"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/dns"
	"github.com/owasp-amass/open-asset-model/general"
	"github.com/owasp-amass/open-asset-model/platform"
	"github.com/owasp-amass/open-asset-model/url"
)

func nodeToProperty(node neo4jdb.Node, ptype oam.PropertyType) (oam.Property, error) {
	var err error
	var prop oam.Property

	switch ptype {
	case oam.DNSRecordProperty:
		prop, err = nodeToDNSRecordProperty(node)
	case oam.SimpleProperty:
		prop, err = nodeToSimpleProperty(node)
	case oam.SourceProperty:
		prop, err = nodeToSourceProperty(node)
	case oam.VulnProperty:
		prop, err = nodeToVulnProperty(node)
	case oam.HTTPResponseProperty:
		prop, err = nodeToHTTPResponseProperty(node)
	}
	if err != nil {
		return nil, err
	}
	if prop == nil {
		return nil, errors.New("property type not supported")
	}

	return prop, nil
}

func nodeToDNSRecordProperty(node neo4jdb.Node) (*dns.DNSRecordProperty, error) {
	name, err := neo4jdb.GetProperty[string](node, "property_name")
	if err != nil {
		return nil, err
	}

	num, err := neo4jdb.GetProperty[int64](node, "header_rrtype")
	if err != nil {
		return nil, err
	}
	rrtype := int(num)

	num, err = neo4jdb.GetProperty[int64](node, "header_class")
	if err != nil {
		return nil, err
	}
	class := int(num)

	num, err = neo4jdb.GetProperty[int64](node, "header_ttl")
	if err != nil {
		return nil, err
	}
	ttl := int(num)

	data, err := neo4jdb.GetProperty[string](node, "data")
	if err != nil {
		return nil, err
	}

	return &dns.DNSRecordProperty{
		PropertyName: name,
		Header: dns.RRHeader{
			RRType: rrtype,
			Class:  class,
			TTL:    ttl,
		},
		Data:       data,
		DataSource: optionalString(node, "data_source"),
	}, nil
}

func nodeToSimpleProperty(node neo4jdb.Node) (*general.SimpleProperty, error) {
	name, err := neo4jdb.GetProperty[string](node, "property_name")
	if err != nil {
		return nil, err
	}

	value, err := neo4jdb.GetProperty[string](node, "property_value")
	if err != nil {
		return nil, err
	}

	return &general.SimpleProperty{
		PropertyName:  name,
		PropertyValue: value,
		DataSource:    optionalString(node, "data_source"),
	}, nil
}

// optionalString is a node's string property, or "" when it has none (a tag
// stored before the property was kept).
func optionalString(node neo4jdb.Node, key string) string {
	v, err := neo4jdb.GetProperty[string](node, key)
	if err != nil {
		return ""
	}
	return v
}

func nodeToSourceProperty(node neo4jdb.Node) (*general.SourceProperty, error) {
	name, err := neo4jdb.GetProperty[string](node, "data_source")
	if err != nil {
		return nil, err
	}

	num, err := neo4jdb.GetProperty[int64](node, "confidence")
	if err != nil {
		return nil, err
	}
	conf := int(num)

	return &general.SourceProperty{
		DataSource: name,
		Confidence: conf,
	}, nil
}

func nodeToVulnProperty(node neo4jdb.Node) (*platform.VulnProperty, error) {
	vid, err := neo4jdb.GetProperty[string](node, "vuln_id")
	if err != nil {
		return nil, err
	}

	desc, err := neo4jdb.GetProperty[string](node, "description")
	if err != nil {
		return nil, err
	}

	category, err := neo4jdb.GetProperty[string](node, "category")
	if err != nil {
		return nil, err
	}

	enum, err := neo4jdb.GetProperty[string](node, "enumeration")
	if err != nil {
		return nil, err
	}

	ref, err := neo4jdb.GetProperty[string](node, "reference")
	if err != nil {
		return nil, err
	}

	return &platform.VulnProperty{
		ID:          vid,
		Description: desc,
		ReportedBy:  optionalString(node, "reported_by"),
		Category:    category,
		Enumeration: enum,
		Reference:   ref,
		DataSource:  optionalString(node, "data_source"),
	}, nil
}

// nodeToHTTPResponseProperty reads an HTTP response: its status and its
// headers, kept as JSON (a node property cannot hold a map).
func nodeToHTTPResponseProperty(node neo4jdb.Node) (*url.HTTPResponseProperty, error) {
	status, err := neo4jdb.GetProperty[int64](node, "status_code")
	if err != nil {
		return nil, err
	}

	p := &url.HTTPResponseProperty{StatusCode: int(status), DataSource: optionalString(node, "data_source")}
	if raw, err := neo4jdb.GetProperty[string](node, "headers"); err == nil && raw != "" {
		if err := json.Unmarshal([]byte(raw), &p.Headers); err != nil {
			return nil, err
		}
	}
	return p, nil
}
