// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	oam "github.com/owasp-amass/open-asset-model"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamplat "github.com/owasp-amass/open-asset-model/platform"
	oamurl "github.com/owasp-amass/open-asset-model/url"
)

func extractOAMProperty(ttype string, content []byte) (oam.Property, error) {
	err := errors.New("failed to extract property from the JSON")

	if len(content) == 0 {
		return nil, err
	}

	var p oam.Property
	switch strings.ToLower(ttype) {
	case strings.ToLower(string(oam.DNSRecordProperty)):
		var dp oamdns.DNSRecordProperty
		if e := json.Unmarshal(content, &dp); e == nil {
			p = &dp
			err = nil
		}
	case strings.ToLower(string(oam.SimpleProperty)):
		var sp oamgen.SimpleProperty
		if e := json.Unmarshal(content, &sp); e == nil {
			p = &sp
			err = nil
		}
	case strings.ToLower(string(oam.SourceProperty)):
		var sp oamgen.SourceProperty
		if e := json.Unmarshal(content, &sp); e == nil {
			p = &sp
			err = nil
		}
	case strings.ToLower(string(oam.HTTPResponseProperty)):
		var hp oamurl.HTTPResponseProperty
		if e := json.Unmarshal(content, &hp); e == nil {
			p = &hp
			err = nil
		}
	case strings.ToLower(string(oam.VulnProperty)):
		var vp oamplat.VulnProperty
		if e := json.Unmarshal(content, &vp); e == nil {
			p = &vp
			err = nil
		}
	default:
		return nil, fmt.Errorf("unknown property type: %s", ttype)
	}

	return p, err
}

// storedValue is the value a tag is stored and found by: a source tag is one
// row per source, its confidence kept in the content, which the latest
// sighting updates.
func storedValue(property oam.Property) string {
	if property.PropertyType() == oam.SourceProperty {
		return ""
	}

	return property.Value()
}

// tagSource is the collector a property names (its "data_source"), which is part
// of a tag's identity: the same name and value from two collectors are two
// tags (migrations 017 and 020). It is "" for a property that names none.
func tagSource(content string) string {
	var p struct {
		DataSource string `json:"data_source"`
	}
	if err := json.Unmarshal([]byte(content), &p); err != nil {
		return ""
	}
	return p.DataSource
}
