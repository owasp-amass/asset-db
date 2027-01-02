// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package triples

import (
	"context"
	"fmt"
	"time"

	"github.com/caffix/stringset"
	"github.com/owasp-amass/asset-db/repository"
	dbt "github.com/owasp-amass/asset-db/types"
)

func entityPropsMatch(db repository.Repository, ent *dbt.Entity, propstrs []*Property) ([]*Prop, bool) {
	var names []string
	for _, p := range propstrs {
		if p.Name != "*" && p.Regexp == nil {
			names = append(names, p.Name)
		}
	}

	var since time.Time
	for _, p := range propstrs {
		if p.Since.IsZero() {
			continue // skip properties without a since value
		}
		if since.IsZero() || p.Since.Before(since) {
			since = p.Since // find the earliest since value
		}
	}

	tags, err := db.FindEntityTags(context.Background(), ent, since, names...)
	if err != nil || len(tags) == 0 {
		// return an empty slice if no tags are found or an error occurs
		return []*Prop{}, len(propstrs) == 0
	}

	set := stringset.New()
	defer set.Close()

	for _, p := range propstrs {
		pkey := fmt.Sprintf("%s:%s", string(p.Type), p.Name)
		set.Insert(pkey)
	}

	matchedProps := []*Prop{}
	for _, t := range tags {
		if t == nil || t.Property.Name() == "" || t.Property.Value() == "" {
			continue // skip invalid properties
		}

		passed := true
		for _, s := range propstrs {
			if s.Type == t.Property.PropertyType() &&
				(s.Name == "*" || valueMatch(t.Property.Name(), s.Name, s.Regexp)) {
				if !s.Since.IsZero() && t.LastSeen.Before(s.Since) {
					passed = false // property does not match the since value
					break
				}
				if !allAttrsMatch(t.Property, s.Attributes) {
					passed = false // property does not match the attributes
					break
				}
			}
		}

		if passed {
			matchedProps = append(matchedProps, &Prop{
				ID:        t.ID,
				Type:      t.Property.PropertyType(),
				CreatedAt: t.CreatedAt.Format(time.DateOnly),
				LastSeen:  t.LastSeen.Format(time.DateOnly),
				Property:  t.Property,
			})
		}
	}

	return matchedProps, len(matchedProps) >= set.Len()
}

func edgePropsMatch(db repository.Repository, edge *dbt.Edge, propstrs []*Property) ([]*Prop, bool) {
	var names []string
	for _, p := range propstrs {
		if p.Name != "*" && p.Regexp == nil {
			names = append(names, p.Name)
		}
	}

	var since time.Time
	for _, p := range propstrs {
		if p.Since.IsZero() {
			continue // skip properties without a since value
		}
		if since.IsZero() || p.Since.Before(since) {
			since = p.Since // find the earliest since value
		}
	}

	tags, err := db.FindEdgeTags(context.Background(), edge, since, names...)
	if err != nil || len(tags) == 0 {
		// indicate failure if no tags are found or an error occurs
		return []*Prop{}, len(propstrs) == 0
	}

	set := stringset.New()
	defer set.Close()

	for _, p := range propstrs {
		pkey := fmt.Sprintf("%s:%s", string(p.Type), p.Name)
		set.Insert(pkey)
	}

	matchedProps := []*Prop{}
	for _, t := range tags {
		if t == nil || t.Property.Name() == "" || t.Property.Value() == "" {
			continue // skip invalid properties
		}

		passed := true
		for _, s := range propstrs {
			if s.Type == t.Property.PropertyType() &&
				(s.Name == "*" || valueMatch(t.Property.Name(), s.Name, s.Regexp)) {
				if !s.Since.IsZero() && t.LastSeen.Before(s.Since) {
					passed = false // property does not match the since value
					break
				}
				if !allAttrsMatch(t.Property, s.Attributes) {
					passed = false // property does not match the attributes
					break
				}
			}
		}

		if passed {
			matchedProps = append(matchedProps, &Prop{
				ID:        t.ID,
				Type:      t.Property.PropertyType(),
				CreatedAt: t.CreatedAt.Format(time.DateOnly),
				LastSeen:  t.LastSeen.Format(time.DateOnly),
				Property:  t.Property,
			})
		}
	}

	return matchedProps, len(matchedProps) >= set.Len()
}
