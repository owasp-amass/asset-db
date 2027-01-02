// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sqlite3

import (
	"context"
	"testing"
	"time"

	oamurl "github.com/owasp-amass/open-asset-model/url"
	"github.com/stretchr/testify/assert"
)

// An HTTP response is stored on its URL and read back with its headers. The
// same answer seen again is the same tag; other headers are another tag, and
// the earlier one is kept.
func TestHTTPResponseProperty(t *testing.T) {
	db, dir, err := setupTempSQLite()
	assert.NoError(t, err, "Failed to create the sqlite database")
	defer teardownTempSQLite(db, dir)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	u, err := db.CreateAsset(ctx, &oamurl.URL{Raw: "https://www.owasp.org/login", Scheme: "https",
		Host: "www.owasp.org", Path: "/login"})
	assert.NoError(t, err, "Failed to create the URL")

	first := &oamurl.HTTPResponseProperty{StatusCode: 200, Headers: map[string][]string{
		"Set-Cookie": {"session; Secure; HttpOnly"}, "Server": {"nginx"}}}
	tag, err := db.CreateEntityProperty(ctx, u, first)
	assert.NoError(t, err, "Failed to store the HTTP response")

	found, err := db.FindEntityTagById(ctx, tag.ID)
	assert.NoError(t, err, "Failed to read the HTTP response back")
	p, ok := found.Property.(*oamurl.HTTPResponseProperty)
	assert.True(t, ok, "The tag read back is not an *oamurl.HTTPResponseProperty")
	assert.Equal(t, first.StatusCode, p.StatusCode, "The status read back differs")
	assert.Equal(t, first.Headers, p.Headers, "The headers read back differ")

	again, err := db.CreateEntityProperty(ctx, u, first)
	assert.NoError(t, err, "Failed to store the same HTTP response again")
	assert.Equal(t, tag.ID, again.ID, "The same answer made a second tag")

	second := &oamurl.HTTPResponseProperty{StatusCode: 200, Headers: map[string][]string{"Server": {"nginx/1.25"}}}
	other, err := db.CreateEntityProperty(ctx, u, second)
	assert.NoError(t, err, "Failed to store another HTTP response")
	assert.NotEqual(t, tag.ID, other.ID, "Other headers did not make another tag")

	tags, err := db.FindEntityTags(ctx, u, time.Time{}, "http_response")
	assert.NoError(t, err, "Failed to find the URL's HTTP responses")
	assert.Len(t, tags, 2, "The URL should hold both answers")
	for _, tg := range tags {
		if tg.ID == other.ID {
			assert.Equal(t, second.Headers, tg.Property.(*oamurl.HTTPResponseProperty).Headers,
				"The second answer's headers differ")
		}
	}
}
