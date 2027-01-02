//go:build integration

// Copyright © by Jeff Foley 2017-2027. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package neo4j

import (
	"context"
	"testing"
	"time"

	"github.com/owasp-amass/asset-db/internal/fieldtest"
)

func TestEveryFieldIsReadBack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	fieldtest.EveryFieldIsReadBack(t, ctx, store)
}
