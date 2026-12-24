// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package types

import "time"

// NamesUnder is what a store holds under a domain: the domain and the host
// names below it.
type NamesUnder struct {
	// Total counts them, and New those first stored at or after the time
	// asked about.
	Total int64
	New   int64
	// Newest are the ones stored last, the newest first.
	Newest []StoredName
}

// StoredName is a host name, its entity ID and when it was first stored.
type StoredName struct {
	ID       string
	Name     string
	StoredAt time.Time
}
