// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import "context"

// relaxedKey marks the context of a graph write: an asset, a relation or a
// property, which an enumeration finds again if it is lost.
type relaxedKey struct{}

// relaxed marks ctx's writes as graph writes.
func relaxed(ctx context.Context) context.Context {
	return context.WithValue(ctx, relaxedKey{}, true)
}

// relaxedBatch reports whether every job of a batch is a graph write. Such a
// batch commits without waiting for its WAL to reach disk (synchronous_commit
// off): a database crash can lose its last fraction of a second, never
// corrupt it, and the next enumeration finds what was lost. The journal,
// leases, work queue and run records keep the server's setting.
func relaxedBatch(items []job) bool {
	for _, item := range items {
		if v, _ := item.GetCtx().Value(relaxedKey{}).(bool); !v {
			return false
		}
	}
	return len(items) > 0
}

// relaxedCommitText is the statement a relaxed batch's transaction begins with.
const relaxedCommitText = "SET LOCAL synchronous_commit TO OFF"
