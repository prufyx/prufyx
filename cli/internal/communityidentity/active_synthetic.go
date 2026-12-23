// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package communityidentity

import "sync/atomic"

var override atomic.Pointer[List]

func active() List {
	if l := override.Load(); l != nil {
		return *l
	}
	return shipped
}

// Use replaces the active list until the returned function runs. It exists
// only in test builds that carry the synthetic-knowledge tag, for tests that
// need a non-empty list (the shipped file holds no row).
func Use(l List) (restore func()) {
	previous := override.Swap(&l)
	return func() { override.Store(previous) }
}
