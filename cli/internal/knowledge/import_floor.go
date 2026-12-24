// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"fmt"
)

// stateNotBelow reports nil when every role of got is at least as new as the
// same role of floor: a higher version, or the same version with the same
// content. An older role, or the same version with other content, is a
// rollback. It is how a package that replaces the mark of another import is
// held to the trust that import (or the store) already holds.
func stateNotBelow(floor, got trustState) error {
	want := map[string]RoleReceipt{"root": floor.Root, "timestamp": floor.Timestamp, "snapshot": floor.Snapshot, "targets": floor.Targets}
	for role, g := range map[string]RoleReceipt{"root": got.Root, "timestamp": got.Timestamp, "snapshot": got.Snapshot, "targets": got.Targets} {
		w := want[role]
		if g.Version < w.Version || g.Version == w.Version && g.Digest != w.Digest {
			return fmt.Errorf("%s role is below the stored trust: %w", role, ErrRollback)
		}
	}
	return nil
}

// replaceMark puts the mark of this import in the place of the mark of
// another one in a single step (write to a temporary file, rename over). The
// old mark is never removed first, so no stop can leave the store without a
// mark that holds the accepted state.
func replaceMark(store *storeFS, p *importPending) error {
	raw, err := marshalCanonical(*p)
	if err != nil {
		return err
	}
	// The old mark may be larger than the new one; 4096 is what every read of
	// a mark accepts.
	return store.writeReplacing("import-pending.json", raw, false, 4096)
}
