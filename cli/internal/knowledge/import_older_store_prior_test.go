// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"errors"
	"path/filepath"
	"testing"
)

// The state the import started from was complete before the import began, so
// no honest stop leaves it unfinished: a directory with that name is never
// accepted as "unfinished", even with the right name, state.json and a pending
// mark.
func TestOlderStoreRefusesAnUnfinishedPriorStateDirectory(t *testing.T) {
	ps := buildPartial(t, "capability", "first", partialShapes[0].keep)
	profile := constraintsProjectsProfile()
	store, err := ensureStoreRoot(ps.f.store)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	selected, err := loadSelection(store)
	if err != nil {
		t.Fatal(err)
	}
	// The directory is accepted as unfinished while it is not the prior state.
	if err := olderStoreIntact(store, selected, profile, profile.admit); err != nil {
		t.Fatalf("an unfinished directory that is not the prior state: %v", err)
	}
	// The same directory, named by the mark as the state the import started from.
	pending, err := loadImportPending(store)
	if err != nil || pending == nil {
		t.Fatalf("pending: %v %v", pending, err)
	}
	pending.PriorTrustStateDigest = "sha256:" + filepath.Base(ps.partial)
	raw, err := marshalCanonical(pending)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.write("import-pending.json", raw, false); err != nil {
		t.Fatal(err)
	}
	if err := olderStoreIntact(store, selected, profile, profile.admit); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("an unfinished directory that is the prior state: %v", err)
	}
}
