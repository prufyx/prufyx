// SPDX-License-Identifier: AGPL-3.0-only

package lineattest

import (
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

// Every family has a row in the closed table.
func TestEveryFamilyIsInTheEndTable(t *testing.T) {
	want := map[string]bool{
		FamilyCustomResourceVersions: true, FamilyChangelogListedEntries: true,
		FamilyChangelogAttestedEntries: false, FamilyKubernetesRemovedServedGVK: false,
	}
	ids := FamilyIDs()
	if len(ids) != len(want) {
		t.Fatalf("families %v: give each a row in the end table", ids)
	}
	for _, id := range ids {
		may, listed := want[id]
		if !listed || constraintengine.MayOmitEnd(constraintengine.LineKind(id)) != may {
			t.Errorf("%s: listed %v, may omit %v", id, listed, constraintengine.MayOmitEnd(constraintengine.LineKind(id)))
		}
	}
}
