// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import "testing"

type holdingKnowledge struct {
	Knowledge
	held     bool
	families []string
}

func (h *holdingKnowledge) HoldsAttestation(component string, families ...string) bool {
	h.families = families
	return h.held
}

// The scan asks the knowledge whether it holds a change-list record, not the
// jump result: knowledge that holds one is never given release pages beside it,
// and knowledge that cannot answer is read as holding one.
func TestChangeListHoldsAsksTheKnowledge(t *testing.T) {
	held := &holdingKnowledge{held: true}
	if !changeListHolds(held, "pkg:github/example/project") {
		t.Fatal("a held change-list record is not seen")
	}
	if len(held.families) != len(changeListFamilies) || held.families[0] != changeListFamilies[0] {
		t.Fatalf("asked for %v, want %v", held.families, changeListFamilies)
	}
	if changeListHolds(&holdingKnowledge{}, "pkg:github/example/project") {
		t.Fatal("knowledge that holds none is read as holding one")
	}
	var silent Knowledge
	if !changeListHolds(silent, "pkg:github/example/project") {
		t.Fatal("knowledge that cannot answer is not read as holding a change list")
	}
}
