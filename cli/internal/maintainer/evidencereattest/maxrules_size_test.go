// SPDX-License-Identifier: AGPL-3.0-only

package evidencereattest

import "testing"

// The cap accounting must hold for a pack of any size, not only the one the
// fixture was first padded to: every rule is either renewed or counted as not
// extended, whatever the pack holds.
func TestAutomatedMaxRulesAccountingFollowsPackSize(t *testing.T) {
	f := newRoleFixture(t)
	_, base := buildWorklistAndPack(t, chainPackPath, baseNow, cycleSpecs(12, baseNow))
	last := 0
	for _, pad := range []int{60, 80, 85} {
		pack := padPackWithPastRules(t, base, pad)
		doc, err := loadPack(pack)
		if err != nil {
			t.Fatal(err)
		}
		c, err := prepareCapped(t, f, pack, 5)
		if err != nil {
			t.Fatalf("pad %d: %v", pad, err)
		}
		if got := c.res.EligibleRuleCount + c.res.NotExtendedRuleCount; got != len(doc.Entries) {
			t.Fatalf("pad %d: %d accounted, pack has %d", pad, got, len(doc.Entries))
		}
		if len(doc.Entries) <= last {
			t.Fatalf("pad %d: the pack did not grow (%d after %d)", pad, len(doc.Entries), last)
		}
		last = len(doc.Entries)
	}
}
