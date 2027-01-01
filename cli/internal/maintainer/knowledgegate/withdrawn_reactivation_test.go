// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract"
)

// A withdrawal is a recorded decision to stop a rule from deciding. A reviewed
// rule set back to active needs an owner approval; a mechanical rule never
// comes back, because re-deriving it only shows what the extractor reads, not
// that the reason for the withdrawal is gone.
func TestWithdrawnReactivationNeedsApproval(t *testing.T) {
	t.Parallel()
	const week = 7 * 24 * time.Hour
	for _, tc := range []struct {
		name  string
		basis string
		// withdrawn: the base holds the rule withdrawn.
		withdrawn bool
		// shift moves the head rule's dates and the gate clock forward.
		shift   time.Duration
		refused bool
		// baseEdit and headEdit switch the basis on one side of the change.
		baseEdit, headEdit func(evidence map[string]any)
	}{
		{name: "control: active mechanical rule renewed", basis: "mechanical", shift: week},
		{name: "control: withdrawn reviewed rule set active", basis: "reviewed", withdrawn: true, refused: true},
		{name: "withdrawn mechanical rule set active", basis: "mechanical", withdrawn: true, refused: true},
		{name: "withdrawn mechanical rule set active with new dates", basis: "mechanical", withdrawn: true, shift: week, refused: true},
		{name: "withdrawn mechanical rule set active as reviewed", basis: "mechanical", withdrawn: true, refused: true, headEdit: asReviewed},
		{name: "withdrawn reviewed rule set active as mechanical", basis: "mechanical", withdrawn: true, refused: true, baseEdit: asReviewed},
		{name: "withdrawn mechanical rule set active as pinned", basis: "mechanical", withdrawn: true, refused: true, headEdit: func(ev map[string]any) {
			asReviewed(ev)
			// A pinned rule's validUntil is fixed by its reviewedAt.
			reviewedAt, _ := ev["reviewedAt"].(string)
			until, _ := constraintengine.PinnedValidUntil(reviewedAt)
			ev["validUntil"], ev["lease"] = until, constraintengine.LeasePinned
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, base, entries := mechanicalTrees(t, nil)
			id := ruleID(entries[0])
			if tc.basis == "reviewed" {
				id = ""
				for _, e := range readPack(t, base, cncfRulesPath).entries {
					ev := evidenceOf(e)
					if b := ev["basis"]; ev["state"] == "active" && ev["lease"] == nil && (b == nil || b == "reviewed") {
						id = ruleID(e)
						break
					}
				}
				if id == "" {
					t.Fatal("no active reviewed rule in the fixture")
				}
			}
			head := copyTree(t, base)
			if tc.withdrawn {
				editPack(t, base, cncfRulesPath, func(p *packDoc) {
					ev := evidenceOf(p.find(t, id))
					ev["state"] = "withdrawn"
					if tc.baseEdit != nil {
						tc.baseEdit(ev)
					}
				})
			}
			if tc.headEdit != nil {
				editPack(t, head, cncfRulesPath, func(p *packDoc) { tc.headEdit(evidenceOf(p.find(t, id))) })
			}
			if tc.shift != 0 {
				editPack(t, head, cncfRulesPath, func(p *packDoc) {
					ev := evidenceOf(p.find(t, id))
					for _, k := range []string{"derivedAt", "reviewedAt", "validUntil"} {
						ev[k] = shiftTime(t, ev[k], tc.shift)
					}
				})
			}
			r := runGate(t, Options{Base: base, Head: head, Source: extract.FixtureReader{Root: servedFixture}, Author: DefaultBotLogin, Now: gateNow.Add(tc.shift)})
			c := change(t, r, id)
			t.Logf("rule %s: result %s, class %s, kinds %v, basis %q, ok %v, proof %q, detail %q", id, r.Result, c.Class, c.Kinds, c.Basis, c.OK, c.Proof, c.Detail)
			t.Logf("changes %d; auto-merge eligible %v, reasons %v; alarm kinds %v; failed checks %v", len(r.Changes), r.AutoMerge.Eligible, r.AutoMerge.Reasons, r.alarmKinds, failedChecks(r))
			if !tc.refused {
				requirePass(t, r)
				if c.Proof != ProofRederived {
					t.Fatalf("proof %q, want %q", c.Proof, ProofRederived)
				}
				return
			}
			if r.Passed() || c.OK {
				t.Fatalf("HOLE: the gate admits withdrawn -> active without an owner approval: result %s, proof %q, auto-merge eligible %v", r.Result, c.Proof, r.AutoMerge.Eligible)
			}
			if r.AutoMerge.Eligible {
				t.Fatal("a refused change is eligible for automatic merging")
			}
			// A mechanical side is refused for that reason alone, not for
			// whatever proof the other admission paths miss.
			if tc.basis == "mechanical" && c.Detail != withdrawnReturnRefusal {
				t.Fatalf("detail %q, want %q", c.Detail, withdrawnReturnRefusal)
			}
		})
	}
}

// asReviewed turns a rule's mechanical evidence into reviewed evidence.
func asReviewed(evidence map[string]any) {
	evidence["basis"] = "reviewed"
	delete(evidence, "extractor")
	delete(evidence, "derivedAt")
}
