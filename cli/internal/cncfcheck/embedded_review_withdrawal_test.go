// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// The tombstone names 42 reviews of the custom-resource family, and the
// embedded pack holds none of them dated at or before the withdrawal.
func TestWithdrawnLineReviewTable(t *testing.T) {
	t.Parallel()
	b, err := load()
	if err != nil {
		t.Fatal(err)
	}
	withdrawnAt, err := constraintengine.ParseUTC(reviewWithdrawnAt)
	if err != nil {
		t.Fatal(err)
	}
	family, ok := lineattest.LookupFamily(lineattest.FamilyCustomResourceVersions)
	if !ok {
		t.Fatal("no family")
	}
	total := 0
	for component, lines := range withdrawnLineReviews {
		if !family.Admits(component) {
			t.Errorf("%s is not in the family", component)
		}
		for _, line := range lines {
			total++
			if !lineattest.ValidLine(line) {
				t.Errorf("%s: line %q", component, line)
			}
			for _, status := range b.attestations.AttestationsFor(component, line, lineattest.FamilyCustomResourceVersions, withdrawnAt) {
				reviewed, err := constraintengine.ParseUTC(status.Attestation.Evidence.ReviewedAt)
				if err != nil || !reviewed.After(withdrawnAt) {
					t.Errorf("%s %s: the embedded pack holds a review of %s", component, line, status.Attestation.Evidence.ReviewedAt)
				}
			}
		}
	}
	if total != 42 {
		t.Fatalf("%d withdrawn line reviews, want 42", total)
	}
}
