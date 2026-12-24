// SPDX-License-Identifier: AGPL-3.0-only

package scanreport

import "testing"

// TestStepNotDecidedText pins the wording of the undecided step.
func TestStepNotDecidedText(t *testing.T) {
	t.Parallel()
	got := NewGap("kubernetes", nil, GapStepNotDecided, "1.25", "1.24", "1.25", "why").Detail
	if want := "step 1.24 -> 1.25 (enters 1.25) decided nothing: why"; got != want {
		t.Errorf("detail %q, want %q", got, want)
	}
}
