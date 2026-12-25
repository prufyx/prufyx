// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"strings"
	"testing"
)

// `db status` does not know the interrupted package. Its advice names the same
// package while it can still pass, and a newer package for the case where it
// has expired or this build cannot read it. Both places that give this advice
// (no trust state yet, and a trust state) use one function.
func TestStatusRecoveryAdviceNamesTheNewerPackage(t *testing.T) {
	for _, withRoot := range []bool{true, false} {
		got := statusRecoveryNextAction(withRoot)
		for _, want := range []string{"retry the exact same signed package", "has expired", "cannot read it", "newer signed package"} {
			if !strings.Contains(got, want) {
				t.Fatalf("withRoot=%t: missing %q in %q", withRoot, want, got)
			}
		}
		if strings.Contains(got, "bootstrap root") != withRoot {
			t.Fatalf("withRoot=%t: bootstrap root named wrongly in %q", withRoot, got)
		}
	}
}
