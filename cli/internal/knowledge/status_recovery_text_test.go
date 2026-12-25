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
		got := statusRecoveryNextAction(withRoot, false)
		for _, want := range []string{"retry the exact same signed package", "has expired", "cannot read it", "cannot finish the import: import a newer signed package"} {
			if !strings.Contains(got, want) {
				t.Fatalf("withRoot=%t: missing %q in %q", withRoot, want, got)
			}
		}
		if strings.Contains(got, "only a newer") {
			t.Fatalf("withRoot=%t: claims that only a newer package finishes it: %q", withRoot, got)
		}
		if strings.Contains(got, "bootstrap root") != withRoot {
			t.Fatalf("withRoot=%t: bootstrap root named wrongly in %q", withRoot, got)
		}
	}
}

// A first import stopped after its first trust state was accepted (the mark
// holds it, no trust pointer exists yet) refuses a different package. There a
// newer package is no way out: the advice names the removal of the database
// directory, with its price.
func TestStatusRecoveryAdviceForTheKnownLimitNamesTheRemoval(t *testing.T) {
	got := statusRecoveryNextAction(true, true)
	for _, want := range []string{"retry the exact same signed package and bootstrap root", "remove the database directory", "resets its rollback protection"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %q", want, got)
		}
	}
	if strings.Contains(got, "import a newer signed package") {
		t.Fatalf("a newer package is refused in this case: %q", got)
	}
}
