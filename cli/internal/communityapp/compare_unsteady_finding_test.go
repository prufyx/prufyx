// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// A label that two renders of the installed version write differently and that
// a finding is about: every sentence about it is true.
func TestCompareUnsteadyLabelUnderAFinding(t *testing.T) {
	switchCompare(t)
	// relabel writes another version into the label of the object itself (own)
	// or of its volume claim template (claim).
	relabel := func(text, which, version string) string {
		at := strings.Index(text, "labels: {app.kubernetes.io/version")
		if which == "claim" {
			at = strings.LastIndex(text, "labels: {app.kubernetes.io/version")
		}
		return text[:at] + strings.Replace(text[at:], `"1.0.0"`, `"`+version+`"`, 1)
	}
	old, next := claimed("a", "1.0.0", true), claimed("a", "2.0.0", true)
	for _, which := range []string{"claim", "own"} {
		again := relabel(old, which, "1.0.1")
		code, stdout, stderr := compareRun(t, "--old", renderFile(t, "old.yaml", old), "--old-again", renderFile(t, "again.yaml", again),
			"--new", renderFile(t, "new.yaml", next), "--to", "kubernetes=1.34.0", "--rendered-for", "1.34", "--cluster-matches-old")
		t.Log(which + "\n" + stdout + stderr)
		const differs = "at least one also differs between two renders of the installed version; "
		wantText(t, which, stdout, "version labels in 1 object (differing between two renders of the installed version too)")
		wantNoText(t, which, stdout, "no second render of the old version was given", "and add --old-again")
		if which == "own" {
			// The claim label is the same in both old renders: its finding stands.
			wantText(t, which, stdout, differs+"at least one is part of a field a finding under Findings is about; no check judges the others")
			continue
		}
		// The claim label is made anew by each render: no finding stands on it,
		// no line speaks of one, and the report says what it could not compare.
		if code != ExitUnknown {
			t.Errorf("claim: %d", code)
		}
		wantText(t, which, stdout, differs+"no check judges them",
			"fields or objects that two renders of the old version write differently")
		wantNoText(t, which, stdout, "a finding under Findings", "this field may not change")
	}
}
