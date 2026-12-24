// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// A checksum made from a random value differs between two renders of the same
// version: the report must not lay it on the new version.
func TestCompareChecksumThatDiffersOnItsOwn(t *testing.T) {
	switchCompare(t)
	const (
		own     = "at least one also differs between two renders of the installed version; no check judges them"
		ownOf2  = "at least one in each of them also differs between two renders of the installed version; no check judges them"
		oneOf2  = "in 1 of them at least one also differs between two renders of the installed version, in the others the two sides write them differently; no check judges them"
		plain   = "the two sides write them differently; no check judges them"
		hint    = "(a checksum can change on every render: rendering the installed version twice and passing --old-again shows that)"
		marked  = " (differing between two renders of the installed version too)"
		oneMark = " (in 1 of them differing between two renders of the installed version too)"
	)
	noted := func(name, sum, other string) string {
		return object3("ConfigMap", name, "  namespace: shop\n  annotations:\n    checksum/config: \""+sum+
			"\"\n    checksum/other: \""+other+"\"\ndata: {k: v}\n")
	}
	chart := func(version string) string {
		return object3("ConfigMap", "l", "  namespace: shop\n  labels:\n    helm.sh/chart: \""+version+"\"\ndata: {k: v}\n")
	}
	for name, tc := range map[string]struct {
		old, again, next, what, how string
	}{
		"random": {noted("a", "sum-one", "s"), noted("a", "sum-two", "s"), noted("a", "sum-three", "s"), "checksum annotations in 1 object" + marked, own},
		// Only one of the two entries of the object differs on its own.
		"one of two entries": {noted("a", "sum-one", "sum-x"), noted("a", "sum-two", "sum-x"), noted("a", "sum-three", "sum-y"), "checksum annotations in 1 object" + marked, own},
		"two of two": {noted("a", "sum-one", "s") + noted("b", "sum-one", "s"), noted("a", "sum-two", "s") + noted("b", "sum-two", "s"),
			noted("a", "sum-three", "s") + noted("b", "sum-three", "s"), "checksum annotations in 2 objects" + marked, ownOf2},
		"steady":    {noted("a", "sum-one", "s"), noted("a", "sum-one", "s"), noted("a", "sum-three", "s"), "checksum annotations in 1 object", plain},
		"not given": {noted("a", "sum-one", "s"), "", noted("a", "sum-three", "s"), "checksum annotations in 1 object", plain + " " + hint},
		// The entry that differs on its own is not the one that differs here.
		"other entry": {noted("a", "sum-one", "sum-x"), noted("a", "sum-one", "sum-y"), noted("a", "sum-three", "sum-x"), "checksum annotations in 1 object", plain},
		"one of two": {noted("a", "sum-one", "s") + noted("b", "sum-one", "s"), noted("a", "sum-two", "s") + noted("b", "sum-one", "s"),
			noted("a", "sum-three", "s") + noted("b", "sum-three", "s"), "checksum annotations in 2 objects" + oneMark, oneOf2},
		"label":        {chart("v1"), chart("v1"), chart("v2"), "chart labels in 1 object", plain},
		"random label": {chart("v1"), chart("v9"), chart("v2"), "chart labels in 1 object" + marked, own},
	} {
		args := []string{"--old", renderFile(t, "old.yaml", compareDeployment+tc.old), "--new", renderFile(t, "new.yaml", webImage("2.0.0")+tc.next),
			"--to", "kubernetes=1.34.0", "--rendered-for", "1.34", "--renders-include-crds"}
		if tc.again != "" {
			args = append(args, "--old-again", renderFile(t, "again.yaml", compareDeployment+tc.again))
		}
		_, stdout, stderr := compareRun(t, args...)
		first, _, _ := strings.Cut(stdout, "\n")
		if !strings.HasSuffix(first, "; "+tc.what+".") {
			t.Errorf("%s: %q %s", name, first, stderr)
		}
		_, after, found := strings.Cut(stdout, "\n- "+tc.what+"\n")
		next, _, _ := strings.Cut(after, "\n")
		if !found || !strings.HasSuffix(next, "next: "+tc.how) {
			t.Errorf("%s: %q\n%s", name, next, stdout)
		}
		for _, never := range []string{"follow the new version", "sum-"} {
			if strings.Contains(stdout, never) {
				t.Errorf("%s holds %q:\n%s", name, never, stdout)
			}
		}
	}
}
