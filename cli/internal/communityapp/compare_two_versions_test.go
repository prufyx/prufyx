// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// Two workloads of one component on two versions, and one repository declared
// for two components: each is said as it is.

func TestCompareTwoVersionsOfOneComponent(t *testing.T) {
	switchCompare(t)
	flag := thanosRemovedFlag
	two := func(first, second string) string {
		return receive("receive", upstream(first), flag) + "---\n" + receive("other", upstream(second), flag)
	}
	const separate = "compare the objects of each version in a run of their own"
	old, next := two("0.40.0", "0.41.0"), two("0.42.4", "0.42.4")

	code, text, _, stdout := ownRun(t, old, next)
	if code != ExitUnknown {
		t.Fatalf("no flags: %d\n%s", code, stdout)
	}
	wantText(t, "no flags", text, "the old render names two or more versions of thanos (0.40.0, 0.41.0)", separate)
	wantNoText(t, "no flags", text, "add --from thanos")

	code, stdout, stderr := compareRun(t, stepArgs(t, old, next, "--from", "thanos=0.39.0")...)
	if code != ExitUsage || stdout != "" {
		t.Fatalf("neither: %d %q\n%s", code, stderr, stdout)
	}
	wantText(t, "neither", stderr, "which names thanos 0.40.0 and 0.41.0; one run takes one version of thanos: "+separate)
	wantNoText(t, "neither", stderr, "give the version the tag names")

	code, text, _, stdout = ownRun(t, old, next, "--from", "thanos=0.41.0")
	if code != ExitBlocked {
		t.Fatalf("one of the two: %d\n%s", code, stdout)
	}
	wantText(t, "one of the two", text, "demo/receive, container thanos: ", separate)
	wantNoText(t, "one of the two", text, "give --from thanos")
}

func TestCompareRepositoryDeclaredTwice(t *testing.T) {
	switchCompare(t)
	old, next := receive("receive", own("0.41.0")), receive("receive", own("0.42.4"))
	code, stdout, stderr := compareRun(t, stepArgs(t, old, next, append([]string{"--project-image", "cortex=" + ownRepository}, tie...)...)...)
	if code != ExitUsage || stdout != "" || strings.Contains(stderr, "version") {
		t.Fatalf("%d %q\n%s", code, stderr, stdout)
	}
	wantText(t, "twice", stderr, "--project-image declares one repository for two components, cortex and thanos: declare it once, for the component whose images it holds")
}
