// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// A name made anew on each render hides no change: the objects of both sides are
// held against each other without it.
func TestCompareRenamedObjectsAreHeldByContent(t *testing.T) {
	switchCompare(t)
	job := func(name, image, chart string) string {
		return "apiVersion: batch/v1\nkind: Job\nmetadata: {name: migrate-" + name + ", namespace: shop, labels: {helm.sh/chart: web-" + chart + "}}\n" +
			"spec:\n  template:\n    metadata: {labels: {job-name: migrate-" + name + "}}\n    spec:\n" +
			"      containers: [{name: migrate, image: \"registry.example/migrate:" + image + "\"}]\n"
	}
	other := func(name, image string) string {
		return strings.ReplaceAll(job(name, image, "1"), "migrate", "seed")
	}
	secret := func(name, data string) string {
		return "apiVersion: v1\nkind: Secret\nmetadata: {name: s-" + name + ", namespace: shop}\nstringData: {p: " + data + "}\n"
	}
	both := func(one, two string) string { return one + "---\n" + two }
	for name, tc := range map[string]struct {
		old, again, next, nextAgain string
		want                        int
	}{
		"a new image": {job("aaaa", "1.0.0", "1"), job("bbbb", "1.0.0", "1"), job("cccc", "2.0.0", "2"), job("dddd", "2.0.0", "2"), ExitUnknown},
		"a new name":  {job("aaaa", "1.0.0", "1"), job("bbbb", "1.0.0", "1"), job("cccc", "1.0.0", "2"), job("dddd", "1.0.0", "2"), ExitOK},
		"two new names": {both(job("aaaa", "1.0.0", "1"), other("eeee", "1.0.0")), both(job("bbbb", "1.0.0", "1"), other("ffff", "1.0.0")),
			both(job("cccc", "1.0.0", "1"), other("gggg", "1.0.0")), both(job("dddd", "1.0.0", "1"), other("hhhh", "1.0.0")), ExitUnknown},
		"one added": {job("aaaa", "1.0.0", "1"), job("bbbb", "1.0.0", "1"),
			both(job("cccc", "1.0.0", "1"), other("gggg", "1.0.0")), both(job("dddd", "1.0.0", "1"), other("hhhh", "1.0.0")), ExitUnknown},
		"one gone": {both(job("aaaa", "1.0.0", "1"), other("eeee", "1.0.0")), both(job("bbbb", "1.0.0", "1"), other("ffff", "1.0.0")),
			job("cccc", "1.0.0", "1"), job("dddd", "1.0.0", "1"), ExitUnknown},
		"a secret": {secret("aaaa", "x"), secret("bbbb", "x"), secret("cccc", "y"), secret("dddd", "y"), ExitUnknown},
	} {
		code, out := countedRun(t, tc.old, tc.again, tc.next, "--new-again", renderFile(t, "new-again.yaml", tc.nextAgain))
		if code != tc.want || (tc.want == ExitUnknown) != strings.Contains(out, "nothing was compared") {
			t.Errorf("%s: %d, want %d\n%s", name, code, tc.want, out)
		}
	}
}
