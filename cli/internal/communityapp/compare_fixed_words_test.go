// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// Where something changes and the fields that may not change were not checked
// for it, every output says so.
func TestCompareSaysFixedFieldsNotChecked(t *testing.T) {
	switchCompare(t)
	const words = "fixed fields not checked"
	set := func(service string) string {
		return "apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: db, namespace: shop}\nspec:\n  serviceName: " + service + "\n" +
			"  selector: {matchLabels: {app: db}}\n  template:\n    metadata: {labels: {app: db}}\n    spec:\n" +
			"      containers: [{name: db, image: \"registry.example/db:1.0.0\"}]\n"
	}
	custom := func(size string) string {
		return "apiVersion: example.io/v1\nkind: Widget\nmetadata: {name: one, namespace: shop}\nspec: {size: " + size + "}\n"
	}
	run := func(old, next string, more ...string) (int, string, string) {
		args := []string{"--old", renderFile(t, "old.yaml", old), "--new", renderFile(t, "new.yaml", next), "--fail-on", "blocked"}
		return compareRun(t, append(args, more...)...)
	}
	declared := func(old string) []string {
		return append([]string{"--old-again", renderFile(t, "again.yaml", old)}, compareDeclared...)
	}
	for name, tc := range map[string]struct {
		old, next string
		more      []string
	}{
		"no target":            {set("one"), set("two"), []string{"--kubernetes-not-stated"}},
		"no second old render": {set("one"), set("two"), compareDeclared},
		"a custom resource":    {custom("1"), custom("2"), declared(custom("1"))},
		"plain files":          {set("one"), set("two"), []string{"--plain-files", "--kubernetes-not-stated"}},
	} {
		for _, format := range []string{"human", "markdown", "json"} {
			_, stdout, stderr := run(tc.old, tc.next, append(tc.more, "--format", format)...)
			if !strings.Contains(stdout, words) || !strings.Contains(stderr, "prufyx: "+words) {
				t.Errorf("%s, %s:\n%s\n%s", name, format, stdout, stderr)
			}
		}
	}
	for name, tc := range map[string]struct {
		old, next string
		more      []string
		want      int
	}{
		"checked and blocked": {set("one"), set("two"), declared(set("one")), ExitBlocked},
		"nothing differs":     {set("one"), set("one") + "# new\n", []string{"--kubernetes-not-stated"}, ExitOK},
	} {
		code, stdout, stderr := run(tc.old, tc.next, tc.more...)
		if code != tc.want || strings.Contains(stdout+stderr, words) {
			t.Errorf("%s: %d\n%s\n%s", name, code, stdout, stderr)
		}
	}
}
