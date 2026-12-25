// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

const wordsWorkload = `apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: shop}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
      - name: web
        image: registry.example/web:1.0.0
        WORDS
`

const wordsCustom = `apiVersion: example.com/v1
kind: Widget
metadata: {name: w, namespace: shop}
spec:
  entries:
  - {level: 1, flags: [OLD]}
`

// The values of a changed field keep the two refusals of the first line: no
// word after "--" is written, and no dashed word that may be the value of the
// flag before it.
func TestCompareWritesNoWordThatMayBeAValue(t *testing.T) {
	switchCompare(t)
	workload := func(words string) string { return strings.Replace(wordsWorkload, "WORDS", words, 1) }
	custom := func(flags string) string { return strings.Replace(wordsCustom, "OLD", flags, 1) }
	for name, sides := range map[string][2]string{
		"after the end of the flags": {workload(`args: ["--verbose"]`), workload(`args: ["--verbose", "--", "-zebrafish"]`)},
		"a dashed value":             {workload(`args: ["--user"]`), workload(`args: ["--user", "-zebrafish"]`)},
		"a changed dashed value":     {workload(`args: ["--user", "-walrus"]`), workload(`args: ["--user", "-zebrafish"]`)},
		"the flag in the command": {workload("command: [tool, --user]\n        args: [\"-walrus\"]"),
			workload("command: [tool, --user]\n        args: [\"-zebrafish\"]")},
		"the end of the flags in the command": {workload("command: [tool, --]\n        args: [\"-walrus\"]"),
			workload("command: [tool, --]\n        args: [\"-zebrafish\"]")},
		"in a whole entry": {custom(`"--a=1"`), strings.Replace(custom(`"--a=1"`), "entries:\n", "entries:\n  - {level: 2, flags: [\"--user\", \"-zebrafish\"]}\n", 1)},
	} {
		_, stdout, code := opening(t, sides[0], sides[1])
		if code != ExitUnknown || strings.Contains(stdout, "zebrafish") || strings.Contains(stdout, "walrus") {
			t.Errorf("%s: %d\n%s", name, code, stdout)
		}
	}
	// Nor is the value a flag holds: no value of args is written.
	_, stdout, _ := opening(t, workload(`args: ["--level=low"]`), workload(`args: ["--level=high"]`))
	if !strings.Contains(stdout, "args changed") || strings.Contains(stdout, "--level=high") {
		t.Errorf("joined:\n%s", stdout)
	}
}
