// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

const nothingCustom = `apiVersion: example.io/v1
kind: Widget
metadata: {name: one, namespace: shop}
spec: {size: 1}
---
apiVersion: example.io/v1
kind: Widget
metadata: {name: two, namespace: shop}
spec: {size: 1}
`

const nothingPolicy = `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: web, namespace: shop}
spec: {podSelector: {}}
`

const nothingConfig = `apiVersion: v1
kind: ConfigMap
metadata: {name: web, namespace: shop}
data: {level: info}
`

const nothingSecret = `apiVersion: v1
kind: Secret
metadata: {name: s, namespace: shop}
stringData: {p: a}
`

const nothingDefinition = `apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: widgets.example.io}
spec:
  group: example.io
  names: {kind: Widget, plural: widgets}
  scope: Namespaced
  versions:
  - {name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object}}}
`

// A run that compared nothing is not lowered by --fail-on blocked, and says why.
func TestCompareNothingComparedFailsUnderBlocked(t *testing.T) {
	switchCompare(t)
	changed := strings.ReplaceAll(nothingCustom, "size: 1", "size: 2")
	// The items of an object that is no List are not read.
	unread := nothingCustom + "---\napiVersion: example.io/v1\nkind: Widgets\nmetadata: {name: many, namespace: shop}\nitems: []\n"
	renamed := strings.ReplaceAll(compareDeployment, "name: web", "name: other")
	plain := []string{"--to", "kubernetes=1.34.0", "--plain-files"}
	for name, tc := range map[string]struct {
		old, next string
		args      []string
	}{
		"custom resources only": {nothingCustom, changed, compareDeclared},
		// What did not change was not compared for the change that there is.
		"beside an unchanged config map": {nothingCustom + "---\n" + nothingConfig, changed + "---\n" + nothingConfig, compareDeclared},
		"beside an unchanged workload":   {nothingCustom + "---\n" + compareDeployment, changed + "---\n" + compareDeployment, compareDeclared},
		"beside an unchanged definition": {nothingDefinition + "---\n" + nothingCustom, nothingDefinition + "---\n" + changed, plain},
		"a new object beside them":       {nothingConfig, nothingConfig + "---\n" + nothingPolicy, compareDeclared},
		"a secret's data alone":          {nothingSecret, strings.ReplaceAll(nothingSecret, "p: a", "p: b"), compareDeclared},
		"a secret's data and labels": {nothingSecret,
			strings.ReplaceAll(strings.ReplaceAll(nothingSecret, "p: a", "p: b"), "name: s,", "name: s, labels: {tier: web},"), compareDeclared},
		"beside a secret's data":     {nothingCustom + "---\n" + nothingSecret, changed + "---\n" + strings.ReplaceAll(nothingSecret, "p: a", "p: b"), compareDeclared},
		"beside an unchanged secret": {nothingCustom + "---\n" + nothingSecret, changed + "---\n" + nothingSecret, compareDeclared},
		"custom, declared nothing":   {nothingCustom, changed, []string{"--to", "kubernetes=1.34.0"}},
		"custom, plain files":        {nothingCustom, changed, plain},
		"custom, unused image":       {nothingCustom, changed, append([]string{"--project-image", "thanos=registry.example/thanos"}, compareDeclared...)},
		"documents not read":         {unread, unread + "# new\n", compareDeclared},
		"built-in on one side only":  {nothingCustom + "---\n" + compareDeployment, changed, compareDeclared},
		"no object on both sides":    {compareDeployment, renamed, compareDeclared},
		"kind the tables lack":       {nothingPolicy, strings.ReplaceAll(nothingPolicy, "{}", "{matchLabels: {app: web}}"), compareDeclared},
		"a new definition alone":     {nothingCustom, nothingCustom + "---\n" + nothingDefinition, plain},
		"definition then resource":   {nothingDefinition, nothingCustom, plain},
		"rendered for another":       {compareDeployment, compareChanged(), []string{"--to", "kubernetes=1.34.0", "--rendered-for", "1.33"}},
	} {
		old, next := renderFile(t, "old.yaml", tc.old), renderFile(t, "new.yaml", tc.next)
		args := append([]string{"--old", old, "--new", next}, tc.args...)
		if !strings.Contains(strings.Join(tc.args, " "), "--plain-files") {
			args = append(args, "--old-again", renderFile(t, "again.yaml", tc.old))
		}
		for _, format := range []string{"human", "markdown", "json"} {
			for _, policy := range []string{"blocked", "unknown"} {
				code, stdout, stderr := compareRun(t, append(args, "--fail-on", policy, "--format", format)...)
				if code != ExitUnknown || !strings.Contains(stdout, "nothing was compared") || !strings.Contains(stderr, "nothing was compared") || strings.Contains(stderr, "reported as exit 0") {
					t.Errorf("%s, %s, %s: %d %q\n%s", name, format, policy, code, stderr, stdout)
				}
			}
		}
		if code, _, stderr := compareRun(t, append(args, "--fail-on", "none")...); code != ExitOK || !strings.Contains(stderr, "this is not a PASS") {
			t.Errorf("%s, none: %d %q", name, code, stderr)
		}
	}
	empty, full := renderFile(t, "empty.yaml", ""), renderFile(t, "full.yaml", compareDeployment)
	for _, sides := range [][]string{{empty, full}, {full, empty}, {empty, empty}} {
		if code, _, _ := compareRun(t, "--old", sides[0], "--new", sides[1], "--to", "kubernetes=1.34.0", "--fail-on", "blocked"); code != ExitUsage {
			t.Errorf("an empty side: %d", code)
		}
	}
}

// A run that compared something keeps its exit.
func TestCompareSomethingComparedKeepsItsExit(t *testing.T) {
	switchCompare(t)
	for name, tc := range map[string]struct{ old, next string }{
		"one config map beside custom resources": {nothingCustom + "---\n" + nothingConfig, nothingCustom + "---\n" + strings.ReplaceAll(nothingConfig, "info", "debug")},
		"a workload":                             {compareDeployment, compareChanged()},
		"custom resources, nothing differs":      {nothingCustom, nothingCustom + "# new\n"},
		"kind the tables lack, nothing differs":  {nothingPolicy, nothingPolicy + "# new\n"},
	} {
		code, stdout, stderr := compareRun(t, "--old", renderFile(t, "old.yaml", tc.old), "--new", renderFile(t, "new.yaml", tc.next),
			"--to", "kubernetes=1.34.0", "--fail-on", "blocked")
		if code != ExitOK || strings.Contains(stdout, "nothing was compared") || strings.Contains(stderr, "nothing was compared") {
			t.Errorf("%s: %d %q\n%s", name, code, stderr, stdout)
		}
	}
}
