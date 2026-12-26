// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// A version step beside a changed manifest does not make its answer lighter
// than the one of the same manifest alone.
func TestCheckChangeHoldsFilesBesideAStepAsAlone(t *testing.T) {
	budget := func(api, count string) string {
		return "apiVersion: " + api + "\nkind: PodDisruptionBudget\nmetadata: {name: a}\nspec: {minAvailable: " + count + "}\n"
	}
	// More documents than compare accepts in a side.
	many := func(value string) string {
		var out strings.Builder
		for range 300 {
			out.WriteString("---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata: {key: " + value + "}\n")
		}
		return out.String()
	}
	targets := map[string][]string{
		"undecided": {"--to", "kubernetes=1.34.0"},
		"decided":   {"--to", "kubernetes=1.25.3", "--from", "kubernetes=1.21.14", "--distribution", "official_upstream"},
	}
	for _, one := range []struct {
		name, before, after, report, note string
		// lowered says which policies give 0, alone and so beside a step.
		lowered map[string]bool
	}{
		{"an API version not served", budget("policy/v1beta1", "1"), budget("policy/v1beta1", "2"), "not served by the target, ", "does not serve", nil},
		{"a manifest compare does not accept", many("one"), many("two"), "m/a.yaml", "", map[string]bool{"none": true}},
	} {
		for target, to := range targets {
			// helm that works, and helm that fails: the step is compared or not.
			for helm, script := range map[string]string{"compared": "", "not compared": "#!/bin/sh\nexit 1\n"} {
				t.Run(one.name+", "+target+", step "+helm, func(t *testing.T) {
					alone := twoFolders(t, "flux", nil)
					alone.sides(t, "m/a.yaml", one.before, one.after)
					beside := twoFolders(t, "flux", fluxEdit)
					beside.sides(t, "m/a.yaml", one.before, one.after)
					if script != "" {
						writeFile(t, filepath.Join(beside.dir, "path", "helm"), script, 0o700)
					}
					for _, policy := range []string{"blocked", "unknown", "none"} {
						args := append(append([]string{}, to...), "--fail-on", policy)
						_, _, single := alone.check(t, args...)
						if (single == 0) != one.lowered[policy] {
							t.Fatalf("alone, %s: exit %d", policy, single)
						}
						for _, format := range []string{"text", "markdown", "json"} {
							report, note, code := beside.check(t, append(args, "--format", format)...)
							lighter := single == 10 && code != 10 || single == 11 && code != 10 && code != 11
							// A step that was not compared fails by itself.
							if script == "" && single == 0 && code != 0 {
								t.Errorf("%s, %s: exit %d, alone 0\n%s\n%s", policy, format, code, report, note)
							}
							if lighter || !strings.Contains(report, one.report) || !strings.Contains(report, "m/a.yaml") || !strings.Contains(note, one.note) {
								t.Errorf("%s, %s: exit %d, alone %d\n%s\n%s", policy, format, code, single, report, note)
							}
						}
						if report, _, _ := beside.check(t, append(args, "--redact")...); strings.Contains(report, "m/a.yaml") {
							t.Errorf("redacted:\n%s", report)
						}
					}
				})
			}
		}
	}
	// A served manifest beside the step stays as it was.
	c := twoFolders(t, "flux", fluxEdit)
	c.sides(t, "m/a.yaml", budget("policy/v1", "1"), budget("policy/v1", "2"))
	report, note, code := c.check(t, append(declared(), "--fail-on", "blocked")...)
	if code != 0 || !strings.Contains(report, notChecked+"m/a.yaml") || strings.Contains(report, "not served") || strings.Contains(note, "does not serve") {
		t.Errorf("served: exit %d\n%s\n%s", code, report, note)
	}
}
