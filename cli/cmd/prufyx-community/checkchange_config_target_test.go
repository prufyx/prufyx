// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strings"
	"testing"
)

// A target from the configuration file holds the changed manifests as --to does.
func TestCheckChangeHoldsManifestsAgainstTheConfiguredTarget(t *testing.T) {
	const configured = "apiVersion: prufyx.io/v1alpha1\nkind: ScanConfig\ntarget: {kubernetes: \"1.34.0\"}\n"
	budget := func(api, count string) string {
		return "apiVersion: " + api + "\nkind: PodDisruptionBudget\nmetadata: {name: a}\nspec: {minAvailable: " + count + "}\n"
	}
	folders := func(edits map[string][2]string, config, api string) change {
		c := twoFolders(t, "flux", edits)
		c.sides(t, "prufyx.yaml", config, config)
		c.sides(t, "m/a.yaml", budget(api, "1"), budget(api, "2"))
		return c
	}
	for name, edits := range map[string]map[string][2]string{"no step": nil, "beside a step": fluxEdit, "beside a step that is not planned": nil} {
		c := folders(edits, configured, "policy/v1beta1")
		if strings.HasSuffix(name, "not planned") {
			c.sides(t, "other/values.yaml", "imageTag: 16\n", "imageTag: 17\n")
		}
		for _, policy := range []string{"blocked", "unknown", "none"} {
			report, note, code := c.check(t, "--config", "prufyx.yaml", "--fail-on", policy)
			if code != 11 || !strings.Contains(report, "not served by the target, m/a.yaml") || !strings.Contains(note, "does not serve") {
				t.Errorf("%s, %s: exit %d\n%s\n%s", name, policy, code, report, note)
			}
		}
	}
	served := folders(nil, configured, "policy/v1")
	if report, note, code := served.check(t, "--config", "prufyx.yaml", "--fail-on", "blocked"); code != 0 || !strings.Contains(report, noStepLine) {
		t.Errorf("served: exit %d\n%s\n%s", code, report, note)
	}
	// A configuration that gives no declarations is no pass, and --to still holds.
	const unread = "the configuration file cannot be read from the base commit"
	for name, config := range map[string]string{"missing": "no-such-file.yaml", "outside": "../prufyx.yaml", "broken": "m/a.yaml"} {
		c := folders(nil, configured, "policy/v1")
		for policy, want := range map[string]int{"blocked": 11, "unknown": 11, "none": 0} {
			report, note, code := c.check(t, "--config", config, "--fail-on", policy)
			if code != want || !strings.Contains(report, unread) || strings.Contains(report, noStepLine) {
				t.Errorf("%s, %s: exit %d\n%s\n%s", name, policy, code, report, note)
			}
		}
		gone := folders(nil, configured, "policy/v1beta1")
		report, note, code := gone.check(t, "--config", config, "--to", "kubernetes=1.34.0", "--fail-on", "none")
		if code != 11 || !strings.Contains(report, "not served by the target, m/a.yaml") {
			t.Errorf("%s with --to: exit %d\n%s\n%s", name, code, report, note)
		}
	}
}
