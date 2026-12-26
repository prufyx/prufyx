// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The planned dependency speaks for its own line of Chart.yaml only: another
// appVersion of the same chart is not compared, and that fails.
func TestAppVersionBesideADependencyStep(t *testing.T) {
	c := twoFolders(t, "umbrella", nil)
	const chart = "charts/logging/Chart.yaml"
	for _, side := range []string{c.before, c.after} {
		raw, err := os.ReadFile(filepath.Join(side, chart))
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(side, chart), string(raw)+"appVersion: \"1.0.0\"\n", 0o600)
	}
	c.edit(t, chart, "version: 5.41.0", "version: 5.42.0")
	if report, note, code := c.compareFolders(t, "blocked"); code != 0 || !strings.Contains(report, "step: chart dependency") {
		t.Fatalf("the step alone: %d\n%s\n%s", code, report, note)
	}
	c.edit(t, chart, "appVersion: \"1.0.0\"", "appVersion: \"2.0.0\"")
	for _, policy := range []string{"unknown", "blocked"} {
		report, note, code := c.compareFolders(t, policy)
		if code != 11 || !strings.Contains(report, "not compared and may change what is deployed: "+chart) {
			t.Errorf("--fail-on %q: %d\n%s\n%s", policy, code, report, note)
		}
	}
}
