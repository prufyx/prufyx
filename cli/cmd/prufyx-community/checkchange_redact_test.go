// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strings"
	"testing"
)

// Under --redact the name of a ConfigMap the values come from, and the folder
// of its release, are in no report, note or job summary.
func TestCheckChangeRedactNamesNoConfigMap(t *testing.T) {
	const release = "apps/podinfo/release.yaml"
	const name, folder = "zz-private-values", "apps/podinfo"
	c := twoFolders(t, "flux", fluxEdit)
	c.both(t, release, "  values:\n", "  valuesFrom:\n    - kind: ConfigMap\n      name: "+name+"\n  values:\n")
	repo, base, head := c.commitFolders(t)

	// Without --redact both are named, so the case is the one that names them.
	report, note, _ := c.check(t, declared()...)
	for _, text := range []string{report, note} {
		if !strings.Contains(text, name) || !strings.Contains(text, folder) {
			t.Fatalf("not the case of the named ConfigMap:\n%s\n%s", report, note)
		}
	}

	private := func(t *testing.T, where, text string) {
		t.Helper()
		if !strings.Contains(text, "values come from a cluster object") {
			t.Errorf("%s lacks the generic reason:\n%s", where, text)
		}
		if strings.Contains(text, name) || strings.Contains(text, "podinfo") {
			t.Errorf("%s names the ConfigMap or the folder:\n%s", where, text)
		}
	}
	for _, format := range []string{"text", "markdown", "json"} {
		report, note, code := c.check(t, append(declared(), "--redact", "--format", format)...)
		if code != 11 {
			t.Errorf("%s: exit %d", format, code)
		}
		private(t, format+" report", report)
		private(t, format+" stderr", note)
	}
	r := c.github(t, repo, base, head, "PRUFYX_IN_REDACT=true")
	private(t, "job report", r.report)
	private(t, "job log", r.log)
	private(t, "job summary", r.summary)
}
