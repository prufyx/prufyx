// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Form: an Argo CD Application whose source is a chart that is in this
// repository (a path of the same repository with Chart.yaml and templates), the
// chart unchanged, and an image tag changed in the inline helm.valuesObject of
// the Application. Today no row of docs/compare-repository.md reads such a
// change; the wanted answer is that both sides are rendered with the same chart
// and the old and the new values and compared as for any step, never a plain
// pass.

const argoValuesApp = "apps/web.yaml"

func argoValuesApplication(helm string) string {
	return "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata: {name: web, namespace: argocd}\nspec:\n" +
		"  destination: {server: https://kubernetes.default.svc, namespace: web}\n  source:\n" +
		"    repoURL: https://github.com/example-org/gitops.git\n    targetRevision: HEAD\n    path: charts/web\n" + helm
}

func argoValuesObject(tag string) string {
	return "    helm:\n      valuesObject:\n        image:\n          tag: \"" + tag + "\"\n"
}

// argoValuesChange is the chart of the repository with an Application over it
// whose inline values move from tag before to tag after.
func argoValuesChange(t *testing.T, before, after string) change {
	t.Helper()
	c := twoFolders(t, "ownchart", nil)
	c.sides(t, argoValuesApp, argoValuesApplication(argoValuesObject(before)), argoValuesApplication(argoValuesObject(after)))
	return c
}

// The answer of the core today, pinned: UNKNOWN, nothing compared, the
// Application file named, exit 11 under unknown and blocked and 0 under none,
// and helm never run.
func TestArgoValuesOnlyTodayIsUnknown(t *testing.T) {
	c := argoValuesChange(t, "2.1.0", "2.2.0")
	args := append(declared(), thisRepo...)
	report := c.unknown(t, "", args...)
	if !strings.Contains(report, argoValuesApp) {
		t.Errorf("want %q named in\n%s", argoValuesApp, report)
	}
	if strings.Contains(report, noStepLine) {
		t.Errorf("said there is no upgrade step\n%s", report)
	}
	for policy, want := range map[string]int{"unknown": 11, "blocked": 11, "none": 0} {
		if _, _, code := c.check(t, append(args, "--fail-on", policy)...); code != want {
			t.Errorf("--fail-on %s: exit %d, want %d", policy, code, want)
		}
	}
	if c.helmRan() {
		t.Error("helm ran on a change that was not read")
	}
}

// Wanted: the chart and its version stay, the values change. Both sides are
// rendered with the same chart, once with the old and once with the new values,
// and compared as a chart step is: UNKNOWN, never a plain pass, with the checks
// done listed and the step named.
func TestArgoValuesOnlyIsComparedWithSameChart(t *testing.T) {
	c := argoValuesChange(t, "2.1.0", "2.2.0")
	args := append(declared(), thisRepo...)
	report, stderr, code := c.check(t, args...)
	if code != 11 || !strings.HasPrefix(report, "Prufyx change check: UNKNOWN.") || !strings.Contains(report, "Checks done:") ||
		strings.Contains(stderr, "nothing was compared") || strings.Contains(report, noStepLine) {
		t.Errorf("exit %d, want 11, UNKNOWN and the render compared\n%s\n%s", code, report, stderr)
	}
	if !strings.Contains(report, "step: Argo CD Application") {
		t.Errorf("the step is not named as an Argo CD Application\n%s", report)
	}
	unknownLines(t, report)
	c.noTraces(t, report, stderr)

	// Helm ran twice, on the same chart folder and with no chart version, once
	// for each side.
	raw, _ := os.ReadFile(filepath.Join(c.dir, "helm.argv"))
	runs := strings.Split(strings.TrimSuffix(string(raw), "--end--\n"), "--end--\n")
	if len(raw) == 0 {
		runs = nil
	}
	if len(runs) != 2 {
		t.Errorf("helm ran %d times, want 2\n%s", len(runs), raw)
		runs = []string{"", ""}
	}
	chart := func(run string) string {
		for _, line := range strings.Split(run, "\n") {
			if strings.HasSuffix(line, "charts/web") {
				return line
			}
		}
		return ""
	}
	if chart(runs[0]) == "" || chart(runs[0]) != chart(runs[1]) {
		t.Errorf("the two renders are not of the same chart folder of the repository\n%s", raw)
	}
	for _, run := range runs {
		if strings.Contains(run, "\n--version\n") {
			t.Errorf("a chart version was given for a chart of the repository\n%s", run)
		}
	}
	values, _ := os.ReadFile(filepath.Join(c.dir, "helm.values"))
	if !strings.Contains(string(values), "2.1.0") || !strings.Contains(string(values), "2.2.0") {
		t.Errorf("the old and the new values were not both given to helm\n%s", values)
	}
	for policy, want := range map[string]int{"unknown": 11, "blocked": 0, "none": 0} {
		if _, _, code := c.check(t, append(args, "--fail-on", policy)...); code != want {
			t.Errorf("--fail-on %s: exit %d, want %d", policy, code, want)
		}
	}

	// A changed value that comes from a Secret or from another folder is not
	// read: UNKNOWN with its reason, nothing compared, helm not run.
	t.Run("a value from a Secret reference stays UNKNOWN", func(t *testing.T) {
		c := argoValuesChange(t, "2.1.0", "<path:kv/data/web#tag>")
		report := c.unknown(t, "", args...)
		if !strings.Contains(report, argoValuesApp) || !strings.Contains(report, "Next step: ") {
			t.Errorf("the Application and a reason with a next step are expected\n%s", report)
		}
		if c.helmRan() {
			t.Error("helm ran on a value that is not read")
		}
	})
	t.Run("a value from a file of another folder stays UNKNOWN", func(t *testing.T) {
		const valuesFile = "values/web.yaml"
		c := twoFolders(t, "ownchart", nil)
		c.sides(t, argoValuesApp, argoValuesApplication("    helm:\n      valueFiles: [../../"+valuesFile+"]\n"),
			argoValuesApplication("    helm:\n      valueFiles: [../../"+valuesFile+"]\n"))
		c.sides(t, valuesFile, "image:\n  tag: \"2.1.0\"\n", "image:\n  tag: \"2.2.0\"\n")
		report := c.unknown(t, "", args...)
		if !strings.Contains(report, valuesFile) || !strings.Contains(report, "Next step: ") {
			t.Errorf("the Application and a reason with a next step are expected\n%s", report)
		}
		if c.helmRan() {
			t.Error("helm ran on a value that is not read")
		}
	})
}
