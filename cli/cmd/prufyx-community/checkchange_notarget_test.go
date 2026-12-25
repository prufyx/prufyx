// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const notStated = "Kubernetes version not stated: checks that need it were not done"

func TestCheckChangeWithoutTargetVersion(t *testing.T) {
	for _, one := range []struct {
		name, fixture string
		edits         map[string][2]string
		args          []string
	}{
		{"flux", "flux", fluxEdit, nil},
		{"argo", "argo", argoEdit, []string{"--repository-url", projectURL, "--branch", "main"}},
		{"own chart image", "ownchart", imageEdit, nil},
		{"raw manifest", "real-raw", rawEdit, nil},
		{"empty inputs, as the CI steps pass them", "flux", fluxEdit, []string{"--to", "", "--from", "", "--distribution", "", "--config", ""}},
	} {
		t.Run(one.name, func(t *testing.T) {
			c := twoFolders(t, one.fixture, one.edits)
			for _, format := range []string{"text", "markdown", "json"} {
				report, stderr, code := c.check(t, append([]string{"--format", format}, one.args...)...)
				if code != 11 || !strings.Contains(report, "UNKNOWN") || strings.Contains(report, "BLOCKED:") {
					t.Fatalf("%s: exit %d\n%s\n%s", format, code, report, stderr)
				}
				if got := strings.Count(report, notStated); got != 1 {
					t.Errorf("%s: the line is there %d times\n%s", format, got, report)
				}
				// No check holds what changes without the version, and that is said.
				if !strings.Contains(stderr, "prufyx: nothing was compared") || !strings.Contains(report, "nothing was compared") {
					t.Errorf("%s: it does not say that nothing was compared\n%s\n%s", format, report, stderr)
				}
				c.noTraces(t, report, stderr)
			}
			// So blocked does not lower it, as with a version it would.
			if report, stderr, code := c.check(t, append([]string{"--fail-on", "blocked"}, one.args...)...); code != 11 || strings.Contains(stderr, "reported as exit") {
				t.Errorf("blocked: exit %d\n%s\n%s", code, report, stderr)
			}
			report, _, _ := c.check(t, one.args...)
			for _, want := range []string{"fields that may not change: not done", "API versions the target serves: not done", "Checks done: manifests "} {
				if !strings.Contains(report, want) {
					t.Errorf("want %q in\n%s", want, report)
				}
			}
			if strings.Contains(report, "--kube-version 1.") || strings.Contains(report, "target Kubernetes 1.") {
				t.Errorf("a version was guessed:\n%s", report)
			}
			argv, _ := os.ReadFile(filepath.Join(c.dir, "helm.argv"))
			if strings.Contains(string(argv), "--kube-version") {
				t.Errorf("helm was told a version:\n%s", argv)
			}
		})
	}
}

// Without the version a step that is BLOCKED with it stays UNKNOWN: it is
// reported as not done, not as passed, and the exit code is not 0.
func TestCheckChangeWithoutTargetVersionNeverBlocksOrPasses(t *testing.T) {
	c := twoFolders(t, "flux", fluxEdit)
	writeFile(t, filepath.Join(c.dir, "path", "helm"), blockingHelm, 0o700)
	report, stderr, code := c.check(t, "--cluster-matches-old")
	if code != 11 || !strings.HasPrefix(report, "Prufyx change check: UNKNOWN") || !strings.Contains(report, "fields that may not change: not done") {
		t.Fatalf("exit %d\n%s\n%s", code, report, stderr)
	}
}

// A target that is written but not readable is not the same as none.
func TestCheckChangeBadTargetStaysRefused(t *testing.T) {
	for name, args := range map[string][]string{
		"not a version":    {"--to", "kubernetes=1.34"},
		"empty value":      {"--to", "kubernetes="},
		"misspelled name":  {"--to", "kubernets=1.34.0"},
		"other name":       {"--to", "1.34.0"},
		"twice":            {"--to", "kubernetes=1.34.0", "--to", "kubernetes=1.35.0"},
		"bad current":      {"--from", "kubernetes=latest"},
		"bad distribution": {"--distribution", "my cluster"},
		"missing config":   {"--config", "no-such-file.yaml"},
	} {
		t.Run(name, func(t *testing.T) {
			c := twoFolders(t, "flux", fluxEdit)
			report, stderr, code := c.check(t, args...)
			if code != 11 || !strings.Contains(stderr, "prufyx: nothing was compared") || strings.Contains(report, notStated) || c.helmRan() {
				t.Errorf("exit %d\n%s\n%s", code, report, stderr)
			}
		})
	}
}

// compare keeps asking for --to unless the caller says that there is none, and
// that word cannot stand beside a declaration that needs a version.
func TestCompareKubernetesNotStatedIsExplicit(t *testing.T) {
	dir := t.TempDir()
	old, next := filepath.Join(dir, "old.yaml"), filepath.Join(dir, "new.yaml")
	writeFile(t, old, "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a, namespace: b}\ndata: {k: one}\n", 0o600)
	writeFile(t, next, "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a, namespace: b}\ndata: {k: two}\n", 0o600)
	base := []string{"compare", "--old", old, "--new", next}
	for name, extra := range map[string][]string{
		"neither":           nil,
		"with to":           {"--kubernetes-not-stated", "--to", "kubernetes=1.34.0"},
		"with from":         {"--kubernetes-not-stated", "--from", "kubernetes=1.33.0"},
		"with rendered":     {"--kubernetes-not-stated", "--rendered-for", "1.34"},
		"with distribution": {"--kubernetes-not-stated", "--distribution", "official_upstream"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), append(append([]string{}, base...), extra...), &stdout, &stderr); code != 2 || stdout.Len() != 0 {
			t.Errorf("%s: exit %d\n%s\n%s", name, code, stdout.String(), stderr.String())
		}
	}
	// Plain files stand for a render of the target; with no target they do not.
	removed := "apiVersion: policy/v1beta1\nkind: PodDisruptionBudget\nmetadata: {name: a, namespace: b}\nspec: {minAvailable: 1}\n"
	writeFile(t, next, removed, 0o600)
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), append(base, "--kubernetes-not-stated", "--plain-files", "--cluster-matches-old"), &stdout, &stderr)
	if code != 11 || strings.Contains(stdout.String(), "BLOCKED:") || strings.Count(stdout.String(), notStated) != 1 {
		t.Errorf("exit %d\n%s\n%s", code, stdout.String(), stderr.String())
	}
}
