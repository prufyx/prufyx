// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
	"testing"
)

// Form: a Flux change that moves more than one step. docs/compare-repository.md
// compares one step per change ("a change moves several versions or charts") and
// answers UNKNOWN for a change that "changes more than the version in files the
// render reads". Two shapes: several OCIRepository tags plus a dashboard ref in
// one change, and a HelmRelease chart version that moves together with an image
// line of its inline values. The answer is UNKNOWN, exit 11 under unknown and
// blocked, the files named, no "no upgrade step", helm never run. Only
// `--fail-on none` ends with 0, and that is not a pass.

func stepsOCISource(name, tag string) string {
	return fmt.Sprintf("apiVersion: source.toolkit.fluxcd.io/v1\nkind: OCIRepository\nmetadata: {name: %s, namespace: apps}\nspec:\n  interval: 10m\n  url: oci://registry.example.com/charts/%s\n  ref: {tag: %s}\n", name, name, tag)
}

func stepsChartRefRelease(name string) string {
	return fmt.Sprintf("apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata: {name: %s, namespace: apps}\nspec:\n  interval: 10m\n  chartRef: {kind: OCIRepository, name: %s}\n", name, name)
}

// stepsNotCompared checks the answer the page gives for a change it does not
// compare and returns the report.
func (c change) stepsNotCompared(t *testing.T, names ...string) {
	t.Helper()
	report, stderr, code := c.check(t, declared()...)
	if code != 11 || !strings.HasPrefix(report, "Prufyx change check: UNKNOWN: ") {
		t.Errorf("exit %d\n%s\n%s", code, report, stderr)
	}
	for _, name := range names {
		if !strings.Contains(report, name) {
			t.Errorf("want %q named in\n%s", name, report)
		}
	}
	if strings.Contains(report, noStepLine) {
		t.Errorf("said there is no upgrade step\n%s", report)
	}
	for policy, want := range map[string]int{"unknown": 11, "blocked": 11, "none": 0} {
		if _, _, code := c.check(t, append(declared(), "--fail-on", policy)...); code != want {
			t.Errorf("--fail-on %s: exit %d, want %d", policy, code, want)
		}
	}
	if c.helmRan() {
		t.Error("helm ran on a change that was not compared")
	}
}

// Form: two releases with an OCIRepository each, and a dashboard that names a
// git ref in its address, all moved in one change.
func TestFluxSeveralOCIStepsInOneChange(t *testing.T) {
	dashboard := func(ref string) string {
		return "apiVersion: grafana.integreatly.org/v1beta1\nkind: GrafanaDashboard\nmetadata: {name: web, namespace: apps}\nspec:\n  url: https://example.com/dashboards/" + ref + "/web.json\n"
	}
	c := twoFolders(t, "flux", nil)
	c.sides(t, "apps/web/source.yaml", stepsOCISource("web", "4.0.0"), stepsOCISource("web", "4.1.0"))
	c.sides(t, "apps/web/release.yaml", stepsChartRefRelease("web"), stepsChartRefRelease("web"))
	c.sides(t, "apps/api/source.yaml", stepsOCISource("api", "2.0.0"), stepsOCISource("api", "2.1.0"))
	c.sides(t, "apps/api/release.yaml", stepsChartRefRelease("api"), stepsChartRefRelease("api"))
	c.sides(t, "apps/web/dashboard.yaml", dashboard("v1.0.0"), dashboard("v1.1.0"))
	c.stepsNotCompared(t, "apps/web/source.yaml", "apps/api/source.yaml")
}

// Form: a HelmRelease with a HelmRepository whose chart version moves together
// with an image line of its inline values.
func TestFluxChartVersionWithAnImageChange(t *testing.T) {
	withImage := func(t *testing.T) change {
		c := twoFolders(t, "flux", nil)
		c.both(t, release, "    replicaCount: 2\n", "    replicaCount: 2\n    image:\n      tag: \"6.5.0\"\n      digest: sha256:"+strings.Repeat("a", 64)+"\n")
		return c
	}
	t.Run("downgrade and a removed image tag line", func(t *testing.T) {
		c := withImage(t)
		c.edit(t, release, `"6.5.0"`+"\n      sourceRef", `"6.4.0"`+"\n      sourceRef")
		c.edit(t, release, "    image:\n      tag: \"6.5.0\"\n", "    image:\n")
		c.stepsNotCompared(t, release)
	})
	t.Run("major bump with an image tag and digest", func(t *testing.T) {
		c := withImage(t)
		c.edit(t, release, `version: "6.5.0"`, `version: "7.0.0"`)
		c.edit(t, release, "      tag: \"6.5.0\"\n      digest: sha256:"+strings.Repeat("a", 64), "      tag: \"7.0.0\"\n      digest: sha256:"+strings.Repeat("b", 64))
		c.stepsNotCompared(t, release)
	})
}
