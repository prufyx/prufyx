// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
	"testing"
)

// Form: a Flux HelmRelease whose chart is an OCIRepository by chartRef, with an
// image tag and digest changed in its inline values and the chart unchanged.
// No row of docs/compare-repository.md reads an image tag in the values of a
// chart that is not in the repository, and the field names tag and digest can
// name a version. What the page says is the answer: UNKNOWN, exit 11 under
// unknown and blocked, the file named, no "no upgrade step", and helm never
// run. Only `--fail-on none` ends with 0, and that is not a pass.

const (
	chartRefSource  = "apps/web/source.yaml"
	chartRefRelease = "apps/web/release.yaml"
)

func chartRefOCISource(tag string) string {
	return fmt.Sprintf("apiVersion: source.toolkit.fluxcd.io/v1\nkind: OCIRepository\nmetadata: {name: web, namespace: apps}\nspec:\n  interval: 10m\n  url: oci://registry.example.com/charts/web\n  ref: {tag: %s}\n", tag)
}

func chartRefHelmRelease(rest string) string {
	return "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata: {name: web, namespace: apps}\nspec:\n  interval: 10m\n  chartRef: {kind: OCIRepository, name: web}\n" + rest
}

func chartRefImageValues(tag, digestLetter string) string {
	return fmt.Sprintf("  values:\n    image:\n      tag: %q\n      digest: sha256:%s\n", tag, strings.Repeat(digestLetter, 64))
}

func TestFluxChartRefImageOnlyIsNotRead(t *testing.T) {
	c := twoFolders(t, "flux", nil)
	c.sides(t, chartRefSource, chartRefOCISource("4.0.0"), chartRefOCISource("4.0.0"))
	c.sides(t, chartRefRelease, chartRefHelmRelease(chartRefImageValues("1.2.3", "a")), chartRefHelmRelease(chartRefImageValues("1.2.4", "b")))
	report := c.unknown(t, "", declared()...)
	if !strings.Contains(report, chartRefRelease) {
		t.Errorf("want %q named in\n%s", chartRefRelease, report)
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
		t.Error("helm ran on a change that was not read")
	}
}
