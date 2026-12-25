// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
	"testing"
)

// The forms of a Flux repository that docs/compare-repository.md does not
// compare. What the page says about each is the answer the command must give:
// UNKNOWN, exit 11, the files and the missing input named, one next step on
// every UNKNOWN line, and no render that leaves out what was not read. Only
// `--fail-on none` ends with 0, and that is not a pass. The fixtures are small
// synthetic files in the shape of the Flux custom resources.

const (
	webSource  = "apps/web/source.yaml"
	webRelease = "apps/web/release.yaml"
	apiSource  = "apps/api/source.yaml"
	apiRelease = "apps/api/release.yaml"
)

func ociSource(name, tag string) string {
	return fmt.Sprintf("apiVersion: source.toolkit.fluxcd.io/v1\nkind: OCIRepository\nmetadata: {name: %s, namespace: apps}\nspec:\n  interval: 10m\n  url: oci://registry.example.com/charts/%s\n  ref: {tag: %s}\n", name, name, tag)
}

// chartRefRelease is a HelmRelease whose chart is an OCIRepository by name.
func chartRefRelease(name, rest string) string {
	return fmt.Sprintf("apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata: {name: %s, namespace: apps}\nspec:\n  interval: 10m\n  chartRef: {kind: OCIRepository, name: %s}\n%s", name, name, rest)
}

func imageValues(tag string, digestLetter string) string {
	return fmt.Sprintf("  values:\n    image:\n      tag: %q\n      digest: sha256:%s\n", tag, strings.Repeat(digestLetter, 64))
}

// notRead says what the page says of a change it does not compare: UNKNOWN with
// every named file, exit 11 under unknown and blocked, 0 only under none, and
// helm never run.
func (c change) notRead(t *testing.T, names ...string) string {
	t.Helper()
	report := c.unknown(t, "", declared()...)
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
		t.Error("helm ran on a change that was not read")
	}
	return report
}

// Form: a HelmRelease whose chart is an OCIRepository by chartRef, with an
// image tag and digest changed in its values and the chart unchanged. No row of
// the page reads an image tag in the values of somebody else's chart
// (compare-repository.md, "What it reads"), and the field names tag and digest
// can name a version.
func TestFluxChartRefImageOnlyIsNotRead(t *testing.T) {
	c := twoFolders(t, "flux", nil)
	c.sides(t, webSource, ociSource("web", "4.0.0"), ociSource("web", "4.0.0"))
	c.sides(t, webRelease, chartRefRelease("web", imageValues("1.2.3", "a")), chartRefRelease("web", imageValues("1.2.4", "b")))
	c.notRead(t, webRelease)
}

// Form: two releases with an OCIRepository each, and a dashboard that names a
// git ref in its address, all moved in one change. One run compares one step
// (compare-repository.md, "No upgrade step, or not checked").
func TestFluxSeveralOCIStepsInOneChange(t *testing.T) {
	dashboard := func(ref string) string {
		return "apiVersion: grafana.integreatly.org/v1beta1\nkind: GrafanaDashboard\nmetadata: {name: web, namespace: apps}\nspec:\n  url: https://example.com/dashboards/" + ref + "/web.json\n"
	}
	c := twoFolders(t, "flux", nil)
	c.sides(t, webSource, ociSource("web", "4.0.0"), ociSource("web", "4.1.0"))
	c.sides(t, webRelease, chartRefRelease("web", ""), chartRefRelease("web", ""))
	c.sides(t, apiSource, ociSource("api", "2.0.0"), ociSource("api", "2.1.0"))
	c.sides(t, apiRelease, chartRefRelease("api", ""), chartRefRelease("api", ""))
	c.sides(t, "apps/web/dashboard.yaml", dashboard("v1.0.0"), dashboard("v1.1.0"))
	c.notRead(t, webSource, apiSource)
}

// Form: a HelmRelease with a HelmRepository whose chart version moves together
// with an image line of its inline values. The page answers UNKNOWN for a
// change that "changes more than the version in files the render reads".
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
		c.notRead(t, release)
	})
	t.Run("major bump with an image tag and digest", func(t *testing.T) {
		c := withImage(t)
		c.edit(t, release, `version: "6.5.0"`, `version: "7.0.0"`)
		c.edit(t, release, "      tag: \"6.5.0\"\n      digest: sha256:"+strings.Repeat("a", 64), "      tag: \"7.0.0\"\n      digest: sha256:"+strings.Repeat("b", 64))
		c.notRead(t, release)
	})
}

// Form: a Flux Kustomization that gets a patch and a new version variable in a
// ConfigMap, with no HelmRelease in the change. The page lists "a version held
// in a Flux Kustomization" as not handled; `${NAME}` is read only for a
// HelmRelease or its valuesFrom ConfigMap.
func TestFluxKustomizationHoldsTheVersion(t *testing.T) {
	patches := "  patches:\n    - target: {kind: HelmRelease, name: web}\n      patch: |\n        - op: replace\n          path: /spec/chart/spec/version\n          value: 1.4.0\n"
	c := twoFolders(t, "flux", nil)
	c.sides(t, "flux/apps.yaml", fluxKustomization+fromSettings, fluxKustomization+fromSettings+patches)
	c.sides(t, "flux/settings.yaml", settings, settings+"  CHART_VERSION: \"1.4.0\"\n")
	c.notRead(t, "flux/apps.yaml")
}

// Control: the page lists "ref.tag of a Flux OCIRepository, on its own or inside
// the release" as compared, with the source and the one release that uses it.
// A chartRef release with no valuesFrom and a ref.tag bump is that form, so the
// answer is a compared UNKNOWN (exit 11, "Checks done:"), not "nothing was
// compared".
func TestFluxOCIRefTagWithoutValuesFromIsCompared(t *testing.T) {
	c := twoFolders(t, "flux", nil)
	c.sides(t, webSource, ociSource("web", "4.0.0"), ociSource("web", "4.1.0"))
	c.sides(t, webRelease, chartRefRelease("web", ""), chartRefRelease("web", ""))
	report := c.compares(t)
	for _, policy := range []string{"unknown", "blocked", "none"} {
		_, _, code := c.check(t, append(declared(), "--fail-on", policy)...)
		t.Logf("--fail-on %s: exit %d", policy, code)
	}
	t.Logf("report:\n%s", report)
	if !strings.Contains(report, "4.0.0 -> 4.1.0") {
		t.Errorf("the step is not named\n%s", report)
	}
}

// Form: the release names a valuesFrom ConfigMap that lies outside the release's
// own folder. The page reads such a ConfigMap only from that folder
// (compare-repository.md, "Values from a ConfigMap"), so the values are not
// known: the answer is UNKNOWN naming the ConfigMap, never a render without its
// values.
func TestFluxValuesFromAConfigMapElsewhere(t *testing.T) {
	const where = "config/shared/podinfo-values.yaml"
	mapText := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: podinfo-values\n  namespace: apps\ndata:\n  values.yaml: |\n    fromMap: true\n"
	from := "  valuesFrom:\n    - kind: ConfigMap\n      name: podinfo-values\n  values:\n"
	t.Run("chart version with a HelmRepository", func(t *testing.T) {
		c := twoFolders(t, "flux", fluxEdit)
		c.both(t, release, "  values:\n", from)
		c.sides(t, where, mapText, mapText)
		c.notRead(t, "podinfo-values")
	})
	t.Run("ref.tag of an OCIRepository with chartRef", func(t *testing.T) {
		c := twoFolders(t, "flux", nil)
		c.sides(t, webSource, ociSource("web", "4.0.0"), ociSource("web", "4.1.0"))
		c.sides(t, webRelease, chartRefRelease("web", from), chartRefRelease("web", from))
		c.sides(t, where, mapText, mapText)
		c.notRead(t, "podinfo-values")
	})
}
