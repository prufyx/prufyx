// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"slices"
	"strings"
	"testing"
)

// The page compare-repository.md says what an Argo CD form that it does not read
// must get: UNKNOWN, exit 11 (0 only under --fail-on none), never the line of a
// change with no upgrade step, nothing compared, and every UNKNOWN line with one
// next step. The forms below are small synthetic files.

// answersUnknown runs the folders under every --fail-on and holds the report to
// that answer. The report must name one of anyOf.
func (c change) answersUnknown(t *testing.T, anyOf []string, args ...string) {
	t.Helper()
	for _, policy := range policies {
		report, note, code := c.compareFolders(t, policy, args...)
		head := strings.SplitN(report, "\n", 13)
		t.Logf("--fail-on %q: exit %d\n%s", policy, code, strings.Join(head[:min(12, len(head))], "\n"))
		want := 11
		if policy == "none" {
			want = 0
		}
		if code != want || !strings.HasPrefix(report, "Prufyx change check: UNKNOWN") || strings.Contains(report, noStepLine) || strings.Contains(report, "Checks done:") {
			t.Errorf("--fail-on %q: exit %d, want %d, UNKNOWN and nothing compared\n%s\n%s", policy, code, want, report, note)
		}
		if !slices.ContainsFunc(anyOf, func(name string) bool { return strings.Contains(report, name) }) {
			t.Errorf("--fail-on %q: the report names none of %q\n%s", policy, anyOf, report)
		}
		unknownLines(t, report)
	}
}

func argoApplication(name, chart, version string) string {
	return "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata: {name: " + name + ", namespace: argocd}\nspec:\n" +
		"  destination: {server: https://kubernetes.default.svc, namespace: " + name + "}\n  source:\n" +
		"    repoURL: https://charts.example.com/" + chart + "\n    chart: " + chart + "\n    targetRevision: " + version +
		"\n    helm:\n      values: |\n        replicas: 2\n"
}

// A chart source beside a second source that holds a path of this repository:
// the render covers the chart only, so the second source is named and nothing is
// said to be compared.
const argoChartAndPath = `apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: {name: grafana, namespace: argocd}
spec:
  destination: {server: https://kubernetes.default.svc, namespace: monitoring}
  sources:
    - repoURL: https://charts.example.com/grafana
      chart: grafana
      targetRevision: 7.3.0
      helm:
        valuesObject:
          replicas: 2
    - repoURL: https://github.com/example-org/gitops.git
      targetRevision: HEAD
      path: manifests/extra
`

func TestArgoRedChartSourceBesidePathSource(t *testing.T) {
	c := repo(t, map[string]string{"apps/grafana.yaml": argoChartAndPath, "manifests/extra/cm.yaml": configMap},
		"apps/grafana.yaml", "targetRevision: 7.3.0", "targetRevision: 7.4.0")
	c.answersUnknown(t, []string{"manifests/extra", "sources[1]", "sources.1"}, thisRepo...)
}

// Three Applications, one chart each, all moved in one change: one run compares
// one step.
func TestArgoRedThreeApplicationsInOneChange(t *testing.T) {
	c := repo(t, map[string]string{
		"apps/grafana.yaml": argoApplication("grafana", "grafana", "7.3.0"),
		"apps/loki.yaml":    argoApplication("loki", "loki", "6.1.0"),
		"apps/tempo.yaml":   argoApplication("tempo", "tempo", "1.9.0"),
	}, "apps/grafana.yaml", "targetRevision: 7.3.0", "targetRevision: 7.4.0")
	c.edit(t, "apps/loki.yaml", "targetRevision: 6.1.0", "targetRevision: 6.2.0")
	c.edit(t, "apps/tempo.yaml", "targetRevision: 1.9.0", "targetRevision: 1.10.0")
	c.answersUnknown(t, []string{"more than one component or step"})
	if c.helmRan() {
		t.Error("helm ran")
	}
}

// An ApplicationSet whose git generator file gives the version is read, but the
// change also swaps the chart and the repository, which is more than a version
// step.
func TestArgoRedApplicationSetSwapsChartAndRepository(t *testing.T) {
	c := generatedRepo(t, map[string]string{
		appFile: "name: grafana\nchart: grafana\nrepo: registry.example.com/charts\nversion: 7.3.0\n",
	})
	c.edit(t, appFile, "chart: grafana", "chart: grafana-stack")
	c.edit(t, appFile, "repo: registry.example.com/charts", "repo: https://charts.example.com/grafana-stack")
	c.answersUnknown(t, []string{"more than the version"}, thisRepo...)
	if c.helmRan() {
		t.Error("helm ran")
	}
}

const routesBefore = "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {name: web, namespace: apps}\nspec:\n  rules:\n    - host: a.example.com\n"

const routesAfter = routesBefore + "---\napiVersion: traefik.io/v1alpha1\nkind: IngressRoute\nmetadata: {name: web, namespace: apps}\nspec:\n" +
	"  routes:\n    - match: Host(`a.example.com`)\n      kind: Rule\n      middlewares:\n        - name: strip\n" +
	"---\napiVersion: traefik.io/v1alpha1\nkind: Middleware\nmetadata: {name: strip, namespace: apps}\nspec:\n  stripPrefix:\n    prefixes: [/api]\n"

// No chart and no kustomization: custom resources that are added are not an
// object the target serves, and a values line whose field can name a version
// is not a line that holds no upgrade step.
func TestArgoRedNoChartRoutesAndValues(t *testing.T) {
	t.Run("custom resources added beside an Ingress and a ConfigMap", func(t *testing.T) {
		c := repo(t, map[string]string{
			"apps/web/routes.yaml": routesBefore,
			"apps/web/config.yaml": configMap + "data: {mode: a}\n",
		}, "apps/web/config.yaml", "mode: a", "mode: b")
		c.edit(t, "apps/web/routes.yaml", routesBefore, routesAfter)
		c.answersUnknown(t, []string{"apps/web/routes.yaml"})
		if c.helmRan() {
			t.Error("helm ran")
		}
	})
	t.Run("a values line named tag", func(t *testing.T) {
		c := repo(t, map[string]string{"apps/web/values.yaml": "ingress:\n  class: nginx\nimageTag: v1.2.0\n"},
			"apps/web/values.yaml", "imageTag: v1.2.0", "imageTag: v1.3.0")
		c.answersUnknown(t, []string{"apps/web/values.yaml"})
		if c.helmRan() {
			t.Error("helm ran")
		}
	})
}

const kustomizeMany = "resources: [deployment.yaml]\nimages:\n  - name: web\n    newTag: 1.0.0\n  - name: worker\n    newTag: 3.1.0\n"

// Two image tags move, an image is added with a digest, and an editor setting
// changes: several versions in one run are not compared, and the editor setting
// does not make the rest a pass.
func TestArgoRedKustomizeImagesMoveSeveral(t *testing.T) {
	c := repo(t, map[string]string{
		"deploy/web/kustomization.yaml": kustomizeMany,
		"deploy/web/deployment.yaml":    "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\nspec:\n  template:\n    spec:\n      containers: [{name: web, image: web}, {name: worker, image: worker}]\n",
		"renovate.json":                 "{\"extends\": [\"config:base\"]}\n",
	}, "deploy/web/kustomization.yaml", "newTag: 1.0.0", "newTag: 1.1.0")
	c.edit(t, "deploy/web/kustomization.yaml", "newTag: 3.1.0",
		"newTag: 3.2.0\n  - name: cache\n    newName: registry.example.com/cache\n    digest: sha256:0000000000000000000000000000000000000000000000000000000000000001")
	c.edit(t, "renovate.json", "config:base", "config:recommended")
	c.answersUnknown(t, []string{"deploy/web/kustomization.yaml", "more than one component or step", "more than the version"})
	if c.helmRan() {
		t.Error("helm ran")
	}
}

// The values file of a chart that is not in this repository, with an image tag
// of a plugin sidecar and the chart not named: no row reads it.
func TestArgoRedForeignValuesImageTag(t *testing.T) {
	const values = "repoServer:\n  extraContainers:\n    - name: plugin\n      image: ghcr.io/example/plugin:v1.2.0\n"
	c := repo(t, map[string]string{"argocd/values.yaml": values},
		"argocd/values.yaml", "plugin:v1.2.0", "plugin:v1.3.0")
	c.answersUnknown(t, []string{"argocd/values.yaml", "not a chart or image step"})
	if c.helmRan() {
		t.Error("helm ran")
	}
}
