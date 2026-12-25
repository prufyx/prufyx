// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The job fails for what changed and was not compared. A source of an Argo CD
// application that is not read and that the change did not touch does not fail
// under `--fail-on blocked`; a changed file that such a source can read does.

const (
	grafanaApp    = "apps/grafana.yaml"
	extraMap      = "manifests/extra/cm.yaml"
	notComparedIn = "These changed files were not compared and may change what is deployed: "
	sharedMap     = "shared/cm.yaml"
)

func mapWith(mode string) string { return configMap + "data: {mode: " + mode + "}\n" }

// unreadApp is a repository whose application has second as its second source,
// with the chart version of the first one moved.
func unreadApp(t *testing.T, second string, files map[string]string) change {
	t.Helper()
	all := map[string]string{
		grafanaApp: strings.SplitAfter(argoChartAndPath, "replicas: 2\n")[0] + second,
		extraMap:   mapWith("a"),
		sharedMap:  mapWith("a"),
	}
	for name, text := range files {
		all[name] = text
	}
	return repo(t, all, grafanaApp, "targetRevision: 7.3.0", "targetRevision: 7.4.0")
}

const (
	pathSource  = "    - repoURL: https://github.com/example-org/gitops.git\n      targetRevision: HEAD\n      path: manifests/extra\n"
	chartSource = "    - repoURL: https://charts.example.com/loki\n      chart: loki\n      targetRevision: 6.1.0\n      helm:\n        valueFiles: [$values/values/loki.yaml]\n" +
		"    - repoURL: https://github.com/example-org/gitops.git\n      targetRevision: HEAD\n      ref: values\n"
)

// fails holds every --fail-on but none to a failing exit that names the file.
func (c change) fails(t *testing.T, name string) {
	t.Helper()
	for _, policy := range policies {
		report, note, code := c.compareFolders(t, policy, thisRepo...)
		want := 11
		if policy == "none" {
			want = 0
		}
		if code != want || !strings.HasPrefix(report, "Prufyx change check: UNKNOWN") {
			t.Errorf("--fail-on %q: exit %d, want %d\n%s\n%s", policy, code, want, report, note)
		}
		line := ""
		if _, after, ok := strings.Cut(report, notComparedIn); ok {
			line, _, _ = strings.Cut(after, "\n")
		}
		if name != "" && !strings.Contains(line, name) {
			t.Errorf("--fail-on %q: %s is not named as not compared\n%s", policy, name, report)
		}
		unknownLines(t, report)
	}
}

func TestArgoUnreadSourceUntouchedDoesNotFailUnderBlocked(t *testing.T) {
	for name, one := range map[string]struct{ second, file string }{
		"path source, nothing else changes":          {pathSource, ""},
		"path source, a file elsewhere changes":      {pathSource, sharedMap},
		"chart source, a file elsewhere changes":     {chartSource, sharedMap},
		"chart source, nothing of its values change": {chartSource, ""},
	} {
		t.Run(name, func(t *testing.T) {
			c := unreadApp(t, one.second, map[string]string{"values/loki.yaml": "replicas: 1\n"})
			if one.file != "" {
				c.sides(t, one.file, mapWith("a"), mapWith("b"))
			}
			report, note, code := c.compareFolders(t, "blocked", thisRepo...)
			if code != 0 || !strings.Contains(report, "Checks done:") || !strings.Contains(report, notReadSource) || strings.Contains(report, notComparedIn) {
				t.Errorf("exit %d\n%s\n%s", code, report, note)
			}
			if !strings.Contains(note, "a source of the application was not read: "+grafanaApp) || !strings.Contains(note, "this is not a PASS") {
				t.Errorf("the source is not named on standard error\n%s", note)
			}
		})
	}
}

func TestArgoChangedFileOfAnUnreadSourceFails(t *testing.T) {
	changed := func(file string) func(*testing.T, change) {
		return func(t *testing.T, c change) { c.sides(t, file, mapWith("a"), mapWith("b")) }
	}
	for name, one := range map[string]struct {
		second string
		files  map[string]string
		move   func(*testing.T, change)
		named  string
	}{
		"a file under the path":  {pathSource, nil, changed(extraMap), extraMap},
		"a file added under it":  {pathSource, nil, func(t *testing.T, c change) { c.sides(t, "manifests/extra/new.yaml", "", mapWith("b")) }, "manifests/extra/new.yaml"},
		"documentation under it": {pathSource, nil, func(t *testing.T, c change) { c.sides(t, "manifests/extra/README.md", "a\n", "b\n") }, "manifests/extra/README.md"},
		"a file removed from it": {pathSource, map[string]string{"manifests/extra/old.yaml": mapWith("a")},
			func(t *testing.T, c change) {
				if err := os.Remove(filepath.Join(c.after, "manifests/extra/old.yaml")); err != nil {
					t.Fatal(err)
				}
			}, "manifests/extra/old.yaml"},
		"a values file it takes by reference": {chartSource, map[string]string{"values/loki.yaml": "replicas: 1\n"},
			func(t *testing.T, c change) { c.sides(t, "values/loki.yaml", "replicas: 1\n", "replicas: 3\n") }, "values/loki.yaml"},
		"values files by a pattern": {strings.Replace(chartSource, "values/loki.yaml", "'values/*.yaml'", 1), nil, changed(sharedMap), sharedMap},
		"a kustomization folder":    {pathSource, map[string]string{"manifests/extra/kustomization.yaml": "resources: [../../shared/cm.yaml]\n"}, changed(sharedMap), sharedMap},
		"a chart folder":            {pathSource, map[string]string{"manifests/extra/Chart.yaml": "apiVersion: v2\nname: extra\nversion: 1.0.0\n"}, changed(sharedMap), sharedMap},
		"jsonnet in the folder":     {pathSource, map[string]string{"manifests/extra/a.jsonnet": "{}\n"}, changed(sharedMap), sharedMap},
		"a link in the folder": {pathSource, nil, func(t *testing.T, c change) {
			for _, dir := range []string{c.before, c.after} {
				if err := os.Symlink("../../shared/cm.yaml", filepath.Join(dir, "manifests/extra/link.yaml")); err != nil {
					t.Fatal(err)
				}
			}
			changed(sharedMap)(t, c)
		}, sharedMap},
		"a plugin":                 {"    - repoURL: https://github.com/example-org/gitops.git\n      path: manifests/extra\n      plugin: {name: cue}\n", nil, changed(sharedMap), sharedMap},
		"kustomize options":        {pathSource + "      kustomize: {namePrefix: a}\n", nil, changed(sharedMap), sharedMap},
		"no path and no chart":     {"    - repoURL: https://github.com/example-org/gitops.git\n", nil, changed(sharedMap), sharedMap},
		"the whole repository":     {strings.Replace(pathSource, "manifests/extra", ".", 1), nil, changed(sharedMap), sharedMap},
		"a path out of the folder": {strings.Replace(pathSource, "manifests/extra", "../other", 1), nil, changed(sharedMap), sharedMap},
		"its revision changes":     {pathSource, nil, func(t *testing.T, c change) { c.edit(t, grafanaApp, "targetRevision: HEAD", "targetRevision: main") }, ""},
		"its path changes":         {pathSource, nil, func(t *testing.T, c change) { c.edit(t, grafanaApp, "path: manifests/extra", "path: shared") }, ""},
		"its chart moves":          {chartSource, nil, func(t *testing.T, c change) { c.edit(t, grafanaApp, "targetRevision: 6.1.0", "targetRevision: 6.2.0") }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			c := unreadApp(t, one.second, one.files)
			one.move(t, c)
			c.fails(t, one.named)
		})
	}
}

// The page says that ref.tag of an OCIRepository is compared, on its own line
// and as the one entry of a mapping written inside braces. Another shape inside
// braces is not read, and the named file fails the job.
func TestFluxOCIRefTagLineForms(t *testing.T) {
	source := func(ref, tag string) string {
		return "apiVersion: source.toolkit.fluxcd.io/v1\nkind: OCIRepository\nmetadata: {name: web, namespace: apps}\nspec:\n  interval: 10m\n  url: oci://registry.example.com/charts/web\n  ref:" +
			strings.Replace(ref, "TAG", tag, 1)
	}
	const releaseText = "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata: {name: web, namespace: apps}\nspec:\n  interval: 10m\n  chartRef: {kind: OCIRepository, name: web}\n"
	moved := func(t *testing.T, ref string) change {
		c := twoFolders(t, "flux", nil)
		c.sides(t, "apps/web/source.yaml", source(ref, "4.0.0"), source(ref, "4.1.0"))
		c.sides(t, "apps/web/release.yaml", releaseText, releaseText)
		return c
	}
	t.Run("on its own line", func(t *testing.T) {
		if report := moved(t, "\n    tag: TAG\n").compares(t); !strings.Contains(report, "4.0.0 -> 4.1.0") {
			t.Errorf("the step is not named\n%s", report)
		}
	})
	t.Run("inside braces", func(t *testing.T) {
		if report := moved(t, " {tag: TAG}\n").compares(t); !strings.Contains(report, "4.0.0 -> 4.1.0") {
			t.Errorf("the step is not named\n%s", report)
		}
	})
	for name, ref := range map[string]string{
		"a digest beside the tag": " {tag: TAG, digest: \"sha256:abc\"}\n",
		"an anchor on the tag":    " {tag: &t TAG}\n",
	} {
		t.Run(name, func(t *testing.T) {
			c := moved(t, ref)
			report := c.unknown(t, "apps/web/source.yaml", declared()...)
			if _, _, code := c.check(t, append(declared(), "--fail-on", "blocked")...); code != 11 || c.helmRan() {
				t.Errorf("exit %d\n%s", code, report)
			}
		})
	}
}
