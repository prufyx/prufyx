// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// repo is a change of a repository that holds files, with one edit of one of
// them.
func repo(t *testing.T, files map[string]string, file, old, new string) change {
	t.Helper()
	c := twoFolders(t, "flux", nil)
	for name, text := range files {
		writeFile(t, filepath.Join(c.before, name), text, 0o600)
		writeFile(t, filepath.Join(c.after, name), text, 0o600)
	}
	c.edit(t, file, old, new)
	return c
}

func (c change) named(t *testing.T, args ...string) string {
	t.Helper()
	report, stderr, code := c.check(t, append(declared(), args...)...)
	if code != 11 || !strings.Contains(report, "Checks done:") || strings.Contains(stderr, "nothing was compared") {
		t.Fatalf("exit %d\n%s\n%s", code, report, stderr)
	}
	return report
}

func (c change) nothing(t *testing.T, reason string, args ...string) {
	t.Helper()
	c.unknown(t, reason, append(declared(), args...)...)
	if c.helmRan() {
		t.Error("helm ran")
	}
}

var thisRepo = []string{"--repository-url", projectURL, "--branch", "main"}

const templated = `{{- if .Values.grafana.enabled }}
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: grafana
  namespace: {{ .Release.Namespace }}
spec:
  project: {{ .Values.project }}
  source:
    chart: grafana
    repoURL: https://charts.example.com/grafana
    targetRevision: 7.3.0
    helm:
      values: |
        replicas: 2
  destination:
    server: {{ .Values.server }}
    namespace: monitoring
{{- end }}
`

const templatedFile = "apps/templates/grafana.yaml"

func templatedRepo(t *testing.T, old, new string) change {
	t.Helper()
	text := templated
	if old != "" {
		if !strings.Contains(text, old) {
			t.Fatalf("no %q", old)
		}
		text = strings.Replace(text, old, new, 1)
	}
	return repo(t, map[string]string{"apps/Chart.yaml": "apiVersion: v2\nname: apps\nversion: 0.1.0\n", templatedFile: text},
		templatedFile, "targetRevision: 7.3.0", "targetRevision: 7.4.0")
}

func TestCheckChangeReadsAnApplicationOfAChartTemplate(t *testing.T) {
	report := templatedRepo(t, "", "").named(t)
	for _, want := range []string{"grafana in monitoring, 7.3.0 -> 7.4.0", "written by a chart template"} {
		if !strings.Contains(report, want) {
			t.Errorf("want %q in\n%s", want, report)
		}
	}
}

func TestCheckChangeRunsNoApplicationTemplate(t *testing.T) {
	for name, edit := range map[string][2]string{
		"a templated namespace":       {"namespace: monitoring", "namespace: {{ .Values.ns }}"},
		"a templated name":            {"name: grafana\n", "name: {{ .Values.name }}\n"},
		"a templated value":           {"replicas: 2", "host: {{ .Values.domain }}"},
		"a quoted templated value":    {"      values: |\n        replicas: 2", "      valuesObject:\n        host: '{{ .Values.domain }}'"},
		"values written by a line":    {"        replicas: 2", "        {{- toYaml .Values.grafana | nindent 8 }}"},
		"a templated repository":      {"https://charts.example.com/grafana", "{{ .Values.repo }}"},
		"a range around it":           {"{{- if .Values.grafana.enabled }}", "{{- range .Values.apps }}"},
		"an else":                     {"  destination:", "{{- else }}\n  destination:"},
		"an action over two lines":    {"server: {{ .Values.server }}", "server: {{ .Values.server\n      }}"},
		"a second if inside the file": {"    helm:", "{{- if .Values.x }}\n    helm:"},
	} {
		t.Run(name, func(t *testing.T) {
			templatedRepo(t, edit[0], edit[1]).nothing(t, "chart template")
		})
	}
}

// A comment of the template writes nothing, and a name the template writes is
// not needed when the source names its release.
func TestCheckChangeReadsACommentAndATemplatedName(t *testing.T) {
	named := "      releaseName: metrics\n      values: |\n"
	for name, edits := range map[string][][2]string{
		"a comment line":         {{"  project:", "{{/* replicas: 0 */}}\n  project:"}},
		"a comment at the left":  {{"        replicas: 2", "{{/*      other: 0*/}}\n        replicas: 2"}},
		"a left trimmed comment": {{"  project:", "  {{- /* why * so */}}\n  project:"}},
		"a templated name": {{"      values: |\n", named},
			{"name: grafana\n", "name: {{ .Chart.Name }}-grafana\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			text := templated
			for _, edit := range edits {
				text = strings.Replace(text, edit[0], edit[1], 1)
			}
			c := repo(t, map[string]string{"apps/Chart.yaml": "apiVersion: v2\nname: apps\nversion: 0.1.0\n", templatedFile: text},
				templatedFile, "targetRevision: 7.3.0", "targetRevision: 7.4.0")
			if report := c.named(t); !strings.Contains(report, "7.3.0 -> 7.4.0") {
				t.Error(report)
			}
		})
	}
	for name, edit := range map[string][2]string{
		"a comment that trims the next line": {"  project:", "{{/* a */ -}}\n  project:"},
		"a comment over two lines":           {"  project:", "{{/* a\n  b */}}\n  project:"},
		"an action after a comment":          {"  project:", "{{/* a */}}{{ .Values.x }}{{/* b */}}\n  project:"},
		"a templated release name":           {"      values: |\n", "      releaseName: {{ .Values.r }}\n      values: |\n"},
	} {
		t.Run(name, func(t *testing.T) {
			templatedRepo(t, edit[0], edit[1]).nothing(t, "chart template")
		})
	}
}

const generated = `apiVersion: argoproj.io/v1alpha1
kind: ApplicationSet
metadata: {name: apps, namespace: argocd}
spec:
  generators:
    - git:
        repoURL: https://github.com/example-org/gitops.git
        revision: HEAD
        files:
          - path: clusters/apps/*/app.yaml
  template:
    metadata: {name: '{{name}}'}
    spec:
      sources:
        - chart: '{{chart}}'
          repoURL: '{{repo}}'
          targetRevision: '{{version}}'
          helm:
            valueFiles: ['$values/{{path}}/values.yaml']
        - repoURL: https://github.com/example-org/gitops.git
          targetRevision: HEAD
          ref: values
      destination: {name: in-cluster, namespace: '{{name}}'}
`

const (
	appFile    = "clusters/apps/grafana/app.yaml"
	appValues  = "clusters/apps/grafana/values.yaml"
	appSetFile = "argocd/apps.yaml"
)

func generatedRepo(t *testing.T, files map[string]string) change {
	t.Helper()
	all := map[string]string{
		appSetFile: generated,
		appFile:    "name: grafana\nchart: grafana\nrepo: https://charts.example.com/grafana\nversion: 7.3.0\n",
		appValues:  "replicas: 2\n",
	}
	for name, text := range files {
		all[name] = text
	}
	return repo(t, all, appFile, "version: 7.3.0", "version: 7.4.0")
}

const listed = `apiVersion: argoproj.io/v1alpha1
kind: ApplicationSet
metadata: {name: apps, namespace: argocd}
spec:
  goTemplate: true
  generators:
    - list:
        elements:
          - name: other
            version: 1.0.0
          - name: grafana
            version: 7.3.0
  template:
    metadata: {name: '{{ .name }}'}
    spec:
      source:
        chart: '{{ .name }}'
        repoURL: https://charts.example.com/grafana
        targetRevision: '{{ .version }}'
      destination: {namespace: monitoring}
`

func TestCheckChangeReadsGenerators(t *testing.T) {
	t.Run("files of the repository", func(t *testing.T) {
		c := generatedRepo(t, nil)
		if report := c.named(t, thisRepo...); !strings.Contains(report, "grafana in grafana, 7.3.0 -> 7.4.0") {
			t.Error(report)
		}
		if values := c.helmValues(t); !strings.Contains(values, "replicas: 2") {
			t.Error(values)
		}
	})
	t.Run("a list", func(t *testing.T) {
		c := repo(t, map[string]string{appSetFile: listed}, appSetFile, "version: 7.3.0", "version: 7.4.0")
		if report := c.named(t); !strings.Contains(report, "grafana in monitoring, 7.3.0 -> 7.4.0") {
			t.Error(report)
		}
	})
}

func TestCheckChangeRunsNoGenerator(t *testing.T) {
	alter := func(old, new string) map[string]string {
		if !strings.Contains(generated, old) {
			t.Fatalf("no %q", old)
		}
		return map[string]string{appSetFile: strings.Replace(generated, old, new, 1)}
	}
	for name, one := range map[string]struct {
		files  map[string]string
		reason string
	}{
		"a function":                  {alter("'{{chart}}'", "'{{ chart | lower }}'"), "generator"},
		"an unknown parameter":        {alter("'{{chart}}'", "'{{nothing}}'"), "generator"},
		"the version used twice":      {alter("metadata: {name: '{{name}}'}", "metadata: {name: '{{name}}-{{version}}'}"), "generator"},
		"a matrix":                    {alter("    - git:", "    - matrix: {generators: []}\n    - git:"), "generator"},
		"a template patch":            {alter("  template:\n", "  templatePatch: 'x: y'\n  template:\n"), "generator"},
		"another repository":          {alter("example-org/gitops.git\n        revision", "someone-else/gitops.git\n        revision"), "not a chart or image step"},
		"a deep pattern":              {alter("apps/*/app.yaml", "**/app.yaml"), "generator"},
		"two sets that read the file": {map[string]string{"argocd/again.yaml": generated}, "more than one"},
		"a set that cannot be read":   {map[string]string{"argocd/broken.yaml": "kind: ApplicationSet\nx: {{ .y }}\n"}, "generator"},
		"a name that leaves":          {map[string]string{appSetFile: strings.Replace(generated, "$values/{{path}}/values.yaml", "$values/{{up}}/values.yaml", 1), appFile: "name: grafana\nchart: grafana\nrepo: https://charts.example.com/grafana\nup: ../../outside\nversion: 7.3.0\n"}, "a values file is not a file of this repository"},
	} {
		t.Run(name, func(t *testing.T) {
			generatedRepo(t, one.files).nothing(t, one.reason, thisRepo...)
		})
	}
	t.Run("values behind a link", func(t *testing.T) {
		c := generatedRepo(t, nil)
		outside := filepath.Join(c.dir, "outside.yaml")
		writeFile(t, outside, "password: SUPERSECRET\n", 0o600)
		for _, dir := range []string{c.before, c.after} {
			if err := os.Remove(filepath.Join(dir, appValues)); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(dir, appValues)); err != nil {
				t.Fatal(err)
			}
		}
		c.nothing(t, "a values file is not a file of this repository", thisRepo...)
	})
}
