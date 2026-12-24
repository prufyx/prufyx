// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const staticHelmfile = `repositories:
  - name: charts
    url: https://charts.example.com/grafana
helmDefaults:
  wait: true
---
releases:
  - name: grafana
    namespace: monitoring
    chart: charts/grafana
    version: 7.3.0
    values:
      - ./values/grafana.yaml
      - replicas: 3
`

const helmfilePath = "deploy/helmfile.yaml"

func helmfileRepo(t *testing.T, old, new string) change {
	t.Helper()
	text := staticHelmfile
	if old != "" {
		if !strings.Contains(text, old) {
			t.Fatalf("no %q", old)
		}
		text = strings.Replace(text, old, new, 1)
	}
	return repo(t, map[string]string{helmfilePath: text, "deploy/values/grafana.yaml": "persistence: true\n"},
		helmfilePath, "version: 7.3.0", "version: 7.4.0")
}

func TestCheckChangeReadsAStaticHelmfile(t *testing.T) {
	c := helmfileRepo(t, "", "")
	if report := c.named(t); !strings.Contains(report, "step: helmfile release, chart grafana from https://charts.example.com/grafana grafana in monitoring, 7.3.0 -> 7.4.0") {
		t.Error(report)
	}
	for _, want := range []string{"persistence: true", "replicas: 3"} {
		if values := c.helmValues(t); !strings.Contains(values, want) {
			t.Errorf("want %q in\n%s", want, values)
		}
	}
}

// The environments of a helmfile with no template give nothing to a release:
// the release is read and the report says they were not.
func TestCheckChangeReadsAHelmfileWithEnvironments(t *testing.T) {
	c := helmfileRepo(t, "helmDefaults:", "environments:\n  staging:\n  prod:\n    values:\n      - ./env/prod.yaml\n      - replicas: 9\n    secrets: [secrets.yaml]\n    kubeContext: prod\n    missingFileHandler: Warn\nhelmDefaults:")
	report := c.named(t)
	for _, want := range []string{"step: helmfile release", "environments of the helmfile are not read"} {
		if !strings.Contains(report, want) {
			t.Errorf("want %q in\n%s", want, report)
		}
	}
	if values := c.helmValues(t); strings.Contains(values, "replicas: 9") || !strings.Contains(values, "replicas: 3") {
		t.Errorf("values: %s", values)
	}
}

func TestCheckChangeRunsNoHelmfile(t *testing.T) {
	for name, one := range map[string]struct{ old, new, reason string }{
		"a template":                {"namespace: monitoring", "namespace: {{ .Environment.Name }}", "helmfile"},
		"a template in a value":     {"replicas: 3", "replicas: '{{ env \"N\" }}'", "helmfile"},
		"a command":                 {"    values:\n", "    hooks:\n      - {events: [prepare], command: sh}\n    values:\n", "helmfile"},
		"a post renderer":           {"  wait: true", "  postRenderer: ./run.sh", "helmfile"},
		"set":                       {"    values:\n", "    set: [{name: a, value: b}]\n    values:\n", "helmfile"},
		"secrets":                   {"    values:\n", "    secrets: [secrets.yaml]\n    values:\n", "helmfile"},
		"a templated environment":   {"helmDefaults:", "environments:\n  prod:\n    values: ['{{ env \"N\" }}']\nhelmDefaults:", "helmfile"},
		"an environment field":      {"helmDefaults:", "environments:\n  prod:\n    releases: []\nhelmDefaults:", "helmfile"},
		"a list of environments":    {"helmDefaults:", "environments: [prod]\nhelmDefaults:", "helmfile"},
		"a chosen release":          {"    values:\n", "    condition: a.enabled\n    values:\n", "helmfile"},
		"other helmfiles":           {"helmDefaults:", "helmfiles: [other.yaml]\nhelmDefaults:", "helmfile"},
		"not installed":             {"    values:\n", "    installed: false\n    values:\n", "helmfile"},
		"a values template file":    {"./values/grafana.yaml", "./values/grafana.yaml.gotmpl", "a values file is not a file of this repository"},
		"a values address":          {"./values/grafana.yaml", "https://example.com/v.yaml", "a values file is not a file of this repository"},
		"a values file outside":     {"./values/grafana.yaml", "../../outside.yaml", "a values file is not a file of this repository"},
		"an absolute values file":   {"./values/grafana.yaml", "/etc/hostname", "a values file is not a file of this repository"},
		"a values file that is not": {"./values/grafana.yaml", "./values/none.yaml", "a values file is not a file of this repository"},
		"a chart of a folder":       {"chart: charts/grafana", "chart: ./local/grafana", "not named exactly once"},
		"an unknown repository":     {"chart: charts/grafana", "chart: other/grafana", "not named exactly once"},
		"a password":                {"    url: https://charts.example.com/grafana", "    url: https://charts.example.com/grafana\n    password: SUPERSECRET", "private"},
	} {
		t.Run(name, func(t *testing.T) {
			helmfileRepo(t, one.old, one.new).nothing(t, one.reason)
		})
	}
	t.Run("values behind a link", func(t *testing.T) {
		c := helmfileRepo(t, "", "")
		outside := filepath.Join(c.dir, "outside.yaml")
		writeFile(t, outside, "password: SUPERSECRET\n", 0o600)
		for _, dir := range []string{c.before, c.after} {
			path := filepath.Join(dir, "deploy/values/grafana.yaml")
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, path); err != nil {
				t.Fatal(err)
			}
		}
		c.nothing(t, "a values file is not a file of this repository")
	})
	t.Run("the values change too", func(t *testing.T) {
		c := helmfileRepo(t, "", "")
		c.edit(t, "deploy/values/grafana.yaml", "true", "false")
		c.nothing(t, "changes more than the version")
	})
}
