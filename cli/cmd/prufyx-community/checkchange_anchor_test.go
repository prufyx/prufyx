// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// both writes a file into the folder before the change and into the one after.
func (c change) both(t *testing.T, file, old, new string) {
	t.Helper()
	for _, dir := range []string{c.before, c.after} {
		path := filepath.Join(dir, file)
		raw, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(raw), old) {
			t.Fatalf("%s does not hold %q: %v", file, old, err)
		}
		writeFile(t, path, strings.Replace(string(raw), old, new, 1), 0o600)
	}
}

const release = "apps/podinfo/release.yaml"

func (c change) helmValues(t *testing.T) string {
	t.Helper()
	raw, _ := os.ReadFile(filepath.Join(c.dir, "helm.values"))
	return string(raw)
}

func (c change) compares(t *testing.T) string {
	t.Helper()
	report, stderr, code := c.check(t, declared()...)
	if code != 11 || !strings.Contains(report, "Checks done:") || strings.Contains(stderr, "nothing was compared") {
		t.Fatalf("exit %d\n%s\n%s", code, report, stderr)
	}
	return report
}

func TestCheckChangeReadsAnchors(t *testing.T) {
	t.Run("in the release", func(t *testing.T) {
		c := twoFolders(t, "flux", fluxEdit)
		c.both(t, release, "  name: podinfo\n", "  name: &app podinfo\n")
		c.both(t, release, "releaseName: podinfo", "releaseName: *app")
		c.both(t, release, "replicaCount: 2", "replicaCount: &count 2\n    other: *count")
		if report := c.compares(t); !strings.Contains(report, "podinfo in apps, 6.5.0 -> 6.6.0") {
			t.Error(report)
		}
		if values := c.helmValues(t); !strings.Contains(values, "other: 2") || strings.Contains(values, "*count") {
			t.Errorf("values given to helm:\n%s", values)
		}
	})
	t.Run("in the values of the own chart", func(t *testing.T) {
		c := twoFolders(t, "ownchart", imageEdit)
		c.both(t, "charts/web/values.yaml", "replicaCount: 1", "replicaCount: &one 1\nspare: *one")
		c.compares(t)
	})
	t.Run("in the values beside a chart dependency", func(t *testing.T) {
		c := twoFolders(t, "umbrella", map[string][2]string{"charts/logging/Chart.yaml": {"version: 5.41.0", "version: 5.42.0"}})
		c.both(t, "charts/logging/values.yaml", "  replicas: 3", "  replicas: &n 3\n  readers: *n")
		c.compares(t)
		if values := c.helmValues(t); !strings.Contains(values, "readers: 3") {
			t.Errorf("values given to helm:\n%s", values)
		}
	})
}

// bomb is a mapping whose aliases, written out, are over every bound.
func bomb(indent string) string {
	var out strings.Builder
	out.WriteString(indent + "a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n")
	for i := 1; i < 9; i++ {
		previous := "*a" + strconv.Itoa(i-1)
		out.WriteString(indent + "a" + strconv.Itoa(i) + ": &a" + strconv.Itoa(i) + " [" + strings.Repeat(previous+", ", 9) + previous + "]\n")
	}
	return out.String()
}

func TestCheckChangeRefusesAnchors(t *testing.T) {
	for name, one := range map[string]struct{ old, new, reason string }{
		"alias bomb":         {"    replicaCount: 2\n", bomb("    "), "not plain YAML"},
		"alias to itself":    {"replicaCount: 2", "loop: &l [*l]", "not plain YAML"},
		"merge key":          {"replicaCount: 2", "base: &b {x: 1}\n    more: {<<: *b}", "not plain YAML"},
		"alias to nothing":   {"replicaCount: 2", "lost: *nowhere", "not plain YAML"},
		"duplicate by alias": {"replicaCount: 2", "&k key: 1\n    *k : 2", "not plain YAML"},
	} {
		t.Run(name, func(t *testing.T) {
			c := twoFolders(t, "flux", fluxEdit)
			c.both(t, release, one.old, one.new)
			c.unknown(t, one.reason, declared()...)
			if c.helmRan() {
				t.Error("helm ran")
			}
		})
	}
	// The changed version is used a second time: the step is more than one line.
	for name, edit := range map[string][][2]string{
		"the value":    {{`version: "`, `version: &v "`}, {"replicaCount: 2", "tag: *v"}},
		"its mapping":  {{"    spec:\n      chart:", "    spec: &s\n      chart:"}, {"replicaCount: 2", "copy: *s"}},
	} {
		t.Run("aliased "+name, func(t *testing.T) {
			c := twoFolders(t, "flux", fluxEdit)
			for _, e := range edit {
				c.both(t, release, e[0], e[1])
			}
			report, stderr, code := c.check(t, declared()...)
			if code != 11 || !strings.Contains(stderr, "nothing was compared") || c.helmRan() {
				t.Errorf("exit %d\n%s\n%s", code, report, stderr)
			}
		})
	}
	t.Run("alias bomb in a values file helm would read", func(t *testing.T) {
		c := twoFolders(t, "argo", argoEdit)
		writeFile(t, filepath.Join(c.before, "values/grafana.yaml"), bomb(""), 0o600)
		writeFile(t, filepath.Join(c.after, "values/grafana.yaml"), bomb(""), 0o600)
		c.unknown(t, "not plain YAML", append(declared(), "--repository-url", projectURL, "--branch", "main")...)
		if c.helmRan() {
			t.Error("helm ran")
		}
	})
}
