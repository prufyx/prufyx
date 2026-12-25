// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// ---- the form ----------------------------------------------------------------

func compareTo(extra ...string) []string {
	return append([]string{"--to", "kubernetes=1.34.0", "--rendered-for", "1.34"}, extra...)
}

func wantRefused(t *testing.T, name string, args []string, want string) {
	t.Helper()
	code, stdout, stderr := compareRun(t, args...)
	if code != ExitUsage || stdout != "" || !strings.Contains(stderr, want) {
		t.Errorf("%s: %d %q %q", name, code, stdout, stderr)
	}
}

func TestCompareSameOldFileIsRefused(t *testing.T) {
	switchCompare(t)
	old, next := renderFile(t, "old.yaml", compareDeployment), renderFile(t, "new.yaml", compareChanged())
	wantRefused(t, "same file", append([]string{"--old", old, "--old-again", old, "--new", next, "--cluster-matches-old"}, compareTo()...), "--plain-files")
}

func TestComparePlainFiles(t *testing.T) {
	switchCompare(t)
	old, next := renderFile(t, "old.yaml", compareDeployment), renderFile(t, "new.yaml", compareChanged())
	base := []string{"--old", old, "--new", next, "--plain-files", "--to", "kubernetes=1.34.0"}
	code, report, stdout := compareForm(t, base...)
	if code != ExitUnknown || report.blocked("fixed-fields") || !report.done(t, "fixed-fields") || report.state(t, "definitions") != "nothing to compare" || report.Declared["plainFiles"] != true {
		t.Fatalf("not declared: %d\n%s", code, stdout)
	}
	code, report, stdout = compareForm(t, append(base, "--cluster-matches-old")...)
	if code != ExitBlocked || !report.blocked("fixed-fields") {
		t.Fatalf("declared: %d\n%s", code, stdout)
	}
	for name, extra := range map[string][]string{
		"again":        {"--old-again", renderFile(t, "again.yaml", compareDeployment)},
		"rendered for": {"--rendered-for", "1.34"},
		"crds":         {"--renders-include-crds"},
	} {
		wantRefused(t, name, append(slices.Clone(base), extra...), "--plain-files")
	}
	rendered := renderFile(t, "rendered.yaml", "---\n# Source: demo/templates/web.yaml\n"+compareDeployment)
	wantRefused(t, "a rendered file", []string{"--old", rendered, "--new", next, "--plain-files", "--to", "kubernetes=1.34.0"}, "# Source:")
}

// A rendered side whose Kubernetes version is not declared decides nothing about
// fields or API versions.
func TestCompareRenderedForIsRequired(t *testing.T) {
	switchCompare(t)
	code, report, stdout := compareForm(t, append(sides(t), "--to", "kubernetes=1.34.0", "--cluster-matches-old")...)
	if code != ExitUnknown || report.done(t, "fixed-fields") || report.done(t, "api-versions") || report.blocked("fixed-fields") || !strings.Contains(stdout, "--rendered-for") {
		t.Fatalf("%d\n%s", code, stdout)
	}
}

func TestCompareFrom(t *testing.T) {
	switchCompare(t)
	cron := func() []string {
		return []string{
			"--old", renderFile(t, "old.yaml", compareCronJob), "--old-again", renderFile(t, "again.yaml", compareCronJob),
			"--new", renderFile(t, "new.yaml", compareCronJob+"# new\n"), "--to", "kubernetes=1.25.0", "--rendered-for", "1.25", "--distribution", "official_upstream",
		}
	}
	code, report, stdout := compareForm(t, append(cron(), "--from", "kubernetes=1.24.3")...)
	if code != ExitBlocked || !report.blocked("api-versions") || report.Declared["from"] == nil {
		t.Fatalf("%d\n%s", code, stdout)
	}
	for name, extra := range map[string][]string{
		"old flag":        {"--current-kubernetes", "1.24"},
		"newer":           {"--from", "kubernetes=1.26.0"},
		"minor":           {"--from", "kubernetes=1.24"},
		"twice":           {"--from", "kubernetes=1.24.0", "--from", "kubernetes=1.23.0"},
		"no from for to":  {"--from", "thanos=0.41.0", "--from", "thanos=0.42.0"},
		"unknown project": {"--from", "istio=1.2.3"},
		"not a version":   {"--to", "thanos=latest"},
		"to twice":        {"--to", "thanos=0.42.0", "--to", "thanos=0.42.4"},
	} {
		if code, stdout, stderr := compareRun(t, append(cron(), extra...)...); code != ExitUsage || stdout != "" || stderr == "" {
			t.Errorf("%s: %d %q %q", name, code, stdout, stderr)
		}
	}
}

func TestCompareCountLine(t *testing.T) {
	switchCompare(t)
	args := []string{"--old", renderFile(t, "old.yaml", compareDeployment), "--old-again", renderFile(t, "again.yaml", compareDeployment),
		"--new", renderFile(t, "new.yaml", compareDeployment+"# new\n"), "--to", "kubernetes=1.34.0", "--rendered-for", "1.34", "--renders-include-crds"}
	code, stdout, stderr := compareRun(t, args...)
	const want = "With your files no object differs between the two sides.\nUNKNOWN: No application was checked: no image or option of a container changes.\n" +
		"Checks done: manifests 2 of 2 (no definitions to compare), application: nothing to ask (1 container with the same image and options).\n"
	if code != ExitUnknown || !strings.HasPrefix(stdout, want) || strings.Contains(stdout, "chart package") {
		t.Fatalf("%d\n%s\n%s", code, stdout, stderr)
	}
}

func (r compareFormJSON) state(t *testing.T, id string) string {
	t.Helper()
	for _, check := range r.Checks {
		if check.ID == id {
			return check.State
		}
	}
	t.Fatalf("no check %q", id)
	return ""
}

func (r compareFormJSON) reasons(id string) string {
	for _, check := range r.Checks {
		if check.ID == id {
			return strings.Join(check.Reasons, "\n")
		}
	}
	return ""
}

func (r compareFormJSON) findings(id string) int {
	for _, check := range r.Checks {
		if check.ID == id {
			return len(check.Findings)
		}
	}
	return 0
}

func TestCompareInputMessagesNameTheFile(t *testing.T) {
	switchCompare(t)
	good := renderFile(t, "good.yaml", compareDeployment)
	writable := renderFile(t, "writable.yaml", compareChanged())
	if err := os.Chmod(writable, 0o664); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, "writable", append([]string{"--old", good, "--new", writable}, compareTo()...), "chmod go-w")
	empty := renderFile(t, "nothing-inside.yaml", "---\n")
	wantRefused(t, "empty", append([]string{"--old", good, "--new", empty}, compareTo()...), "nothing-inside.yaml")
	code, _, stderr := compareRun(t, append([]string{"--old", good, "--new", empty, "--redact"}, compareTo()...)...)
	if code != ExitUsage || strings.Contains(stderr, "nothing-inside") {
		t.Errorf("redacted: %d %q", code, stderr)
	}
}

// ---- the application ------------------------------------------------------------

func thanosDeployment(version string, args ...string) string {
	out := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: receive
  namespace: monitoring
  labels:
    app.kubernetes.io/name: thanos
    app.kubernetes.io/version: "` + version + `"
spec:
  selector:
    matchLabels:
      app: receive
  template:
    metadata:
      labels:
        app: receive
        app.kubernetes.io/name: thanos
        app.kubernetes.io/version: "` + version + `"
    spec:
      containers:
      - name: thanos
        image: quay.io/thanos/thanos:v` + version + `
        args:
        - receive
`
	for _, arg := range args {
		out += "        - \"" + arg + "\"\n"
	}
	return out
}

const thanosRemovedFlag = "--shipper.ignore-unequal-block-size"

func stepArgs(t *testing.T, old, next string, extra ...string) []string {
	t.Helper()
	return append([]string{"--old", renderFile(t, "old.yaml", old), "--old-again", renderFile(t, "again.yaml", old),
		"--new", renderFile(t, "new.yaml", next), "--to", "kubernetes=1.34.0", "--rendered-for", "1.34"}, extra...)
}

func TestCompareApplicationRemovedFlag(t *testing.T) {
	switchCompare(t)
	old := thanosDeployment("0.41.0", "--tsdb.path=/a")
	next := "---\n# Source: thanos/templates/receive.yaml\n" + thanosDeployment("0.42.4", "--tsdb.path=/a", thanosRemovedFlag)
	code, report, stdout := compareForm(t, stepArgs(t, old, next)...)
	if code != ExitBlocked || !report.blocked("application") || report.state(t, "application") != "done" ||
		!strings.Contains(report.ChecksDone, "applications 1 of 1") || report.Headline != "BLOCKED: a rule stops this step." ||
		!strings.Contains(stdout, "thanos/templates/receive.yaml") {
		t.Fatalf("%d\n%s", code, stdout)
	}
	// Renders made for another Kubernetes version block nothing here either.
	args := stepArgs(t, old, next)
	args[slices.Index(args, "--rendered-for")+1] = "1.33"
	code, report, stdout = compareForm(t, args...)
	if code != ExitUnknown || report.blocked("application") || report.findings("application") != 1 {
		t.Fatalf("other version: %d\n%s", code, stdout)
	}
}

func TestCompareApplicationRuleHolds(t *testing.T) {
	switchCompare(t)
	_, stdout, _ := compareRun(t, stepArgs(t, thanosDeployment("0.41.0", "--tsdb.path=/a"), thanosDeployment("0.42.4", "--tsdb.path=/a"))...)
	if !strings.Contains(stdout, "rule holds") || strings.Contains(stdout, "PASS") || strings.Contains(stdout, "BLOCKED") || !strings.Contains(stdout, "\nUNKNOWN") {
		t.Fatalf("%s", stdout)
	}
}

// Without a version the step is unknown; the user may declare it, as in scan.
func TestCompareApplicationVersionDeclared(t *testing.T) {
	switchCompare(t)
	plain := func(version string, args ...string) string {
		text := thanosDeployment(version, args...)
		var out []string
		for _, line := range strings.Split(text, "\n") {
			if !strings.Contains(line, "app.kubernetes.io/version") {
				out = append(out, line)
			}
		}
		return strings.Join(out, "\n")
	}
	// An image of a repository compare does not know: its tag is not read.
	mirror := func(text string) string {
		return strings.Replace(text, "quay.io/thanos/thanos", "registry.example/mirror/thanos", 1)
	}
	args := stepArgs(t, plain("0.41.0"), plain("0.42.4", thanosRemovedFlag))
	code, report, stdout := compareForm(t, stepArgs(t, mirror(plain("0.41.0")), mirror(plain("0.42.4", thanosRemovedFlag)))...)
	if code != ExitUnknown || report.findings("application") != 0 || report.state(t, "application") != "not done" || !strings.Contains(report.reasons("application"), "--from thanos=") {
		t.Fatalf("not declared: %d\n%s", code, stdout)
	}
	code, report, stdout = compareForm(t, append(args, "--from", "thanos=0.41.0", "--to", "thanos=0.42.4")...)
	if code != ExitBlocked || !report.blocked("application") {
		t.Fatalf("declared: %d\n%s", code, stdout)
	}
}

func TestCompareApplicationNoRecord(t *testing.T) {
	switchCompare(t)
	next := strings.Replace(compareDeployment, "web:1.0.0", "web:2.0.0", 1)
	_, report, stdout := compareForm(t, stepArgs(t, compareDeployment, next)...)
	if report.state(t, "application") != "not done" || !strings.Contains(report.reasons("application"), "no record") ||
		!strings.Contains(report.ChecksDone, "applications 0 of 1") {
		t.Fatalf("%s", stdout)
	}
	// The same tag with other options is named as the same tag.
	next = strings.Replace(compareDeployment, "VALUE-FROM-THE-USER", "OTHER-VALUE", 1)
	_, report, stdout = compareForm(t, stepArgs(t, compareDeployment, next)...)
	if !strings.Contains(report.reasons("application"), "same tag") || strings.Contains(stdout, "OTHER-VALUE") || strings.Contains(stdout, "VALUE-FROM-THE-USER") {
		t.Fatalf("%s", stdout)
	}
}

// An image in a custom resource, environment variables and configuration files
// are named as not checked; no value is printed.
func TestCompareNamesWhatIsNotChecked(t *testing.T) {
	switchCompare(t)
	custom := func(tag, config, env string) string {
		return compareDeployment + "        env:\n        - name: PRIVATE_SETTING\n          value: " + env + `
---
apiVersion: monitoring.coreos.com/v1
kind: Prometheus
metadata:
  name: main
  namespace: shop
spec:
  image: registry.example/prometheus:` + tag + `
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
  namespace: shop
data:
  app.yaml: ` + config + "\n"
	}
	old, next := custom("v1", "SECRET-ONE", "SECRET-ENV"), custom("v2", "SECRET-TWO", "SECRET-ENV")
	for _, format := range []string{"human", "markdown", "json"} {
		_, stdout, stderr := compareRun(t, append(stepArgs(t, old, next), "--format", format)...)
		if strings.Contains(stdout, "registry.example/prometheus") {
			t.Errorf("%s prints the image of a custom resource:\n%s", format, stdout)
		}
		for _, want := range []string{"Prometheus shop/main, image field spec.image: changed", "PRIVATE_SETTING", "ConfigMap shop/settings", "app.yaml"} {
			if !strings.Contains(stdout, want) {
				t.Errorf("%s: no %q\n%s\n%s", format, want, stdout, stderr)
			}
		}
		if strings.Contains(stdout, "SECRET-") {
			t.Errorf("%s prints a value:\n%s", format, stdout)
		}
		_, stdout, _ = compareRun(t, append(stepArgs(t, old, next), "--format", format, "--redact")...)
		for _, hidden := range []string{"PRIVATE_SETTING", "registry.example", "shop/", "app.yaml", "SECRET-"} {
			if strings.Contains(stdout, hidden) {
				t.Errorf("%s, redacted, prints %q:\n%s", format, hidden, stdout)
			}
		}
	}
}

// The configuration-key rules are read from the mounted prometheus.yml.
func TestCompareApplicationPrometheusConfig(t *testing.T) {
	switchCompare(t)
	manifests := func(version, key string) string {
		return `apiVersion: apps/v1
kind: Deployment
metadata:
  name: prometheus
  namespace: mon
  labels:
    app.kubernetes.io/name: prometheus
    app.kubernetes.io/version: "v` + version + `"
spec:
  template:
    spec:
      containers:
      - name: prometheus
        image: quay.io/prometheus/prometheus:v` + version + `
        args: ["--config.file=/etc/prometheus/prometheus.yml"]
        volumeMounts: [{name: cfg, mountPath: /etc/prometheus}]
      volumes: [{name: cfg, configMap: {name: prom}}]
---
apiVersion: v1
kind: ConfigMap
metadata: {name: prom, namespace: mon}
data:
  prometheus.yml: |
    scrape_configs:
    - job_name: a
      ` + key + `: true
`
	}
	code, report, stdout := compareForm(t, stepArgs(t, manifests("2.55.1", "scrape_classic_histograms"), manifests("3.1.0", "scrape_classic_histograms"))...)
	if code != ExitBlocked || !report.blocked("application") {
		t.Fatalf("%d\n%s", code, stdout)
	}
	// The reader judges the file of the installed version. When the new render
	// writes another file, or mounts it another way, it says nothing about it.
	old := manifests("2.55.1", "scrape_classic_histograms")
	for name, tc := range map[string][2]string{
		"fixed in the new file":      {old, manifests("3.1.0", "always_scrape_classic_histograms")},
		"introduced in the new file": {manifests("2.55.1", "always_scrape_classic_histograms"), manifests("3.1.0", "scrape_classic_histograms")},
		"other mount":                {old, strings.Replace(manifests("3.1.0", "scrape_classic_histograms"), "name: cfg, mountPath: /etc/prometheus", "name: cfg, mountPath: /etc/other", 1)},
		"other volume":               {old, strings.Replace(manifests("3.1.0", "scrape_classic_histograms"), "configMap: {name: prom}", "configMap: {name: prom2}", 1)},
	} {
		code, report, stdout := compareForm(t, stepArgs(t, tc[0], tc[1])...)
		if code != ExitUnknown || report.findings("application") != 0 || report.state(t, "application") != "not done" || strings.Contains(stdout, "rule holds") {
			t.Errorf("%s: %d\n%s", name, code, stdout)
		}
	}
}
