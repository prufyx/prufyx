// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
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
	if code != ExitUnknown || report.blocked("fixed-fields") || !report.done(t, "fixed-fields") || !report.done(t, "definitions") || report.Declared["plainFiles"] != true {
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
		"chart":        {"--old-chart", "a.tgz", "--new-chart", "b.tgz"},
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
	const want = "UNKNOWN: nothing found in the checks that were done.\nChecks done: manifests 3 of 3, chart not asked, application: nothing to ask (1 container with the same image and options).\n"
	if code != ExitUnknown || !strings.HasPrefix(stdout, want) || !strings.Contains(stdout, "not asked: no chart package was given") {
		t.Fatalf("%d\n%s\n%s", code, stdout, stderr)
	}
	_, report, out := compareForm(t, args...)
	for _, id := range []string{"kube-version", "values-schema", "dropped-values"} {
		if report.state(t, id) != "not asked" {
			t.Errorf("%s: %s\n%s", id, report.state(t, id), out)
		}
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

// ---- the chart packages --------------------------------------------------------

type tarEntry struct {
	name, body string
	kind       byte
	link       string
}

func chartFile(t *testing.T, name string, entries []tarEntry) string {
	t.Helper()
	var out bytes.Buffer
	zipped := gzip.NewWriter(&out)
	archive := tar.NewWriter(zipped)
	for _, entry := range entries {
		header := &tar.Header{Name: entry.name, Mode: 0o644, Size: int64(len(entry.body)), Typeflag: tar.TypeReg, Linkname: entry.link}
		if entry.kind != 0 {
			header.Typeflag, header.Size = entry.kind, 0
		}
		if err := archive.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if entry.kind == 0 {
			if _, err := archive.Write([]byte(entry.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// demoChart is a chart whose one template reads .Values.<read>.
func demoChart(t *testing.T, version, kubeVersion, read, schema string) string {
	t.Helper()
	meta := "apiVersion: v2\nname: demo\nversion: " + version + "\n"
	if kubeVersion != "" {
		meta += "kubeVersion: \"" + kubeVersion + "\"\n"
	}
	entries := []tarEntry{
		{name: "demo/Chart.yaml", body: meta},
		{name: "demo/values.yaml", body: read + ": default\n"},
		{name: "demo/templates/a.yaml", body: "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n  x: {{ .Values." + read + " }}\n"},
	}
	if schema != "" {
		entries = append(entries, tarEntry{name: "demo/values.schema.json", body: schema})
	}
	return chartFile(t, "demo-"+version+".tgz", entries)
}

func chartSides(t *testing.T, oldChart, newChart string) []string {
	t.Helper()
	return append(sides(t), append(compareTo(), "--old-chart", oldChart, "--new-chart", newChart)...)
}

func TestCompareChartKubeVersion(t *testing.T) {
	switchCompare(t)
	old := demoChart(t, "1.0.0", "", "foo", "")
	code, report, stdout := compareForm(t, chartSides(t, old, demoChart(t, "2.0.0", ">=1.35.0-0", "foo", ""))...)
	if code != ExitBlocked || !report.blocked("kube-version") || report.state(t, "kube-version") != "done" ||
		report.Headline != "BLOCKED: Helm refuses this step." || !strings.Contains(report.ChecksDone, "chart 1 of 3") {
		t.Fatalf("%d\n%s", code, stdout)
	}
	code, report, stdout = compareForm(t, chartSides(t, old, demoChart(t, "2.0.0", ">=1.20.0-0", "foo", ""))...)
	if code != ExitUnknown || report.findings("kube-version") != 0 || report.state(t, "kube-version") != "done" {
		t.Fatalf("admitted: %d\n%s", code, stdout)
	}
	// No constraint stated, or one that is not read: the check is not done.
	for _, constraint := range []string{"", "<1.30.0"} {
		code, report, stdout = compareForm(t, chartSides(t, old, demoChart(t, "2.0.0", constraint, "foo", ""))...)
		if code != ExitUnknown || report.state(t, "kube-version") != "not done" {
			t.Errorf("%q: %d\n%s", constraint, code, stdout)
		}
	}
}

func TestCompareChartValues(t *testing.T) {
	switchCompare(t)
	old := demoChart(t, "1.0.0", "", "foo", "")
	next := demoChart(t, "2.0.0", "", "bar", `{"type":"object","additionalProperties":false,"properties":{"bar":{}}}`)
	values := renderFile(t, "values.yaml", "foo: PRIVATE-VALUE\n")
	args := append(chartSides(t, old, next), "--helm-values", values, "--helm-values-complete")
	code, report, stdout := compareForm(t, args...)
	for _, id := range []string{"dropped-values", "values-schema"} {
		// Never a done check: the chart is read as text.
		if report.findings(id) != 1 || report.state(t, id) != "not done" {
			t.Errorf("%s: %d %q\n%s", id, report.findings(id), report.state(t, id), stdout)
		}
	}
	// A refused key blocks only when the values are declared complete; a value
	// no longer read never blocks.
	if report.blocked("dropped-values") || !report.blocked("values-schema") || report.Headline != "BLOCKED: Helm refuses this step." {
		t.Errorf("complete:\n%s", stdout)
	}
	for name, extra := range map[string][]string{
		"not declared complete": {"--helm-values", values},
		"two files":             {"--helm-values", values, "--helm-values", renderFile(t, "two.yaml", "bar: 1\n"), "--helm-values-complete"},
	} {
		code, other, out := compareForm(t, append(chartSides(t, old, next), extra...)...)
		if code != ExitUnknown || other.blocked("values-schema") || other.findings("values-schema") != 1 {
			t.Errorf("%s: %d\n%s", name, code, out)
		}
	}
	if code != ExitBlocked || strings.Contains(stdout, "PRIVATE-VALUE") || !strings.Contains(stdout, "foo") || report.Declared["helmValuesComplete"] != true {
		t.Fatalf("%d\n%s", code, stdout)
	}
	// The inputs carry the digest of both packages and of the values.
	var sidesSeen []string
	for _, input := range report.Inputs {
		sidesSeen = append(sidesSeen, input.Side)
	}
	for _, side := range []string{"old-chart", "new-chart", "helm-values"} {
		if !slices.Contains(sidesSeen, side) {
			t.Errorf("no input %s: %v", side, sidesSeen)
		}
	}
	_, report, stdout = compareForm(t, chartSides(t, old, next)...)

	for _, id := range []string{"dropped-values", "values-schema"} {
		if report.state(t, id) != "not done" || !strings.Contains(report.reasons(id), "--helm-values") || report.findings(id) != 0 {
			t.Errorf("no values, %s:\n%s", id, stdout)
		}
	}
	// A second values file is read by itself.
	second := renderFile(t, "more.yaml", "other: 1\n")
	_, report, stdout = compareForm(t, append(args, "--helm-values", second)...)
	if report.findings("dropped-values") != 1 {
		t.Errorf("two files:\n%s", stdout)
	}
}

func TestCompareChartRedact(t *testing.T) {
	switchCompare(t)
	old := demoChart(t, "1.0.0", "", "privatekey", "")
	next := demoChart(t, "2.0.0", "", "bar", "")
	values := renderFile(t, "private-values.yaml", "privatekey: PRIVATE-VALUE\n")
	for _, format := range []string{"human", "markdown", "json"} {
		code, stdout, stderr := compareRun(t, append(chartSides(t, old, next), "--helm-values", values, "--redact", "--format", format)...)
		if code != ExitUnknown || strings.Contains(stdout, "privatekey") || strings.Contains(stdout, "private-values") || strings.Contains(stdout, "PRIVATE-VALUE") {
			t.Errorf("%s: %d\n%s\n%s", format, code, stdout, stderr)
		}
	}
}

func TestCompareChartRefusesInput(t *testing.T) {
	switchCompare(t)
	good := demoChart(t, "1.0.0", "", "foo", "")
	values := renderFile(t, "values.yaml", "foo: 1\n")
	with := func(extra ...string) []string { return append(sides(t), append(compareTo(), extra...)...) }
	pair := func(bad string) []string { return with("--old-chart", good, "--new-chart", bad) }
	meta := tarEntry{name: "demo/Chart.yaml", body: "apiVersion: v2\nname: demo\nversion: 1.0.0\n"}
	writable := demoChart(t, "3.0.0", "", "foo", "")
	if err := os.Chmod(writable, 0o666); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link.tgz")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"old only":        with("--old-chart", good),
		"new only":        with("--new-chart", good),
		"values alone":    with("--helm-values", values),
		"complete alone":  with("--helm-values-complete"),
		"complete, none":  with("--old-chart", good, "--new-chart", good, "--helm-values-complete"),
		"not an archive":  pair(renderFile(t, "x.tgz", "text")),
		"missing":         pair(good + ".none"),
		"writable":        pair(writable),
		"symlink":         pair(link),
		"no Chart.yaml":   pair(chartFile(t, "a.tgz", []tarEntry{{name: "demo/values.yaml", body: "a: 1\n"}})),
		"symlink entry":   pair(chartFile(t, "b.tgz", []tarEntry{meta, {name: "demo/x", kind: tar.TypeSymlink, link: "/etc/passwd"}})),
		"hard link":       pair(chartFile(t, "c.tgz", []tarEntry{meta, {name: "demo/x", kind: tar.TypeLink, link: "demo/Chart.yaml"}})),
		"climbing path":   pair(chartFile(t, "d.tgz", []tarEntry{meta, {name: "demo/../../x", body: "a"}})),
		"two directories": pair(chartFile(t, "e.tgz", []tarEntry{meta, {name: "other/x", body: "a"}})),
		"twice":           pair(chartFile(t, "f.tgz", []tarEntry{meta, meta})),
		"no values file":  with("--old-chart", good, "--new-chart", good, "--helm-values", values+".none"),
	} {
		code, stdout, stderr := compareRun(t, args...)
		if code != ExitUsage || stdout != "" || stderr == "" {
			t.Errorf("%s: %d %q %q", name, code, stdout, stderr)
		}
	}
}

// A chart nested too deep for the parsers is not read: its checks are not
// done, and the manifest checks still answer.
func TestCompareChartTooDeep(t *testing.T) {
	switchCompare(t)
	good := demoChart(t, "1.0.0", "", "foo", "")
	meta := tarEntry{name: "demo/Chart.yaml", body: "apiVersion: v2\nname: demo\nversion: 2.0.0\nkubeVersion: \">=1.35.0\"\n"}
	for name, entry := range map[string]tarEntry{
		"template blocks":  {name: "demo/templates/a.yaml", body: strings.Repeat("{{ if .Values.a }}", 200) + strings.Repeat("{{ end }}", 200)},
		"template parens":  {name: "demo/templates/a.yaml", body: "{{ " + strings.Repeat("(", 200) + ".Values.a" + strings.Repeat(")", 200) + " }}"},
		"else chain":       {name: "demo/templates/a.yaml", body: "{{ if .Values.a }}" + strings.Repeat("{{ else if .Values.a }}", 200) + "{{ end }}"},
		"values flow":      {name: "demo/values.yaml", body: "a: " + strings.Repeat("[", 200) + strings.Repeat("]", 200) + "\n"},
		"values one line":  {name: "demo/values.yaml", body: strings.Repeat("- ", 400) + "a\n"},
		"schema":           {name: "demo/values.schema.json", body: strings.Repeat("{\"a\":", 200) + "1" + strings.Repeat("}", 200)},
		"subchart depends": {name: "demo/charts/x/templates/a.yaml", body: strings.Repeat("{{ with .Values.a }}", 200)},
	} {
		deep := chartFile(t, "deep.tgz", []tarEntry{meta, entry})
		code, report, stdout := compareForm(t, chartSides(t, good, deep)...)
		for _, id := range []string{"kube-version", "values-schema", "dropped-values"} {
			if report.state(t, id) != "not done" || report.findings(id) != 0 || !strings.Contains(report.reasons(id), "nested") {
				t.Errorf("%s, %s:\n%s", name, id, stdout)
			}
		}
		if code != ExitUnknown || report.state(t, "api-versions") != "done" {
			t.Errorf("%s: %d\n%s", name, code, stdout)
		}
	}
	values := renderFile(t, "values.yaml", "a: "+strings.Repeat("[", 200)+strings.Repeat("]", 200)+"\n")
	wantRefused(t, "deep values", append(chartSides(t, good, good), "--helm-values", values), "nested")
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
		!strings.Contains(report.ChecksDone, "application 1 of 1 image") || report.Headline != "BLOCKED: a reviewed rule stops this step." ||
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
	if !strings.Contains(stdout, "rule holds") || strings.Contains(stdout, "PASS") || strings.Contains(stdout, "BLOCKED") || !strings.HasPrefix(stdout, "UNKNOWN") {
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
	args := stepArgs(t, plain("0.41.0"), plain("0.42.4", thanosRemovedFlag))
	code, report, stdout := compareForm(t, args...)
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
		!strings.Contains(report.ChecksDone, "application 0 of 1 image") {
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
		for _, want := range []string{"Prometheus shop/main, image registry.example/prometheus:v1 to registry.example/prometheus:v2",
			"PRIVATE_SETTING", "ConfigMap shop/settings", "app.yaml"} {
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
