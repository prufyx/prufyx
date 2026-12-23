// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"regexp"
	"strings"
	"testing"
)

// promManifests is a Prometheus workload that mounts its configuration from the
// ConfigMap prom and, optionally, from one more volume.
func promManifests(version, extraMount, extraVolume string) string {
	return `apiVersion: apps/v1
kind: Deployment
metadata:
  name: prometheus
  namespace: mon
spec:
  template:
    spec:
      containers:
      - name: prometheus
        image: quay.io/prometheus/prometheus:v` + version + `
        args: ["--config.file=/etc/prometheus/prometheus.yml"]
        volumeMounts: [{name: cfg, mountPath: /etc/prometheus}` + extraMount + `]
      volumes: [{name: cfg, configMap: {name: prom}}` + extraVolume + `]
---
apiVersion: v1
kind: ConfigMap
metadata: {name: prom, namespace: mon}
data:
  prometheus.yml: |
    scrape_configs:
    - job_name: a
`
}

const unrelatedMount, unrelatedVolume = `, {name: extra, mountPath: /etc/extra}`, `, {name: extra, configMap: {name: unrelated-thing, optional: true}}`

// No rule applies to a step: no reason about a ConfigMap and no step to a tool
// that reads the configuration file only.
func TestCompareNoRuleNamesNoUnrelatedObject(t *testing.T) {
	switchCompare(t)
	_, report, stdout := compareForm(t, stepArgs(t, promManifests("2.55.1", unrelatedMount, unrelatedVolume), promManifests("3.0.1", unrelatedMount, unrelatedVolume))...)
	reasons := report.reasons("application")
	if report.state(t, "application") != "not done" || !strings.Contains(reasons, "no rule") || strings.Contains(reasons, "ConfigMap") ||
		strings.Contains(stdout, "promtool") || strings.Contains(report.Headline, "nothing found") {
		t.Errorf("%s", stdout)
	}
	// A rule applies: the file is not judged, and the ConfigMap that does not
	// hold the configuration file is not named.
	_, report, stdout = compareForm(t, stepArgs(t, promManifests("2.55.1", unrelatedMount, unrelatedVolume), promManifests("3.1.0", unrelatedMount, unrelatedVolume))...)
	reasons = report.reasons("application")
	if report.state(t, "application") != "not done" || report.findings("application") != 0 || strings.Contains(stdout, "rule holds") ||
		strings.Contains(reasons, "unrelated-thing") || !strings.Contains(reasons, "is in neither render") {
		t.Errorf("%s", stdout)
	}
}

var saysAll = regexp.MustCompile(`(?i)nothing found|not covered: nothing|not done: nothing`)

// While an application is not checked, the first line says so and no line reads
// as if everything had been covered.
func TestCompareFirstLineCountsUnchecked(t *testing.T) {
	switchCompare(t)
	changed := strings.Replace(compareDeployment, "web:1.0.0", "web:2.0.0", 1)
	for name, tc := range map[string]struct {
		old, next, first string
		extra            []string
	}{
		"no record":   {compareDeployment, changed, "UNKNOWN: 1 of 1 application NOT checked.", nil},
		"blocked":     {compareDeployment, compareChanged(), "BLOCKED: this step is refused by the API server. 1 of 1 application NOT checked.", []string{"--cluster-matches-old"}},
		"not all":     {compareDeployment, changed + customResource("Prometheus", "main", "  version: v3\n"), "UNKNOWN: NOT every application checked", nil},
		"no workload": {customResource("Widget", "w", "  a: 1\n"), customResource("Widget", "w", "  a: 2\n"), "UNKNOWN: NOT every application checked", nil},
	} {
		for _, format := range []string{"human", "markdown"} {
			args := append(stepArgs(t, tc.old, tc.next, append(tc.extra, "--renders-include-crds")...), "--format", format)
			_, stdout, stderr := compareRun(t, args...)
			first, _, _ := strings.Cut(strings.TrimPrefix(stdout, "# "), "\n")
			if !strings.HasPrefix(first, tc.first) || saysAll.MatchString(stdout) {
				t.Errorf("%s, %s:\n%s\n%s", name, format, stdout, stderr)
			}
		}
	}
	// Nothing changes in any image: the old words stay.
	_, stdout, _ := compareRun(t, stepArgs(t, compareDeployment, compareDeployment+"# new\n", "--renders-include-crds")...)
	if !strings.HasPrefix(stdout, "UNKNOWN: nothing found in the checks that were done.\n") || !strings.Contains(stdout, "Not covered: nothing.") {
		t.Errorf("%s", stdout)
	}
}

// The step for a definition of crds/ names no command: the plain server-side
// apply is refused after an ordinary install.
func TestCompareDefinitionStepNamesNoApply(t *testing.T) {
	switchCompare(t)
	old := compareDeployment + compareCRD("crds", compareOldVersion) + compareWidgets
	next := compareDeployment + compareCRD("crds", "") + compareWidgets
	_, stdout := steps(t, blockedArgs(t, old, next)...)
	if strings.Contains(stdout, "helm show crds") || strings.Contains(stdout, "--server-side -f") || strings.Contains(stdout, "--force-conflicts") ||
		!strings.Contains(stdout, "helm upgrade does not install or update it") || !strings.Contains(stdout, "upgrade notes") {
		t.Errorf("%s", stdout)
	}
}

// The dry run is printed with the limits that were seen.
func TestCompareDryRunLimits(t *testing.T) {
	switchCompare(t)
	_, stdout, _ := compareRun(t, stepArgs(t, compareDeployment, strings.Replace(compareDeployment, "web:1.0.0", "web:2.0.0", 1))...)
	for _, want := range []string{"kubectl apply --dry-run=server -f NEWFILE", "it changes nothing only with --dry-run=server",
		"no matches for kind", "Too long", "test pod", "does not catch everything the new version refuses", "does not mean changed"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("no %q in\n%s", want, stdout)
		}
	}
}

const webService = `---
apiVersion: v1
kind: Service
metadata:
  name: front
  namespace: shop
spec:
  selector:
    app: web
  ports: [{port: 80}]
`

// The step for a changed selector names the pod template labels and the Services
// that select them.
func TestCompareSelectorStepNamesLabelsAndServices(t *testing.T) {
	switchCompare(t)
	old := compareDeployment + webService
	next := compareChanged() + strings.Replace(webService, "app: web\n", "app: web2\n", 1)
	report, _ := steps(t, blockedArgs(t, old, next)...)
	action := report.actions("fixed-fields")
	for _, want := range []string{"the labels of the pod template", "(app)", "Service shop/front", "no endpoints", "already"} {
		if !strings.Contains(action, want) {
			t.Errorf("no %q in %q", want, action)
		}
	}
	report, _ = steps(t, append(blockedArgs(t, old, next), "--redact")...)
	if action = report.actions("fixed-fields"); strings.Contains(action, "shop/front") || strings.Contains(action, "(app)") {
		t.Errorf("redacted: %q", action)
	}
}

// A refused step is partly applied, and the top of the report says so.
func TestCompareRefusedIsPartlyApplied(t *testing.T) {
	switchCompare(t)
	_, stdout, _ := compareRun(t, stepArgs(t, compareDeployment, compareChanged(), "--cluster-matches-old")...)
	top, _, _ := strings.Cut(stdout, "\nChecks:")
	if !strings.Contains(top, "A refused upgrade can be partly applied") {
		t.Errorf("%s", stdout)
	}
	_, stdout, _ = compareRun(t, stepArgs(t, compareDeployment, compareDeployment+"# new\n")...)
	if strings.Contains(stdout, "partly applied") {
		t.Errorf("%s", stdout)
	}
}

const networkPolicy = `---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny
  namespace: shop
spec:
  podSelector: {}
`

// One object of a kind the fields table does not hold leaves the other objects
// checked; the check is never counted as done.
func TestCompareUnreadKindDoesNotSwitchTheCheckOff(t *testing.T) {
	switchCompare(t)
	old := compareDeployment + networkPolicy
	next := old + "# new\n"
	_, report, stdout := compareForm(t, stepArgs(t, old, next)...)
	if report.done(t, "fixed-fields") || report.state(t, "fixed-fields") != "done in part" || !strings.Contains(report.ChecksDone, "1 in part") {
		t.Errorf("%s", stdout)
	}
	_, human, _ := compareRun(t, stepArgs(t, old, next)...)
	for _, want := range []string{"Checked in part: fields that may not change", "Not covered: 1 NetworkPolicy", "- fields that may not change: done in part"} {
		if !strings.Contains(human, want) {
			t.Errorf("no %q in\n%s", want, human)
		}
	}
	if strings.Contains(human, "Not done: nothing.") || strings.Contains(human, "no check could be done") {
		t.Errorf("%s", human)
	}
	// The other objects are still judged.
	_, report, stdout = compareForm(t, stepArgs(t, old, compareChanged()+networkPolicy, "--cluster-matches-old")...)
	if !report.blocked("fixed-fields") {
		t.Errorf("%s", stdout)
	}
	// Nothing but such a kind: not done at all.
	_, report, stdout = compareForm(t, stepArgs(t, networkPolicy, networkPolicy+"# new\n")...)
	if report.state(t, "fixed-fields") != "not done" {
		t.Errorf("%s", stdout)
	}
}

// A key written twice under metadata.labels or metadata.annotations is read, the
// last one wins; every other repeated key is refused by file, key and line.
func TestCompareRepeatedKeys(t *testing.T) {
	switchCompare(t)
	twice := func(block, first, second string) string {
		return strings.Replace(compareDeployment, "  namespace: shop\n", "  namespace: shop\n  "+block+":\n    a.example/x: "+first+"\n    a.example/x: "+second+"\n", 1)
	}
	for _, block := range []string{"labels", "annotations"} {
		args := stepArgs(t, twice(block, "one", "two"), twice(block, "one", "two")+"# new\n", "--renders-include-crds")
		code, report, stdout := compareForm(t, args...)
		notes := strings.Join(report.Notes, "\n")
		if code != ExitUnknown || !report.done(t, "fixed-fields") || !strings.Contains(notes, "line 7") || !strings.Contains(notes, "new.yaml") || !strings.Contains(notes, "last") {
			t.Errorf("%s: %d\n%s", block, code, stdout)
		}
		_, _, stdout = compareForm(t, append(args, "--redact")...)
		if strings.Contains(stdout, "new.yaml") || strings.Contains(stdout, "a.example") {
			t.Errorf("redacted:\n%s", stdout)
		}
		// A folder names its file and the line in it.
		dir := renderFolder(t, map[string]string{"a.yaml": networkPolicy, "b.yaml": twice(block, "one", "two")})
		_, report, stdout = compareForm(t, "--old", dir, "--new", dir+"/b.yaml", "--to", "kubernetes=1.34.0")
		if notes = strings.Join(report.Notes, "\n"); !strings.Contains(notes, "b.yaml, line 7") {
			t.Errorf("folder:\n%s", stdout)
		}
	}
	good := renderFile(t, "good.yaml", compareDeployment)
	for name, text := range map[string]string{
		"spec":          strings.Replace(compareDeployment, "  selector:\n", "  replicas: 1\n  replicas: 2\n  selector:\n", 1),
		"data":          "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n  k: a\n  k: b\n",
		"metadata":      "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\n  name: b\n",
		"labels itself": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\n  labels: {a: b}\n  labels: {a: c}\n",
		"other labels":  "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\nlabels:\n  k: a\n  k: b\n",
		"folded":        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n  Kay: a\n  kay: b\n",
	} {
		file := renderFile(t, "bad.yaml", text)
		code, stdout, stderr := compareRun(t, append([]string{"--old", good, "--new", file}, compareTo()...)...)
		if code != ExitUsage || stdout != "" || !strings.Contains(stderr, "bad.yaml") || !strings.Contains(stderr, "line ") ||
			!strings.Contains(stderr, "written twice") || strings.Contains(stderr, "MiB") {
			t.Errorf("%s: %d %q", name, code, stderr)
		}
		code, _, stderr = compareRun(t, append([]string{"--old", good, "--new", file, "--redact"}, compareTo()...)...)
		if code != ExitUsage || strings.Contains(stderr, "bad.yaml") || strings.Contains(stderr, "kay") || !strings.Contains(stderr, "written twice") {
			t.Errorf("%s redacted: %d %q", name, code, stderr)
		}
	}
	// scan refuses the same file as before.
	code, stdout, stderr := bytesOfScan(t, renderFile(t, "scan.yaml", twice("labels", "one", "two")))
	if code != ExitUsage || stdout != "" || stderr == "" {
		t.Errorf("scan: %d %q", code, stderr)
	}
}

// Versions of the components with rules are read from the tags of the images
// compare knows.
func TestCompareVersionsFromImageTags(t *testing.T) {
	switchCompare(t)
	bare := func(image string, args ...string) string {
		out := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: receive\n  namespace: monitoring\nspec:\n  selector:\n    matchLabels: {app: r}\n" +
			"  template:\n    metadata:\n      labels: {app: r}\n    spec:\n      containers:\n      - name: thanos\n        image: " + image + "\n        args:\n        - receive\n"
		for _, arg := range args {
			out += "        - \"" + arg + "\"\n"
		}
		return out
	}
	old, next := "quay.io/thanos/thanos:v0.41.0", "quay.io/thanos/thanos:v0.42.4"
	args := stepArgs(t, bare(old), bare(next, thanosRemovedFlag))
	code, report, stdout := compareForm(t, args...)
	if code != ExitBlocked || !report.blocked("application") || !strings.Contains(stdout, "read from the image tag") {
		t.Fatalf("%d\n%s", code, stdout)
	}
	// The same declarations are accepted; other ones are refused.
	code, _, stdout = compareForm(t, append(args, "--from", "thanos=0.41.0", "--to", "thanos=0.42.4")...)
	if code != ExitBlocked {
		t.Errorf("same: %d\n%s", code, stdout)
	}
	for _, extra := range [][]string{{"--from", "thanos=0.40.0"}, {"--to", "thanos=0.43.0"}} {
		wantRefused(t, "contradiction "+extra[1], append(append([]string{}, args...), extra...), "image tag")
		code, _, stderr := compareRun(t, append(append(append([]string{}, args...), extra...), "--redact")...)
		if code != ExitUsage || strings.Contains(stderr, "quay.io") || strings.Contains(stderr, "receive") {
			t.Errorf("redacted: %d %q", code, stderr)
		}
	}
	// A tag that is no plain version, and an image compare does not know, are
	// not checked.
	for name, pair := range map[string][2]string{
		"suffix":  {old + "-debian-12", next + "-debian-12"},
		"short":   {"quay.io/thanos/thanos:v0.41", "quay.io/thanos/thanos:v0.42"},
		"latest":  {"quay.io/thanos/thanos:latest", next},
		"digest":  {old + "@sha256:" + strings.Repeat("a", 64), next + "@sha256:" + strings.Repeat("b", 64)},
		"unknown": {"registry.example/thanos:v0.41.0", "registry.example/thanos:v0.42.4"},
	} {
		code, report, stdout := compareForm(t, stepArgs(t, bare(pair[0]), bare(pair[1], thanosRemovedFlag))...)
		if code != ExitUnknown || report.findings("application") != 0 || report.state(t, "application") != "not done" ||
			strings.Contains(stdout, "read from the image tag") || !strings.Contains(report.Headline, "NOT checked") {
			t.Errorf("%s: %d\n%s", name, code, stdout)
		}
	}
}

// A repeated key that cannot be taken out line by line is refused, also under
// labels.
func TestCompareRepeatedKeysNotTakenOut(t *testing.T) {
	switchCompare(t)
	good := renderFile(t, "good.yaml", compareDeployment)
	for name, block := range map[string]string{
		"flow style": "  labels: {a: one, a: two}\n",
		"lone CR":    "  annotations:\n    a: \"x\ry\"\n    a: two\n",
		"one line":   "  labels:\n    ? a\n    : one\n    ? a\n    : two\n",
	} {
		file := renderFile(t, "bad.yaml", strings.Replace(compareDeployment, "  namespace: shop\n", "  namespace: shop\n"+block, 1))
		code, stdout, stderr := compareRun(t, append([]string{"--old", good, "--new", file}, compareTo()...)...)
		if code != ExitUsage || stdout != "" || !strings.Contains(stderr, "written twice") {
			t.Errorf("%s: %d %q", name, code, stderr)
		}
	}
}

// A version read from one image's tag is not used for a container whose own
// image does not name it.
func TestCompareTagOfAnotherContainerIsNotUsed(t *testing.T) {
	switchCompare(t)
	with := func(first, second string) string {
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: receive\n  namespace: monitoring\nspec:\n  template:\n    spec:\n      containers:\n" +
			"      - name: thanos\n        image: " + first + "\n        args: [receive]\n" +
			"      - name: sidecar\n        image: " + second + "\n        args: [sidecar, \"" + thanosRemovedFlag + "\"]\n"
	}
	old := with("quay.io/thanos/thanos:v0.41.0", "quay.io/thanos/thanos:latest")
	next := with("quay.io/thanos/thanos:v0.42.4", "quay.io/thanos/thanos:stable")
	_, report, stdout := compareForm(t, stepArgs(t, old, next)...)
	if !strings.Contains(report.reasons("application"), "container sidecar") || !strings.Contains(report.Headline, "NOT checked") {
		t.Errorf("%s", stdout)
	}
}

// Long lists of environment variable names are cut, and names that one side only
// sets come first.
func TestCompareEnvironmentNamesAreCut(t *testing.T) {
	switchCompare(t)
	with := func(names ...string) string {
		out := compareDeployment + "        env:\n"
		for _, name := range names {
			out += "        - {name: " + name + ", value: x}\n"
		}
		return out
	}
	var many []string
	for _, letter := range "ABCDEFGHIJKLMNOPQRSTUVWXY" {
		many = append(many, "SETTING_"+string(letter))
	}
	_, stdout, _ := compareRun(t, stepArgs(t, with(append(many, "ZZ_GONE")...), with(append(many, "ZZ_NEW")...))...)
	for _, want := range []string{"set by the old render only: ZZ_GONE", "set by the new render only: ZZ_NEW", "and 20 more"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("no %q in\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "SETTING_M") {
		t.Errorf("not cut:\n%s", stdout)
	}
}
