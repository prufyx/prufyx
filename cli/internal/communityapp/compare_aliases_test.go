// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// anchored is compareDeployment with its labels written once, under an anchor.
func anchored(app string) string {
	return strings.NewReplacer("    matchLabels:\n      app: web\n", "    matchLabels: &labels\n      app: "+app+"\n",
		"      labels:\n        app: web\n", "      labels: *labels\n").Replace(compareDeployment)
}

// A render may hold anchors and aliases; scan keeps refusing them.
func TestCompareReadsAliases(t *testing.T) {
	switchCompare(t)
	code, report, stdout := compareForm(t, blockedArgs(t, anchored("web"), anchored("web2"))...)
	if code != ExitBlocked || !report.blocked("fixed-fields") || !report.done(t, "api-versions") {
		t.Fatalf("%d\n%s", code, stdout)
	}
	// An alias reads as what it names: no difference from the text written out.
	code, report, stdout = compareForm(t, blockedArgs(t, anchored("web"), compareDeployment)...)
	if code != ExitUnknown || report.findings("fixed-fields") != 0 || !report.done(t, "fixed-fields") {
		t.Errorf("written out: %d\n%s", code, stdout)
	}
	// An alias in a folder, and one as the whole selector.
	old := renderFolder(t, map[string]string{"a.yaml": anchored("web")})
	next := renderFolder(t, map[string]string{"a.yaml": anchored("web2")})
	code, report, stdout = compareForm(t, "--old", old, "--new", next, "--plain-files", "--cluster-matches-old", "--to", "kubernetes=1.34.0")
	if code != ExitBlocked {
		t.Errorf("folder: %d\n%s", code, stdout)
	}
	code, stdout, _ = bytesOfScan(t, renderFile(t, "scan.yaml", anchored("web")))
	if code != ExitUsage || stdout != "" {
		t.Errorf("scan read anchors: %d %.300q", code, stdout)
	}
}

func laughs() string {
	text := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n  l0: &l0 [x, x, x, x, x, x, x, x, x, x]\n"
	for level := 1; level <= 9; level++ {
		previous := "*l" + strconv.Itoa(level-1)
		text += "  l" + strconv.Itoa(level) + ": &l" + strconv.Itoa(level) + " [" + strings.Repeat(previous+", ", 9) + previous + "]\n"
	}
	return text
}

func TestCompareRefusesAliasAttacks(t *testing.T) {
	switchCompare(t)
	head := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n"
	// Ten thousand aliases of one long text are few nodes and much text.
	long := head + "  a: &a \"" + strings.Repeat("y", 1<<20) + "\"\n  b: [" + strings.Repeat("*a, ", 2000) + "*a]\n"
	deep := head + "  l0: &l0 [x]\n"
	for level := 1; level <= 100; level++ {
		deep += "  l" + strconv.Itoa(level) + ": &l" + strconv.Itoa(level) + " [*l" + strconv.Itoa(level-1) + "]\n"
	}
	good := renderFile(t, "good.yaml", compareDeployment)
	for name, tc := range map[string]struct{ text, want string }{
		"billion laughs": {laughs(), "expand past the bounds"},
		"long text":      {long, "expand past the bounds"},
		"deep":           {deep, "expand past the bounds"},
		"itself":         {head + "  a: &a [*a]\n", "refers to itself"},
		"itself, map":    {"apiVersion: v1\nkind: ConfigMap\nmetadata: &m\n  name: a\n  again: *m\n", "refers to itself"},
		"merge key":      {head + "  a: &a {b: c}\n  d:\n    <<: *a\n", "merge key"},
		"merge, braces":  {head + "  t: \"{{ x }}\"\n  d:\n    <<: {b: c}\n", "merge key"},
	} {
		start := time.Now()
		side := renderFile(t, "side.yaml", compareDeployment+"---\n"+tc.text)
		wantRefused(t, name, append([]string{"--old", good, "--new", side}, compareTo()...), tc.want)
		wantRefused(t, name+", folder", append([]string{"--old", good, "--new", renderFolder(t, map[string]string{"a.yaml": tc.text})}, compareTo()...), tc.want)
		if spent := time.Since(start); spent > 20*time.Second {
			t.Errorf("%s: %v", name, spent)
		}
	}
}

// Labels of a custom resource are no image or version field.
func TestCompareCustomResourceLabelsOnly(t *testing.T) {
	switchCompare(t)
	monitor := func(version, chart, image string) string {
		return `apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata:
  name: exporter
  namespace: mon
  labels:
    app.kubernetes.io/version: "` + version + `"
    helm.sh/chart: exporter-` + chart + `
  annotations:
    checksum/config: "` + chart + `"
spec:
  selector:
    matchLabels:
      app.kubernetes.io/version: "` + version + `"
  endpoints:
  - port: metrics
` + image
	}
	const sentence = "With your files this step changes only: version and chart labels and checksum annotations in 1 object."
	// The selector of the monitor stays as it is: labels alone differ.
	fixed := func(text string) string {
		return strings.NewReplacer("      app.kubernetes.io/version: \"v0.14.0\"\n", "      app: exporter\n",
			"      app.kubernetes.io/version: \"v0.15.0\"\n", "      app: exporter\n").Replace(text)
	}
	old, next := fixed(monitor("v0.14.0", "0.17.1", "")), fixed(monitor("v0.15.0", "0.18.0", ""))
	_, report, stdout := compareForm(t, stepArgs(t, old, next, "--renders-include-crds")...)
	if report.state(t, "application") != "nothing to ask" || strings.Contains(stdout, "image or version field") || !strings.Contains(stdout, sentence) {
		t.Errorf("labels only:\n%s", stdout)
	}
	_, human, _ := compareRun(t, stepArgs(t, old, next, "--renders-include-crds")...)
	if !strings.HasPrefix(human, sentence+"\nUNKNOWN: ") || !strings.Contains(human, "\nNot done: ") {
		t.Errorf("text:\n%s", human)
	}
	_, report, stdout = compareForm(t, stepArgs(t, monitor("v0.14.0", "0.17.1", "  version: \"1\"\n"), monitor("v0.15.0", "0.18.0", "  version: \"2\"\n"), "--renders-include-crds")...)
	if report.state(t, "application") != "not done" || !strings.Contains(report.reasons("application"), "image or version field") || strings.Contains(stdout, "changes only") {
		t.Errorf("spec version:\n%s", stdout)
	}
	// A selector, another field, or a Secret, whose data is not read: "only" is
	// not said.
	secret := "---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: s\ndata:\n  k: "
	for name, pair := range map[string][2]string{
		"selector": {monitor("v0.14.0", "0.17.1", ""), monitor("v0.15.0", "0.18.0", "")},
		"port":     {old, strings.Replace(next, "port: metrics", "port: other", 1)},
		"secret":   {old + secret + "YQ==\n", next + secret + "Yg==\n"},
	} {
		_, _, stdout := compareForm(t, stepArgs(t, pair[0], pair[1], "--renders-include-crds")...)
		if strings.Contains(stdout, "changes only") {
			t.Errorf("%s:\n%s", name, stdout)
		}
	}
}
