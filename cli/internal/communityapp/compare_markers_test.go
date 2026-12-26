// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// Braces that are ordinary text of a rendered manifest: alert rule annotations,
// a dashboard, a script.
const compareOrdinaryText = `---
apiVersion: v1
kind: ConfigMap
metadata:
  name: dashboards
  namespace: shop
data:
  dashboard.json: |
    {"datasource": "${datasource}", "legendFormat": "{{pod}}"}
  run.sh: |
    echo ${HOME}
---
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  name: rules
  namespace: shop
spec:
  groups:
  - name: g
    rules:
    - alert: A
      expr: up == 0
      annotations:
        summary: "{{ $labels.x }} is down, {{ $value | humanize }}"
`

func TestCompareKeepsOrdinaryBraces(t *testing.T) {
	switchCompare(t)
	old := compareDeployment + compareOrdinaryText
	next := strings.Replace(old, "web:1.0.0", "web:2.0.0", 1)
	_, report, stdout := compareReport(t, old, old, next, compareDeclared...)
	for _, id := range []string{"fixed-fields", "images"} {
		check := report.Checks[checkOf(t, report, id)]
		if !check.Done {
			t.Errorf("%s not done: %v\n%s", id, check.Reasons, stdout)
		}
	}
	for _, reason := range report.Checks[checkOf(t, report, "api-versions")].Reasons {
		if strings.Contains(reason, "not read") || strings.Contains(reason, "left") {
			t.Errorf("api-versions: %s", reason)
		}
	}
}

// Each of these is not, or not wholly, rendered: the document is not read and
// every check over its render is not done.
func TestCompareDropsUnrendered(t *testing.T) {
	switchCompare(t)
	for name, extra := range map[string]string{
		"chart template, quoted":   "apiVersion: v1\nkind: Service\nmetadata:\n  name: s\nspec:\n  clusterIP: \"{{ .Values.ip }}\"\n",
		"half-rendered plain":      "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  a: x-{{ .Values.tag }}\n",
		"templated name":           "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: \"{{ x }}\"\n",
		"templated namespace":      "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\n  namespace: \"${NS}\"\n",
		"templated kind":           "apiVersion: v1\nkind: \"${KIND}\"\nmetadata:\n  name: c\n",
		"templated apiVersion":     "apiVersion: \"apps/${V}\"\nkind: Deployment\nmetadata:\n  name: c\n",
		"templated key":            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  \"${K}\": v\n",
		"plain substitution":       "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  x: ${HOME}\n",
		"unbalanced control":       "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  x: \"{{- if y }}a\"\n",
		"templated label of a set": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\n  labels:\n    a: \"${A}\"\n",
	} {
		next := compareDeployment + "---\n" + extra
		code, report, stdout := compareReport(t, compareDeployment, compareDeployment, next, compareDeclared...)
		if code != ExitUnknown {
			t.Errorf("%s: %d\n%s", name, code, stdout)
		}
		for _, check := range report.Checks {
			if check.Done {
				t.Errorf("%s: %s done over an unrendered document", name, check.ID)
			}
		}
	}
}

// A half-rendered plain image is read as text, and is no image reference.
func TestCompareHalfRenderedImage(t *testing.T) {
	switchCompare(t)
	next := strings.Replace(compareDeployment, "web:1.0.0", "web:${TAG}", 1)
	code, report, stdout := compareReport(t, compareDeployment, compareDeployment, next, compareDeclared...)
	if check := report.Checks[checkOf(t, report, "images")]; code != ExitUnknown || check.Done {
		t.Fatalf("%d\n%s", code, stdout)
	}
}

// A fixed field that holds template text is named and never taken as equal,
// nor as changed.
func TestCompareTemplateTextInFixedField(t *testing.T) {
	switchCompare(t)
	with := func(value string) string {
		return strings.Replace(compareDeployment, "    matchLabels:\n      app: web\n", "    matchLabels:\n      app: \""+value+"\"\n", 1)
	}
	for name, tc := range map[string][2]string{
		"equal":     {with("${APP}"), with("${APP}") + "# new\n"},
		"different": {with("web"), with("${APP}")},
		"removed":   {with("{{ x }}"), compareDeployment},
	} {
		code, report, stdout := compareReport(t, tc[0], tc[0], tc[1], compareDeclared...)
		check := report.Checks[checkOf(t, report, "fixed-fields")]
		if code != ExitUnknown || check.Done || len(check.Findings) != 0 ||
			!strings.Contains(strings.Join(check.Reasons, " "), "template text") ||
			!strings.Contains(strings.Join(check.Reasons, " "), "spec.selector") {
			t.Errorf("%s: %d\n%s", name, code, stdout)
		}
	}
}

// The rendered mode is of compare alone: scan leaves out a value of a chart
// template, which compare reads as text of a render. What scan itself reads as
// literal text (compareOrdinaryText) says nothing about that.
func TestCompareMarkersLeaveScanAlone(t *testing.T) {
	const chartText = "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: chart-text\ndata:\n  a: |\n    {{ .Values.x }}\n"
	path := renderFile(t, "render.yaml", compareDeployment+compareOrdinaryText+chartText)
	_, stdout, stderr := bytesOfScan(t, path)
	if !strings.Contains(stdout, `"reason":"TEMPLATED"`) {
		t.Fatalf("scan read a document it used to leave out:\n%s\n%s", stdout, stderr)
	}
}

func bytesOfScan(t *testing.T, path string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{"scan", path, "--to", "kubernetes=1.34.0", "--format", "json"}, &stdout, &stderr, "test")
	return code, stdout.String(), stderr.String()
}

func TestCompareEmptyAndEqualSides(t *testing.T) {
	switchCompare(t)
	good := compareDeployment
	other := compareChanged()
	for name, tc := range map[string]struct{ old, again, next, want string }{
		"old empty":    {"", good, other, "--old holds no object"},
		"old comments": {"# nothing\n---\n", good, other, "--old holds no object"},
		"new empty":    {good, good, "---\n", "--new holds no object"},
		"again empty":  {good, "---\n", other, "--old-again holds no object"},
		"nothing read": {good, good, "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ${N}\n", "--new holds no object"},
		"equal":        {good, good, good, "nothing to compare"},
	} {
		args := []string{"--old", renderFile(t, "old.yaml", tc.old), "--old-again", renderFile(t, "again.yaml", tc.again), "--new", renderFile(t, "new.yaml", tc.next)}
		code, stdout, stderr := compareRun(t, append(args, compareBase...)...)
		if code != ExitUsage || stdout != "" || !strings.Contains(stderr, tc.want) || strings.Contains(stderr, `"-"`) {
			t.Errorf("%s: %d %q %q", name, code, stdout, stderr)
		}
	}
}
