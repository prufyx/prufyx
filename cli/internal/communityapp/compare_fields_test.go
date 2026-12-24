// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

const fieldsOld = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: shop
spec:
  replicas: 1
  selector: {matchLabels: {app: web}}
  template:
    metadata:
      labels: {app: web}
    spec:
      containers:
      - name: web
        image: registry.example/web:1.0.0
        ports:
        - {name: http, containerPort: 8080}
        readinessProbe: {httpGet: {path: /ready, port: 8080}}
        env:
        - {name: MODE, value: VALUE-FROM-THE-USER}
---
apiVersion: v1
kind: Service
metadata:
  name: web
  namespace: shop
spec:
  selector: {app: web}
  ports:
  - {port: 80, targetPort: 8080}
`

func fields(t *testing.T, edits ...[2]string) string {
	t.Helper()
	out := fieldsOld
	for _, edit := range edits {
		if !strings.Contains(out, edit[0]) {
			t.Fatalf("no %q", edit[0])
		}
		out = strings.Replace(out, edit[0], edit[1], 1)
	}
	return out
}

// A changed field is named by its field, and the report never says "nothing
// found" over two sides that differ.
func TestCompareNamesChangedFields(t *testing.T) {
	switchCompare(t)
	image := [2]string{"web:1.0.0", "web:2.0.0"}
	for name, tc := range map[string]struct {
		edits [][2]string
		want  []string
	}{
		"port and probes": {[][2]string{image, {"containerPort: 8080", "containerPort: 9090"}, {"path: /ready, port: 8080", "path: /ready, port: 9090"},
			{"        env:\n", "        livenessProbe: {tcpSocket: {port: 9090}}\n        startupProbe: {tcpSocket: {port: 9090}}\n        env:\n"}},
			[]string{"fields of Deployment shop/web: ", "container web: ports changed", "readinessProbe changed", "livenessProbe added", "startupProbe added"}},
		"what was silent": {[][2]string{image,
			{"        env:\n", "        securityContext: {readOnlyRootFilesystem: true}\n        volumeMounts: [{name: tmp, mountPath: /tmp}]\n        env:\n"},
			{"      containers:\n", "      volumes: [{name: tmp, emptyDir: {}}]\n      containers:\n"},
			{"value: VALUE-FROM-THE-USER}\n", "value: VALUE-FROM-THE-USER}\n        - {name: MORE, value: SECOND-VALUE}\n"},
			{"  replicas: 1\n", "  replicas: 2\n"},
			{"  name: web\n  namespace: shop\n", "  name: web\n  namespace: shop\n  annotations: {example.com/note: THIRD-VALUE}\n"}},
			[]string{"securityContext added", "volumeMounts added", "env changed", "volumes added", "spec.replicas changed", "example.com/note added"}},
		"removed probe":   {[][2]string{image, {"        readinessProbe: {httpGet: {path: /ready, port: 8080}}\n", ""}}, []string{"readinessProbe removed"}},
		"added container": {[][2]string{image, {"      containers:\n", "      containers:\n      - {name: side, image: \"registry.example/side:1.0.0\"}\n"}}, []string{"container side added"}},
		"a service port":  {[][2]string{image, {"targetPort: 8080", "targetPort: 9090"}}, []string{"fields of Service shop/web: spec.ports changed"}},
		"only a port":     {[][2]string{{"containerPort: 8080", "containerPort: 9090"}}, []string{"container web: ports changed"}},
		"an object more":  {[][2]string{image, {"---\n", "---\napiVersion: v1\nkind: ServiceAccount\nmetadata: {name: extra, namespace: shop}\n---\n"}}, []string{"new object: ServiceAccount shop/extra"}},
	} {
		_, stdout, code := opening(t, fieldsOld, fields(t, tc.edits...))
		if code != ExitUnknown || strings.Contains(stdout, "nothing found") || strings.Contains(stdout, "VALUE") {
			t.Errorf("%s: %d\n%s", name, code, stdout)
		}
		for _, want := range tc.want {
			if !strings.Contains(stdout, want) {
				t.Errorf("%s: no %q in\n%s", name, want, stdout)
			}
		}
	}
	// Redacted, no name of the user is shown.
	_, stdout, _ := opening(t, fieldsOld, fields(t, image, [2]string{"      containers:\n", "      containers:\n      - {name: sidecar-of-the-user, image: \"registry.example/side:1.0.0\"}\n"}), "--redact")
	if strings.Contains(stdout, "sidecar-of-the-user") || !strings.Contains(stdout, "fields of Deployment ") {
		t.Errorf("redacted:\n%s", stdout)
	}
	// Two sides without a difference still say what the checks found.
	_, stdout, _ = opening(t, fieldsOld, fieldsOld+"# new\n")
	if strings.Contains(stdout, "fields of ") || strings.Contains(stdout, "the two sides differ") {
		t.Errorf("same:\n%s", stdout)
	}
}

// With every application checked and nothing found by a rule, the line under
// the first one still does not say "nothing found" over a difference.
func TestCompareHeadlineOverADifference(t *testing.T) {
	switchCompare(t)
	old := thanosDeployment("0.41.0", "--tsdb.path=/a")
	next := thanosDeployment("0.42.4", "--tsdb.path=/a")
	_, report, stdout := compareForm(t, stepArgs(t, old, next, "--renders-include-crds")...)
	if !strings.Contains(report.ChecksDone, "applications 1 of 1") || strings.Contains(stdout, "nothing found") ||
		!strings.Contains(report.Headline, "the two sides differ") {
		t.Errorf("%s", stdout)
	}
}
