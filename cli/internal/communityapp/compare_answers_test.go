// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

const thanosDeclaredFrom, thanosDeclaredTo = "thanos=0.41.0", "thanos=0.42.4"

func thanosImage(image string, args ...string) string {
	return strings.Replace(thanosDeployment("0.41.0", args...), "quay.io/thanos/thanos:v0.41.0", image, 1)
}

// Two image texts that are no reference are still two different texts.
func TestCompareUnreadableImagesThatDiffer(t *testing.T) {
	switchCompare(t)
	old, next := thanosImage("\"${REGISTRY}/thanos:v0.30.0\""), thanosImage("\"${REGISTRY}/thanos:v0.39.0\"")
	for _, extra := range [][]string{nil, {"--redact"}} {
		_, report, stdout := compareForm(t, stepArgs(t, old, next, extra...)...)
		if report.state(t, "application") != "not done" || !strings.Contains(report.reasons("application"), "not an image reference") ||
			strings.Contains(report.ChecksDone, "nothing to ask") || strings.Contains(stdout, "REGISTRY") {
			t.Errorf("%v:\n%s", extra, stdout)
		}
	}
}

// A declared step is asked about although the image and options are written the
// same way: a mutable tag may name another program.
func TestCompareDeclaredStepWithSameImageText(t *testing.T) {
	switchCompare(t)
	text := thanosImage("quay.io/thanos/thanos:latest", thanosRemovedFlag)
	for name, extra := range map[string][]string{
		"both":    {"--from", thanosDeclaredFrom, "--to", thanosDeclaredTo},
		"to only": {"--to", "thanos=0.43.0"},
	} {
		_, report, stdout := compareForm(t, stepArgs(t, text, text+"# new\n", extra...)...)
		if report.state(t, "application") == "nothing to ask" || strings.Contains(report.ChecksDone, "nothing to ask") {
			t.Errorf("%s:\n%s", name, stdout)
		}
	}
	// Not asked about a step, the tag that can move is still not the same image.
	for name, extra := range map[string][]string{
		"not declared": nil,
		"same version": {"--from", "thanos=0.41.0", "--to", "thanos=0.41.0"},
	} {
		_, report, stdout := compareForm(t, stepArgs(t, text, text+"# new\n", extra...)...)
		if report.state(t, "application") != "not done" || report.findings("application") != 0 ||
			!strings.Contains(report.reasons("application"), "may change without the file changing") {
			t.Errorf("%s:\n%s", name, stdout)
		}
	}
}

func customResource(kind, name, spec string) string {
	return "---\napiVersion: example.io/v1\nkind: " + kind + "\nmetadata:\n  name: " + name + "\n  namespace: shop\nspec:\n" + spec
}

func TestCompareWorkloadsInCustomResources(t *testing.T) {
	switchCompare(t)
	rollout := func(arg string) string {
		return customResource("Rollout", "api", "  template:\n    spec:\n      containers:\n      - name: api\n        image: registry.example/api:1.0.0\n        args: [\""+arg+"\"]\n")
	}
	version := func(v string) string { return customResource("Prometheus", "main", "  version: "+v+"\n") }
	replicas := func(n string) string { return customResource("Widget", "w", "  replicas: "+n+"\n") }
	for name, tc := range map[string]struct{ old, next, object string }{
		"version field": {version("v2.55.1"), version("v3.0.0"), "Prometheus shop/main"},
		"pod template":  {rollout("--a"), rollout("--b"), "Rollout shop/api"},
		"new resource":  {"", version("v3.0.0"), "Prometheus shop/main"},
	} {
		_, report, stdout := compareForm(t, stepArgs(t, compareDeployment+tc.old, compareDeployment+tc.next)...)
		if report.state(t, "application") != "not done" || !strings.Contains(report.reasons("application"), tc.object) ||
			strings.Contains(report.ChecksDone, "nothing to ask") {
			t.Errorf("%s:\n%s", name, stdout)
		}
		_, _, stdout = compareForm(t, stepArgs(t, compareDeployment+tc.old, compareDeployment+tc.next, "--redact")...)
		if strings.Contains(stdout, "shop/") {
			t.Errorf("%s, redacted:\n%s", name, stdout)
		}
	}
	for name, tc := range map[string][2]string{
		"unchanged version":      {version("v2.55.1"), version("v2.55.1")},
		"unchanged pod template": {rollout("--a"), rollout("--a")},
		"other field":            {replicas("1"), replicas("2")},
	} {
		_, report, stdout := compareForm(t, stepArgs(t, compareDeployment+tc[0], compareDeployment+tc[1]+"# new\n")...)
		if report.state(t, "application") != "nothing to ask" {
			t.Errorf("%s:\n%s", name, stdout)
		}
	}
}

// The step of a container is the one its old image names; a declared version
// that says otherwise decides nothing about it.
func TestCompareOldTagDiffersFromDeclaredVersion(t *testing.T) {
	switchCompare(t)
	next := thanosDeployment("0.42.4", thanosRemovedFlag)
	// A plain tag of a known image that names another version is refused.
	wantRefused(t, "plain tag", stepArgs(t, thanosImage("quay.io/thanos/thanos:v0.39.0"), next,
		"--from", thanosDeclaredFrom, "--to", thanosDeclaredTo), "image tag")
	for _, tag := range []string{"0.39.0-debian-12", "v0.39"} {
		_, report, stdout := compareForm(t, stepArgs(t, thanosImage("quay.io/thanos/thanos:"+tag), next,
			"--from", thanosDeclaredFrom, "--to", thanosDeclaredTo)...)
		if report.state(t, "application") != "not done" || report.findings("application") != 0 ||
			!strings.Contains(report.reasons("application"), "tag of the old image") || strings.Contains(stdout, "rule holds") {
			t.Errorf("%s:\n%s", tag, stdout)
		}
	}
}

func TestCompareNamesConfigMapsOfOneSide(t *testing.T) {
	switchCompare(t)
	settings := func(name string) string {
		return compareDeployment + "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: " + name + "\n  namespace: shop\ndata:\n  app.yaml: x\n"
	}
	args := stepArgs(t, settings("settings-abc"), settings("settings-def"))
	_, stdout, _ := compareRun(t, args...)
	for _, want := range []string{"written by the old render only: ConfigMap shop/settings-abc", "written by the new render only: ConfigMap shop/settings-def"} {
		if !strings.Contains(stdout[strings.Index(stdout, "Not checked:"):], want) {
			t.Errorf("no %q:\n%s", want, stdout)
		}
	}
	_, stdout, _ = compareRun(t, append(args, "--redact")...)
	if strings.Contains(stdout, "settings-") {
		t.Errorf("redacted:\n%s", stdout)
	}
}

// --redact hides the names in field paths too.
func TestCompareRedactFieldPaths(t *testing.T) {
	switchCompare(t)
	configMap := func(value string) string {
		return compareDeployment + `---
apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
  namespace: shop
  labels:
    privatelabel: ` + value + `
  annotations:
    private.example/owner: ` + value + `
data:
  privatekey: ` + value + "\n"
	}
	args := []string{
		"--old", renderFile(t, "old.yaml", configMap("a")), "--old-again", renderFile(t, "again.yaml", configMap("b")),
		"--new", renderFile(t, "new.yaml", configMap("c")), "--to", "kubernetes=1.34.0", "--rendered-for", "1.34",
	}
	_, plain, _ := compareRun(t, args...)
	for _, want := range []string{"data.privatekey", "metadata.labels.privatelabel", "private.example/owner"} {
		if !strings.Contains(plain, want) {
			t.Fatalf("the field path %s is not reached:\n%s", want, plain)
		}
	}
	for _, format := range []string{"human", "markdown", "json"} {
		_, stdout, _ := compareRun(t, append(args, "--redact", "--format", format)...)
		for _, hidden := range []string{"privatekey", "privatelabel", "private.example"} {
			if strings.Contains(stdout, hidden) {
				t.Errorf("%s prints %q:\n%s", format, hidden, stdout)
			}
		}
	}
}

// Containers that are not written as a list are not seen, and the check says so.
func TestCompareContainersNotAList(t *testing.T) {
	switchCompare(t)
	mapped := strings.Replace(compareDeployment, "      - name: web\n        image: registry.example/web:1.0.0\n        args: [\"--token=VALUE-FROM-THE-USER\"]\n",
		"        name: web\n        image: registry.example/web:2.0.0\n", 1)
	for name, pair := range map[string][2]string{"new": {compareDeployment, mapped}, "old": {mapped, compareDeployment}, "both": {mapped, mapped + "# new\n"}} {
		_, report, stdout := compareForm(t, stepArgs(t, pair[0], pair[1])...)
		if report.state(t, "application") != "not done" || strings.Contains(report.ChecksDone, "nothing to ask") ||
			!strings.Contains(report.reasons("application"), "list") {
			t.Errorf("%s:\n%s", name, stdout)
		}
	}
}

// A mounted ConfigMap that neither render holds does not change: the answer
// says why the file is not judged, and claims no change.
func TestCompareMountedConfigMapNotInRenders(t *testing.T) {
	switchCompare(t)
	manifests := func(version string) string {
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
      volumes: [{name: cfg, configMap: {name: outside, optional: true}}]
`
	}
	for _, extra := range [][]string{nil, {"--redact"}} {
		_, report, stdout := compareForm(t, stepArgs(t, manifests("2.55.1"), manifests("3.1.0"), extra...)...)
		reasons := report.reasons("application")
		if report.state(t, "application") != "not done" || report.findings("application") != 0 || strings.Contains(stdout, "rule holds") ||
			!strings.Contains(reasons, "is mounted and is in neither render") || strings.Contains(reasons, "written or mounted changes") ||
			strings.Contains(reasons, "outside") == (extra != nil) {
			t.Errorf("%v:\n%s", extra, stdout)
		}
	}
}

func TestCompareIsInHelp(t *testing.T) {
	t.Setenv("PRUFYX_COLOR", "never")
	switchCompare(t)
	if code, out := helpOut(t); code != ExitOK || !strings.Contains(out, "\n  compare ") {
		t.Errorf("overview: %d\n%s", code, out)
	}
	for _, args := range [][]string{{"help", "compare"}, {"compare", "help"}, {"compare", "--help"}, {"compare", "-h"}} {
		code, out := helpOut(t, args...)
		if code != ExitOK || !strings.Contains(out, "Usage: prufyx compare") || strings.Contains(strings.ToLower(out), "pass") {
			t.Errorf("%v: %d\n%s", args, code, out)
		}
	}
	compareEnabled = false
	if _, out := helpOut(t); strings.Contains(out, "\n  compare ") {
		t.Errorf("switched off, overview:\n%s", out)
	}
	if code, _ := helpOut(t, "help", "compare"); code != ExitUsage {
		t.Errorf("switched off: %d", code)
	}
}
