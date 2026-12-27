// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const (
	fluxRelease = "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata: {name: prom}\n"
	cronPatch   = "  - patch: |\n      apiVersion: batch/v1beta1\n      kind: CronJob\n      metadata: {name: nightly-report}\n    target: {kind: CronJob}\n"
)

// quietScan is the one-line upgrade over which the clean CronJob passes.
func quietScan(t *testing.T, knowledge Knowledge, contents map[string]string, extra ...string) Result {
	t.Helper()
	dir, _ := files(t, contents)
	var result Result
	inDir(t, dir, func() {
		command := args([]string{"."}, append([]string{"--from", "kubernetes=1.29.6", "--to", "kubernetes=1.30.4", "--kubelet-version-min", "1.29.6"}, extra...)...)
		result = mustScan(t, knowledge, command...)
	})
	return result
}

func unrenderedGaps(report scanreport.Report) []scanreport.Gap {
	var out []scanreport.Gap
	for _, gap := range report.Gaps {
		if strings.HasPrefix(gap.Detail, "not rendered, so what it deploys was not checked: ") {
			out = append(out, gap)
		}
	}
	return out
}

// TestScanDeployerObjectHoldsThePass: an object that says what is applied
// without being it keeps the served-API check from passing, and the gap names
// its file and a next step.
func TestScanDeployerObjectHoldsThePass(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	if result := quietScan(t, knowledge, map[string]string{"app.yaml": cronjobV1}); result.Exit != scanreport.ExitPass {
		t.Fatalf("baseline: exit %d gaps %v", result.Exit, gapReasons(result.Report))
	}
	for name, object := range map[string]string{
		"flux HelmRelease": fluxRelease,
		"flux Kustomization with patches": "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata: {name: apps}\nspec:\n  path: ./apps\n  patches:\n" +
			cronPatch,
		"HelmRelease with valuesFrom and postRenderers": fluxRelease + "spec:\n  valuesFrom: [{kind: ConfigMap, name: values}]\n  postRenderers:\n  - kustomize:\n      patches:\n" +
			"      - patch: |\n          apiVersion: batch/v1beta1\n          kind: CronJob\n          metadata: {name: nightly-report}\n        target: {kind: CronJob}\n",
		"argo Application with helm":   "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata: {name: prom}\nspec:\n  source: {chart: prometheus, helm: {values: 'a: 1'}}\n",
		"argo ApplicationSet":          "apiVersion: argoproj.io/v1alpha1\nkind: ApplicationSet\nmetadata: {name: apps}\n",
		"k3s HelmChart":                "apiVersion: helm.cattle.io/v1\nkind: HelmChart\nmetadata: {name: traefik}\n",
		"kustomize Kustomization":      "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: [app.yaml]\n",
		"kustomize Component":          "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\n",
		"HelmRelease as a List member": "apiVersion: v1\nkind: List\nitems:\n- {apiVersion: helm.toolkit.fluxcd.io/v2, kind: HelmRelease, metadata: {name: prom}}\n",
	} {
		t.Run(name, func(t *testing.T) {
			result := quietScan(t, knowledge, map[string]string{"app.yaml": cronjobV1, "deploy.yaml": object})
			gaps := unrenderedGaps(result.Report)
			if result.Exit != scanreport.ExitUnknown || result.Report.Verdict != scanreport.VerdictUnknown || len(gaps) != 1 || len(result.Report.Findings) != 0 {
				t.Fatalf("exit %d verdict %s gaps %v", result.Exit, result.Report.Verdict, gapReasons(result.Report))
			}
			gap := gaps[0]
			if gap.Component != kubernetesSlug || gap.Reason != scanreport.ReasonDocumentsNotEvaluated || !strings.HasSuffix(gap.Detail, `: "deploy.yaml"`) ||
				!strings.Contains(gap.Action, "helm template") || !strings.Contains(gap.Action, "kustomize build") || !strings.Contains(gap.Action, "scan the output") {
				t.Fatalf("gap %+v", gap)
			}
		})
	}
}

// TestScanObjectThatDeploysNothingElsePasses: an object of another group with
// one of the same kind names, and a source of charts, hold nothing.
func TestScanObjectThatDeploysNothingElsePasses(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	for name, object := range map[string]string{
		"HelmRepository":            "apiVersion: source.toolkit.fluxcd.io/v1\nkind: HelmRepository\nmetadata: {name: r}\n",
		"flux HelmChart":            "apiVersion: source.toolkit.fluxcd.io/v1\nkind: HelmChart\nmetadata: {name: c}\n",
		"Application of app.k8s.io": "apiVersion: app.example.org/v1\nkind: Application\nmetadata: {name: a}\n",
		"Component of another group": "apiVersion: example.org/v1\nkind: Component\n" +
			"metadata: {name: c}\n",
	} {
		t.Run(name, func(t *testing.T) {
			result := quietScan(t, knowledge, map[string]string{"app.yaml": cronjobV1, "other.yaml": object})
			if result.Exit != scanreport.ExitPass || len(unrenderedGaps(result.Report)) != 0 {
				t.Fatalf("exit %d gaps %v", result.Exit, gapReasons(result.Report))
			}
		})
	}
}

// TestScanOtherKustomizeAndChartFormsDoNotPass: forms the recogniser does not
// see are held by the gap of a document or a file that is not read.
func TestScanOtherKustomizeAndChartFormsDoNotPass(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	plain := "resources: [app.yaml]\npatches:\n" + cronPatch
	for name, extra := range map[string]map[string]string{
		"kustomization.yaml without a kind": {"kustomization.yaml": plain},
		"kustomization.yml without a kind":  {"kustomization.yml": plain},
		"Kustomization without a kind":      {"Kustomization": plain},
		"capital K without a kind":          {"Kustomization.yaml": plain},
		"Chart.yaml without a kind":         {"Chart.yaml": "apiVersion: v2\nname: app\nversion: 1.0.0\n"},
		"Chart.yaml with a kind":            {"Chart.yaml": "apiVersion: v2\nkind: Chart\nname: app\nversion: 1.0.0\n"},
		"chart archive":                     {"app-1.0.0.tgz": emptyArchive(t)},
	} {
		t.Run(name, func(t *testing.T) {
			contents := map[string]string{"app.yaml": cronjobV1}
			for file, content := range extra {
				contents[file] = content
			}
			result := quietScan(t, knowledge, contents)
			if result.Exit != scanreport.ExitUnknown || result.Report.Verdict != scanreport.VerdictUnknown {
				t.Fatalf("exit %d verdict %s", result.Exit, result.Report.Verdict)
			}
		})
	}
}

func emptyArchive(t *testing.T) string {
	t.Helper()
	var out bytes.Buffer
	zipped := gzip.NewWriter(&out)
	if err := tar.NewWriter(zipped).Close(); err != nil {
		t.Fatal(err)
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// TestScanDeployerObjectKeepsTheBlock: a removed API version in the plain
// manifests stays BLOCKED with the same findings beside a deployer object.
func TestScanDeployerObjectKeepsTheBlock(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	run := func(contents map[string]string) Result {
		dir, _ := files(t, contents)
		var result Result
		inDir(t, dir, func() {
			result = mustScan(t, knowledge, args([]string{"."}, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3")...)
		})
		return result
	}
	alone := run(map[string]string{"app.yaml": cronjobV1beta1})
	beside := run(map[string]string{"app.yaml": cronjobV1beta1, "release.yaml": fluxRelease})
	if alone.Exit != scanreport.ExitBlocked || beside.Exit != scanreport.ExitBlocked || beside.Report.Verdict != scanreport.VerdictBlocked {
		t.Fatalf("exit alone %d beside %d", alone.Exit, beside.Exit)
	}
	if !reflect.DeepEqual(alone.Report.Findings, beside.Report.Findings) {
		t.Fatalf("findings %+v\nwant %+v", beside.Report.Findings, alone.Report.Findings)
	}
	if len(unrenderedGaps(beside.Report)) != 1 || len(beside.Report.Gaps) != len(alone.Report.Gaps)+1 {
		t.Fatalf("gaps %v, alone %v", gapReasons(beside.Report), gapReasons(alone.Report))
	}
}

// TestScanDeployerGapNamesFiles: several files are counted within the text
// bound, and under --redact no path is written.
func TestScanDeployerGapNamesFiles(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	contents := map[string]string{"app.yaml": cronjobV1}
	for i := range 9 {
		contents[strings.Repeat("d", 60)+strconv.Itoa(i)+".yaml"] = fluxRelease + "---\n" + fluxRelease
	}
	gaps := unrenderedGaps(quietScan(t, knowledge, contents).Report)
	if len(gaps) != 1 || !strings.Contains(gaps[0].Detail, `0.yaml"`) || !strings.HasSuffix(gaps[0].Detail, " more file(s)") {
		t.Fatalf("gaps %+v", gaps)
	}
	result := quietScan(t, knowledge, map[string]string{"app.yaml": cronjobV1, "secret-team.yaml": fluxRelease}, "--redact")
	gaps = unrenderedGaps(result.Report)
	if result.Exit != scanreport.ExitUnknown || len(gaps) != 1 || !strings.Contains(gaps[0].Detail, "sha256:") || strings.Contains(string(jsonOf(t, result.Report)), "secret-team") {
		t.Fatalf("redacted: exit %d gaps %+v", result.Exit, gaps)
	}
	long := strings.Repeat("e", 250) + ".yaml"
	gaps = unrenderedGaps(quietScan(t, knowledge, map[string]string{"app.yaml": cronjobV1, long: fluxRelease}).Report)
	if len(gaps) != 1 || !strings.Contains(gaps[0].Detail, `"...e`) || !strings.HasSuffix(gaps[0].Detail, `.yaml"`) {
		t.Fatalf("long name: %+v", gaps)
	}
}

// TestScanDeployerObjectUnderFailOnBlocked: beside a Kubernetes object the
// deployer gap is an UNKNOWN like any other under --fail-on blocked (exit 0,
// which is not a pass); deployer objects alone in the input checked nothing,
// so the exit stays 11.
func TestScanDeployerObjectUnderFailOnBlocked(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	beside := quietScan(t, knowledge, map[string]string{"app.yaml": cronjobV1, "deploy.yaml": fluxRelease}, "--fail-on", "blocked")
	alone := quietScan(t, knowledge, map[string]string{"deploy.yaml": fluxRelease}, "--fail-on", "blocked")
	if len(unrenderedGaps(beside.Report)) != 1 || len(unrenderedGaps(alone.Report)) != 1 ||
		beside.Report.Verdict != scanreport.VerdictUnknown || alone.Report.Verdict != scanreport.VerdictUnknown {
		t.Fatalf("beside: verdict %s gaps %v; alone: verdict %s gaps %v", beside.Report.Verdict, gapReasons(beside.Report), alone.Report.Verdict, gapReasons(alone.Report))
	}
	if code := (Request{FailOn: FailOnBlocked}).ExitCode(beside.Report, beside.Exit); code != scanreport.ExitPass {
		t.Errorf("beside a Kubernetes object: exit %d under --fail-on blocked, want 0", code)
	}
	if !alone.Report.Summary.NothingChecked {
		t.Errorf("alone: nothingChecked is false, gaps %v", gapReasons(alone.Report))
	}
	if code := (Request{FailOn: FailOnBlocked}).ExitCode(alone.Report, alone.Exit); code != scanreport.ExitUnknown {
		t.Errorf("alone: exit %d under --fail-on blocked, want 11", code)
	}
}
