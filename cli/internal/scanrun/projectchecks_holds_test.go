// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const notRendered = "the input is not rendered"

// A kustomization or a chart file that is present and not read holds the
// blocker back, whatever the reason it was not read; so does an entry that may
// hide a second copy of an object.
func TestScanProjectCheckHoldsBesideWhatWasNotRead(t *testing.T) {
	t.Parallel()
	bundle := grafanaBundle(grafanaLegacyINI)
	nested := "apiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: List\n  items:\n  - apiVersion: v1\n    kind: ConfigMap\n    metadata: {name: grafana, namespace: monitoring}\n    data: {grafana.ini: \"[alerting]\\nenabled = false\\n\"}\n"
	for name, manifests := range map[string]map[string]string{
		"kustomization without kind, with a variable": {"a.yaml": bundle, "kustomization.yaml": "resources: [a.yaml]\nimages:\n- {name: grafana/grafana, newTag: \"${TAG}\"}\n"},
		"chart file with a variable":                  {"a.yaml": bundle, "Chart.yaml": "name: x\nversion: \"${VERSION}\"\n"},
		"nested list with a second ConfigMap":         {"a.yaml": bundle, "b.yaml": nested},
		"list without items":                          {"a.yaml": bundle, "b.yaml": "apiVersion: v1\nkind: List\nitems: []\n"},
	} {
		t.Run(name, func(t *testing.T) {
			requireUnread(t, projectScan(t, manifests, grafanaUpgrade...), notRendered, "prufyx check project --project grafana --effective-config FILE")
		})
	}
}

// directoryScan scans a directory holding the grafana bundle and what add puts
// beside it.
func directoryScan(t *testing.T, add func(dir string)) Result {
	t.Helper()
	dir, _ := files(t, map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI)})
	add(dir)
	result, err := scan(t, nil, append([]string{dir, "--now", projectCheckNow}, grafanaUpgrade...)...)
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, result.Report)
	return result
}

func TestScanProjectCheckHoldsBesideAKustomizationAWalkLeavesOut(t *testing.T) {
	t.Parallel()
	write := func(path string) {
		if err := os.WriteFile(path, []byte("resources: [a.yaml]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := func(dir, name string) {
		target := filepath.Join(t.TempDir(), "elsewhere.yaml")
		write(target)
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	for name, add := range map[string]func(string){
		"a file named Kustomization": func(dir string) { write(filepath.Join(dir, "Kustomization")) },
		"kustomization as a symlink": func(dir string) { link(dir, "kustomization.yaml") },
		"another symlink":            func(dir string) { link(dir, "more.yaml") },
	} {
		t.Run(name, func(t *testing.T) {
			requireUnread(t, directoryScan(t, add), notRendered, "prufyx check project --project grafana --effective-config FILE")
		})
	}
	// A file of another name that is left out holds nothing back.
	requireBlocked(t, directoryScan(t, func(dir string) { write(filepath.Join(dir, "notes.txt")) }), grafanaBlockRule)
}

// Every reason an entry was left out, and whether it holds the checks back.
func TestProjectCheckRenderedByOmissionReason(t *testing.T) {
	t.Parallel()
	of := func(display string, reason intake.Reason) intake.Workspace {
		return intake.Workspace{Omissions: []intake.Omission{{Source: intake.Source{Display: display, Item: -1}, Reason: reason}}}
	}
	for _, reason := range []intake.Reason{intake.ReasonTemplated, intake.ReasonUnparseable, intake.ReasonSymlinkNotFollowed, intake.ReasonNotRegularFile, intake.ReasonNestedList, intake.ReasonListShape} {
		if rendered(of("dir/x.yaml", reason)) {
			t.Errorf("%s does not hold", reason)
		}
	}
	reasons := []intake.Reason{intake.ReasonNotKubernetesShaped, intake.ReasonNotManifestName, intake.ReasonHiddenDirectorySkipped}
	for _, reason := range reasons {
		for _, name := range []string{"Chart.yaml", "kustomization.yaml", "kustomization.yml", "Kustomization"} {
			if rendered(of("dir/"+name, reason)) {
				t.Errorf("%s of %s does not hold", reason, name)
			}
		}
		if !rendered(of("dir/x.yaml", reason)) {
			t.Errorf("%s of another file holds", reason)
		}
	}
}

// A deployer object that carries kustomize patches changes what is applied.
func TestScanProjectCheckHoldsBesideDeployerPatches(t *testing.T) {
	t.Parallel()
	bundle := grafanaBundle(grafanaLegacyINI)
	flux := func(spec string) string {
		return "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata: {name: apps, namespace: flux-system}\nspec:\n  path: ./apps\n" + spec
	}
	argo := func(spec string) string {
		return "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata: {name: grafana, namespace: argocd}\nspec:\n" + spec
	}
	const patch = "patches:\n- target: {kind: ConfigMap, name: grafana}\n  patch: \"- {op: remove, path: /data}\"\n"
	at := func(n int) string { return indent(patch, n) }
	release := func(spec string) string {
		return "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata: {name: grafana, namespace: monitoring}\nspec:\n  interval: 5m\n" + spec
	}
	post := func(kustomize string) string { return "  postRenderers:\n  - kustomize:\n" + kustomize }
	for name, beside := range map[string]string{
		"helm release patches":         release(post(at(6))),
		"helm release strategic merge": release(post("      patchesStrategicMerge:\n      - {kind: ConfigMap}\n")),
		"helm release json 6902":       release(post("      patchesJson6902:\n      - {target: {kind: ConfigMap, name: grafana}, patch: []}\n")),
		"helm release second renderer": release("  postRenderers:\n  - kustomize: {images: []}\n  - kustomize:\n" + at(6)),

		"flux patches":               flux(at(2)),
		"flux strategic merge":       flux("  patchesStrategicMerge:\n  - {kind: ConfigMap}\n"),
		"argo source patches":        argo("  source:\n    path: apps\n    kustomize:\n" + at(6)),
		"argo second source patches": argo("  sources:\n  - {path: a}\n  - path: b\n    kustomize:\n" + at(6)),
	} {
		t.Run(name, func(t *testing.T) {
			requireUnread(t, projectScan(t, map[string]string{"a.yaml": bundle, "b.yaml": beside}, grafanaUpgrade...), notRendered, "prufyx check project --project grafana --effective-config FILE")
		})
	}
	for name, beside := range map[string]string{
		"flux without patches": flux("  prune: true\n"),
		"argo without patches": argo("  source:\n    path: apps\n    kustomize: {namePrefix: a-}\n"),
		"argo without source":  argo("  project: default\n"),

		"helm release without post renderers": strings.Replace(release("  values: {replicas: 2}\n"), "name: grafana", "name: podinfo", 1),
		"helm release without patches":        release(post("      images:\n      - {name: grafana/grafana, newTag: 11.0.0}\n")),
	} {
		t.Run(name, func(t *testing.T) {
			requireBlocked(t, projectScan(t, map[string]string{"a.yaml": bundle, "b.yaml": beside}, grafanaUpgrade...), grafanaBlockRule)
		})
	}
}

// Where no rule was evaluated, the report says that no project check was run.
func TestScanSaysNoProjectCheckWasRun(t *testing.T) {
	t.Parallel()
	check := func(t *testing.T, result Result, slug string) {
		t.Helper()
		requireUnread(t, result, "scan ran no project check of "+slug+" on this upgrade")
		if text := projectGapText(result.Report); strings.Contains(text, "only the project checks") || strings.Contains(text, "is not evaluated by scan yet") {
			t.Fatalf("gaps:\n%s", text)
		}
	}
	unrendered := map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI), "kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: [a.yaml]\n"}
	t.Run("airflow", func(t *testing.T) {
		check(t, projectScan(t, map[string]string{"a.yaml": listedConfigMap}, "--from", "airflow=3.0.6", "--to", "airflow=3.1.0"), "airflow")
	})
	t.Run("grafana beside a kustomization", func(t *testing.T) {
		check(t, projectScan(t, unrendered, grafanaUpgrade...), "grafana")
	})
	// The custom-resource versions are checked, so the line does not say that
	// nothing was.
	t.Run("a component whose custom resources are checked", func(t *testing.T) {
		result := projectScan(t, map[string]string{
			"a.yaml":             "apiVersion: k8s.mariadb.com/v1alpha1\nkind: MariaDB\nmetadata: {name: db, namespace: data}\nspec: {maxScale: {enabled: true}}\n",
			"kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: [a.yaml]\n",
		}, "--from", "mariadb-operator=25.8.4", "--to", "mariadb-operator=25.10.4")
		requireUnread(t, result, "scan ran no project check of mariadb-operator on this upgrade from 25.8.4 to 25.10.4 |")
	})
	t.Run("a listed component", func(t *testing.T) {
		_, paths := files(t, unrendered)
		result, err := scan(t, knownKnowledge{embeddedKnowledge(t)}, append(append(append([]string{}, paths...), "--now", projectCheckNow), grafanaUpgrade...)...)
		if err != nil {
			t.Fatal(err)
		}
		checkInvariants(t, result.Report)
		check(t, result, "grafana")
	})
}

// The reason for unrendered input is not cut, also beside the longest rule id.
func TestScanProjectCheckUnrenderedReasonIsWhole(t *testing.T) {
	t.Parallel()
	result := projectScan(t, map[string]string{
		"a.yaml":             "apiVersion: k8s.mariadb.com/v1alpha1\nkind: MariaDB\nmetadata: {name: db, namespace: data}\nspec: {maxScale: {enabled: true}}\n",
		"kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: [a.yaml]\n",
	}, "--from", "mariadb-operator=25.8.4", "--to", "mariadb-operator=25.10.4")
	requireUnread(t, result, unreadNotRendered)
}

// A blocker the trust policy leaves out is counted, also beside the Kubernetes
// run, which sets the counts of the report for what it left out itself.
func TestScanCountsAProjectRuleTheTrustPolicyLeavesOut(t *testing.T) {
	t.Parallel()
	// Only mechanical evidence is admitted: the reviewed Grafana rule is left
	// out, and so is a lead on the Kubernetes path. The path policy and the
	// line reviews are mechanical, so the Kubernetes upgrade is still planned.
	lead := basisRule("kubernetes.synthetic-lead.1-25-0-to-1-26-0", "lead", false)
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current", recordBasis: "mechanical", unchecked: true, synthetic: []string{lead}})
	_, paths := files(t, map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI) + "---\n" + cronjobV1})
	policyOf := func(extra ...string) scanreport.TrustPolicy {
		t.Helper()
		result, err := scan(t, knowledge, append(append(append([]string{}, paths...), "--now", testNow, "--require-basis", "mechanical"), extra...)...)
		if err != nil {
			t.Fatal(err)
		}
		checkInvariants(t, result.Report)
		if len(result.Report.Findings) != 0 || result.Report.TrustPolicy == nil {
			t.Fatalf("findings %v policy %+v", findingIDs(result.Report), result.Report.TrustPolicy)
		}
		if slices.Contains(extra, "grafana=11.0.0") && !strings.Contains(projectGapText(result.Report), "left out by --require-basis") {
			t.Fatalf("no gap names the rule left out:\n%s", projectGapText(result.Report))
		}
		return *result.Report.TrustPolicy
	}
	grafana := policyOf(grafanaUpgrade...)
	if grafana.ExcludedRules != 1 {
		t.Fatalf("grafana alone: %+v", grafana)
	}
	kubernetes := append([]string{"--from", "kubernetes=1.24.17", "--to", "kubernetes=1.30.4"}, declared...)
	alone := policyOf(kubernetes...)
	if alone.ExcludedLeadRules != 1 {
		t.Fatalf("the kubernetes upgrade leaves no lead out, so this test shows nothing: %+v", alone)
	}
	both := policyOf(append(append([]string{}, grafanaUpgrade...), kubernetes...)...)
	if both.ExcludedRules != alone.ExcludedRules+1 || both.ExcludedLeadRules != 1 {
		t.Fatalf("both: %+v, kubernetes alone: %+v", both, alone)
	}
}

// On an upgrade of several hops a project check speaks of the whole upgrade, not
// of the first hop. One hop stays as it is.
func TestScanProjectFindingOfSeveralHopsIsOfTheWholeUpgrade(t *testing.T) {
	t.Parallel()
	resource := "apiVersion: k8s.mariadb.com/v1alpha1\nkind: MariaDB\nmetadata: {name: db, namespace: data}\nspec: {maxScale: {enabled: true}}\n"
	several := projectScan(t, map[string]string{"a.yaml": resource}, "--from", "mariadb-operator=25.8.4", "--to", "mariadb-operator=25.10.4")
	requireBlocked(t, several, mariaMaxScaleRule)
	want := scanreport.HopRef{Index: 1, From: "25.8.4", To: "25.10.4", WholeUpgrade: true}
	if got := several.Report.Findings[0].Hop; got != want {
		t.Fatalf("hop %+v, want %+v", got, want)
	}
	one := projectScan(t, map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI)}, grafanaUpgrade...)
	requireBlocked(t, one, grafanaBlockRule)
	if hop := one.Report.Findings[0].Hop; hop.WholeUpgrade || hop.Index != 1 {
		t.Fatalf("hop %+v", hop)
	}
}
