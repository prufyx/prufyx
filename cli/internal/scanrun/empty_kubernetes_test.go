// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"reflect"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const (
	noKubernetesObjectsStep = "no object of the Kubernetes API groups in the input; add the manifests of your workloads"
	fooDoc                  = "apiVersion: foo.example.com/v1\nkind: Foo\nmetadata:\n  name: a\n  namespace: default\n"
)

// noObjectGaps are the gaps that name the ruled next step.
func noObjectGaps(report scanreport.Report) []scanreport.Gap {
	var gaps []scanreport.Gap
	for _, gap := range report.Gaps {
		if gap.Action == noKubernetesObjectsStep {
			gaps = append(gaps, gap)
		}
	}
	return gaps
}

// TestScanZeroKubernetesObjectsIsUnknown: a Kubernetes upgrade over custom
// resources alone evaluated nothing and is UNKNOWN with the next step named,
// on one hop, on several hops and without a current version.
func TestScanZeroKubernetesObjectsIsUnknown(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	route := "apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata: {name: a}\n"
	cases := map[string]struct {
		manifest string
		versions []string
	}{
		"one hop":       {fooDoc, []string{"--from", "kubernetes=1.29.6", "--to", "kubernetes=1.30.4"}},
		"several hops":  {fooDoc, []string{"--from", "kubernetes=1.24.17", "--to", "kubernetes=1.30.4"}},
		"target only":   {fooDoc, []string{"--to", "kubernetes=1.30.4"}},
		"reserved only": {route, []string{"--from", "kubernetes=1.29.6", "--to", "kubernetes=1.30.4"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, paths := files(t, map[string]string{"applyset.yaml": tc.manifest})
			// The one-step cases declare the kubelet they run; the long span
			// declares none and names each step's gap; without a current
			// version there is no step.
			versions := tc.versions
			if name == "one hop" || name == "reserved only" {
				versions = append(append([]string{}, versions...), "--kubelet-version-min", "1.29.6")
			}
			result := mustScan(t, knowledge, args(paths, versions...)...)
			report := result.Report
			if name == "several hops" {
				report = kubeletUndeclared(t, report, longSteps...)
			}
			if result.Exit != scanreport.ExitUnknown || report.Verdict != scanreport.VerdictUnknown {
				t.Fatalf("exit %d verdict %s gaps %v", result.Exit, report.Verdict, gapReasons(report))
			}
			gaps := noObjectGaps(report)
			if len(gaps) != 1 || gaps[0].Component != "kubernetes" || gaps[0].Reason != scanreport.ReasonDocumentsNotEvaluated || gaps[0].Hop != nil {
				t.Fatalf("gaps %+v", report.Gaps)
			}
			if name != "target only" && len(report.Gaps) != 1 {
				t.Fatalf("other gaps: %v", gapReasons(report))
			}
			for _, path := range report.Paths {
				if path.Jump == nil {
					continue
				}
				for _, hop := range path.Jump.Hops {
					if hop.Status == scanreport.JumpHopPass {
						t.Fatalf("a hop of a jump passed over nothing: %+v", hop)
					}
				}
			}
		})
	}
}

// TestScanZeroKubernetesObjectsFromConfig: the configuration file form gives
// the same answer.
func TestScanZeroKubernetesObjectsFromConfig(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	config := "apiVersion: prufyx.io/v1alpha1\nkind: ScanConfig\ninputs: [rendered/]\ncurrent: {kubernetes: 1.29.6}\ntarget: {kubernetes: 1.30.4}\ndeclarations:\n  kubernetes:\n    distribution: official_upstream\n    resourceScopeComplete: true\n    targetApplyRequired: true\n"
	dir, _ := files(t, map[string]string{"prufyx.yaml": config, "rendered/applyset.yaml": fooDoc})
	inDir(t, dir, func() {
		result := mustScan(t, knowledge, "--now", testNow)
		if result.Exit != scanreport.ExitUnknown || len(noObjectGaps(result.Report)) != 1 {
			t.Fatalf("exit %d gaps %v", result.Exit, gapReasons(result.Report))
		}
	})
}

// TestScanOneKubernetesObjectKeepsItsAnswer: one object of a Kubernetes API
// group beside custom resources is the answer of before, with the list of what
// was not evaluated. An alpha object is a Kubernetes object with its own gap,
// and an omitted document has its own gap: neither gets the zero-object one.
func TestScanOneKubernetesObjectKeepsItsAnswer(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	versions := []string{"--from", "kubernetes=1.24.17", "--to", "kubernetes=1.30.4"}
	_, paths := files(t, map[string]string{"applyset.yaml": cronjobV1 + "---\n" + fooDoc})
	mixed := mustScan(t, knowledge, args(paths, versions...)...)
	if mixed.Exit != scanreport.ExitUnknown || len(kubeletUndeclared(t, mixed.Report, longSteps...).Gaps) != 0 || len(mixed.Report.Findings) != 0 {
		t.Fatalf("mixed: exit %d gaps %v", mixed.Exit, gapReasons(mixed.Report))
	}
	want := "Kubernetes: 1 document of custom resources or kinds outside the Kubernetes API groups not evaluated: foo.example.com/v1 Foo (1)"
	found := false
	for _, omission := range mixed.Report.Omissions {
		found = found || omission == want
	}
	if !found {
		t.Fatalf("omissions %q", mixed.Report.Omissions)
	}
	for name, manifests := range map[string]map[string]string{
		"alpha":     {"applyset.yaml": "apiVersion: resource.k8s.io/v1alpha3\nkind: DeviceClass\nmetadata: {name: a}\n---\n" + fooDoc},
		"templated": {"applyset.yaml": fooDoc, "chart.yaml": templatedConfigMap},
	} {
		_, paths := files(t, manifests)
		result := mustScan(t, knowledge, args(paths, versions...)...)
		if rest := kubeletUndeclared(t, result.Report, longSteps...); result.Exit != scanreport.ExitUnknown || len(noObjectGaps(rest)) != 0 || len(rest.Gaps) == 0 {
			t.Fatalf("%s: exit %d gaps %v", name, result.Exit, gapReasons(result.Report))
		}
	}
}

// TestScanZeroKubernetesObjectsKeepsOtherComponent: the gap is the Kubernetes
// component's own. Another component's path and finding are what they are
// without the Kubernetes upgrade.
func TestScanZeroKubernetesObjectsKeepsOtherComponent(t *testing.T) {
	t.Parallel()
	knowledge := newCRDKnowledge(t)
	// Both scans read the same file, so the finding locations compare.
	_, paths := files(t, map[string]string{"kafka.yaml": kafkaV1beta2Doc})
	command := append(append([]string{}, paths...), "--now", testNow, "--from", "strimzi=0.51.0", "--to", "strimzi=1.0.0", "--resource-scope-complete")
	alone := mustScan(t, knowledge, command...)
	both := mustScan(t, knowledge, append(append([]string{}, command...),
		"--from", "kubernetes=1.29.6", "--to", "kubernetes=1.30.4", "--distribution", "official_upstream", "--target-api-apply-required")...)
	if both.Exit != scanreport.ExitBlocked || !reflect.DeepEqual(both.Report.Findings, alone.Report.Findings) {
		t.Fatalf("exit %d findings %+v", both.Exit, both.Report.Findings)
	}
	if !reflect.DeepEqual(strimziHop(t, both.Report), strimziHop(t, alone.Report)) {
		t.Fatalf("strimzi hop changed: %+v %+v", strimziHop(t, both.Report), strimziHop(t, alone.Report))
	}
	gaps := noObjectGaps(both.Report)
	if len(gaps) != 1 || gaps[0].Component != "kubernetes" || len(noObjectGaps(alone.Report)) != 0 {
		t.Fatalf("gaps %+v", both.Report.Gaps)
	}
}

// TestScanZeroKubernetesObjectsFailOn: nothing of the input was checked, so
// the default and --fail-on blocked exit 11 (blocked says why on standard
// error); only none reports the scan as 0 and says that it is not a pass.
func TestScanZeroKubernetesObjectsFailOn(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	_, paths := files(t, map[string]string{"applyset.yaml": fooDoc})
	result := mustScan(t, knowledge, args(paths, "--from", "kubernetes=1.29.6", "--to", "kubernetes=1.30.4")...)
	notes := map[string]string{
		FailOnBlocked: "prufyx: note: nothing of the input was checked, so --fail-on blocked keeps exit 11; only --fail-on none reports it as exit 0. Custom resources and chart values usually count only when declared complete (--resource-scope-complete, --helm-values-complete, or prufyx.yaml); declare only what is true",
		FailOnNone:    "prufyx: note: verdict UNKNOWN (exit 11) reported as exit 0 by --fail-on none; this is not a PASS",
	}
	for failOn, want := range map[string]int{FailOnUnknown: scanreport.ExitUnknown, FailOnBlocked: scanreport.ExitUnknown, FailOnNone: scanreport.ExitPass} {
		request, err := ParseArgs([]string{"--to", "kubernetes=1.30.4", "--fail-on", failOn})
		if err != nil {
			t.Fatal(err)
		}
		if got := request.ExitCode(result.Report, result.Exit); got != want {
			t.Errorf("--fail-on %s: exit %d, want %d", failOn, got, want)
		}
		if got := request.ExitNote(result.Report, result.Exit); got != notes[failOn] {
			t.Errorf("--fail-on %s: note %q, want %q", failOn, got, notes[failOn])
		}
	}
}
