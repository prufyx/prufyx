// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// TestScanZeroKubernetesObjectsShowsNothingPassed: with no object evaluated no
// hop reads COVERED, no rule is listed as passed (those of the whole upgrade
// included), and every format says nothing was checked.
func TestScanZeroKubernetesObjectsShowsNothingPassed(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	for name, from := range map[string]string{"one hop": "1.29.6", "several hops": "1.24.17"} {
		t.Run(name, func(t *testing.T) {
			_, paths := files(t, map[string]string{"applyset.yaml": fooDoc})
			result := mustScan(t, knowledge, args(paths, "--from", "kubernetes="+from, "--to", "kubernetes=1.30.4", "--show-passes")...)
			report := result.Report
			if len(report.Passes) != 0 || report.Summary.Passes != 0 {
				t.Fatalf("passes over zero objects: %+v", report.Passes)
			}
			if len(report.Paths) != 1 || len(report.Paths[0].Hops) == 0 {
				t.Fatalf("paths %+v", report.Paths)
			}
			for _, hop := range report.Paths[0].Hops {
				if hop.Status != scanreport.HopPartial || !containsString(hop.Reasons, scanreport.ReasonDocumentsNotEvaluated) {
					t.Fatalf("hop %+v", hop)
				}
			}
			if !strings.HasPrefix(report.Headline, "UNKNOWN: nothing could be evaluated") {
				t.Fatalf("headline %q", report.Headline)
			}
			texts := map[string]string{"json": string(jsonOf(t, report))}
			texts["human"] = string(scanreport.Human(report, scanreport.HumanOptions{Verbose: true, ShowPasses: true}))
			markdown, err := scanreport.Render(report, "markdown", scanreport.RenderOptions{ShowPasses: true})
			if err != nil {
				t.Fatal(err)
			}
			texts["markdown"] = string(markdown)
			for format, text := range texts {
				if !strings.Contains(text, "nothing was checked for the Kubernetes upgrade") || !strings.Contains(text, noKubernetesObjectsStep) {
					t.Errorf("%s does not say nothing was checked:\n%s", format, text)
				}
				for _, banned := range []string{`"COVERED"`, ": COVERED", "checks passed", "check passed"} {
					if strings.Contains(text, banned) {
						t.Errorf("%s shows %q:\n%s", format, banned, text)
					}
				}
			}
		})
	}
}

// TestScanZeroKubernetesObjectsKeepsBlockedHop: a hop a declared kubelet
// version blocks stays BLOCKED; the hops beside it are PARTIAL with no pass.
func TestScanZeroKubernetesObjectsKeepsBlockedHop(t *testing.T) {
	t.Parallel()
	_, paths := files(t, map[string]string{"applyset.yaml": fooDoc})
	result := mustScan(t, kubeletKnowledge(t), kubeletArgs(paths, "--kubelet-version-min", "1.33.0")...)
	if result.Exit != scanreport.ExitBlocked || len(result.Report.Passes) != 0 || len(noObjectGaps(result.Report)) != 1 {
		t.Fatalf("exit %d passes %+v gaps %v", result.Exit, result.Report.Passes, gapReasons(result.Report))
	}
	blocked, partial := 0, 0
	for _, hop := range result.Report.Paths[0].Hops {
		switch hop.Status {
		case scanreport.HopBlocked:
			blocked++
		case scanreport.HopPartial:
			partial++
		default:
			t.Fatalf("hop %+v", hop)
		}
	}
	if blocked == 0 || partial == 0 {
		t.Fatalf("blocked %d partial %d: %+v", blocked, partial, result.Report.Paths[0].Hops)
	}
}

// TestScanZeroKubernetesObjectsInListAndBesideConfig: custom resources inside
// a v1 List, and a prufyx.yaml inside the scanned directory beside custom
// resources only, evaluate no Kubernetes object either.
func TestScanZeroKubernetesObjectsInListAndBesideConfig(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	list := "apiVersion: v1\nkind: List\nitems:\n- {apiVersion: foo.example.com/v1, kind: Foo, metadata: {name: a}}\n- {apiVersion: foo.example.com/v1, kind: Foo, metadata: {name: b}}\n"
	_, paths := files(t, map[string]string{"list.yaml": list})
	result := mustScan(t, knowledge, args(paths, "--from", "kubernetes=1.29.6", "--to", "kubernetes=1.30.4")...)
	if result.Exit != scanreport.ExitUnknown || len(noObjectGaps(result.Report)) != 1 || len(result.Report.Passes) != 0 {
		t.Fatalf("list: exit %d gaps %v", result.Exit, gapReasons(result.Report))
	}
	config := "apiVersion: prufyx.io/v1alpha1\nkind: ScanConfig\ncurrent: {kubernetes: 1.29.6}\ntarget: {kubernetes: 1.30.4}\ndeclarations:\n  kubernetes:\n    distribution: official_upstream\n    resourceScopeComplete: true\n    targetApplyRequired: true\n"
	dir, _ := files(t, map[string]string{"prufyx.yaml": config, "foo.yaml": fooDoc})
	inDir(t, dir, func() {
		result := mustScan(t, knowledge, ".", "--now", testNow, "--kubelet-version-min", "1.29.6")
		if result.Exit != scanreport.ExitUnknown || len(noObjectGaps(result.Report)) != 1 || len(result.Report.Passes) != 0 || len(result.Report.Gaps) != 1 {
			t.Fatalf("config beside: exit %d gaps %v", result.Exit, gapReasons(result.Report))
		}
		if len(result.Report.Omitted) != 1 || result.Report.Omitted[0].Reason != "CONFIG_DOCUMENT" {
			t.Fatalf("omitted %+v", result.Report.Omitted)
		}
	})
}
