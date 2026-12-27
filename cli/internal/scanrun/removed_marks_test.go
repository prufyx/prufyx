// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// One rule for the marks of a template: a node file, a script that is searched
// as text, or a document of a manifest that holds a mark of a template
// anywhere, a comment included, is not read whole for the removed things, so
// the answer for what it sets is UNKNOWN and the gap names the file. The marks
// here are those the turn before left out: ERB, a directive of Terraform, a
// section of Mustache and a comment of Go with trim markers. The actions of Go
// and the statements and comments of Jinja are pinned beside T5, in
// TestTurnJinjaActionInCommentHoldsTheBlock.

// templateMarks are, for each engine, the comment that opens a block and the
// one that closes it.
var templateMarks = map[string][2]string{
	"ERB":                        {"# <% if legacy %>", "# <% end %>"},
	"a directive of Terraform":   {"# %{ if legacy }", "# %{ endif }"},
	"a section of Mustache":      {"# {{#legacy}}", "# {{/legacy}}"},
	"a comment of Go with trims": {"# {{- /* legacy", "# */ -}}"},
}

// TestTemplateMarksInCommentHoldTheBlock: in a manifest, lines of arguments
// that stand inside a comment with a mark of a template may be dropped or
// changed by a renderer. The document is read in part for the removed things:
// the flag does not block, and the gap names the file.
func TestTemplateMarksInCommentHoldTheBlock(t *testing.T) {
	t.Parallel()
	const args = "    args: [\"--insecure-port=8080\"]\n"
	for name, mark := range templateMarks {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pod := layoutServerHead + "    " + mark[0] + "\n" + args + "    " + mark[1] + "\n"
			wantUnknownNaming(t, turnScan(t, map[string]string{"pod.yaml": pod}, "1.23.17", "1.24.0", "official_upstream"), "pod.yaml", "--insecure-port")
		})
	}
}

// TestTemplateMarkInCommentHoldsItsDocumentOnly: in a manifest the hold is per
// document. In a file of two documents, the first with a mark of a template in
// a comment around its arguments and the second a plain document with the same
// flag and a plain comment, the first is read in part (a gap names the file and
// the line its apiVersion stands on, line 1) and the second still blocks: the
// finding stands on the second document alone, the one of index 1, whose
// apiVersion stands on line 13.
func TestTemplateMarkInCommentHoldsItsDocumentOnly(t *testing.T) {
	t.Parallel()
	const args = "    args: [\"--insecure-port=8080\"]\n"
	first := layoutServerHead + "    # <% if legacy %>\n" + args + "    # <% end %>\n"
	plain := strings.Replace(layoutServerHead, "name: kube-apiserver,", "name: kube-apiserver-plain,", 1) + "    # legacy port 8080\n" + args
	result := turnScan(t, map[string]string{"pod.yaml": first + "---\n" + plain}, "1.23.17", "1.24.0", "official_upstream")
	if got := refusedIDs(result.Report); result.Exit != scanreport.ExitBlocked || !slices.Equal(got, []string{"flag.kube-apiserver.insecure-port"}) {
		t.Fatalf("exit %d, findings %v\n%s", result.Exit, got, gapText(result.Report, ""))
	}
	for _, finding := range result.Report.Findings {
		if !scanreport.IsSeenRefusalRule(finding.RuleID) {
			continue
		}
		if len(finding.Locations) != 1 || finding.Locations[0].Document != 1 || finding.Locations[0].Line != 13 {
			t.Errorf("the finding stands on %+v, want the second document alone, line 13", finding.Locations)
		}
	}
	if !gapNames(result.Report, "not blocked", "pod.yaml\" line 1 /") {
		t.Errorf("the first document is not named as read in part:\n%s", gapText(result.Report, ""))
	}
}

// TestTemplateMarkInCommentKeepsTheAPIVersionBlock: the control. The rule holds
// the reading of the removed things alone, never the other checks of the scan:
// an object at a removed API version with a mark of a template in a comment
// still blocks on its API version, as before.
func TestTemplateMarkInCommentKeepsTheAPIVersionBlock(t *testing.T) {
	t.Parallel()
	hpa := "apiVersion: autoscaling/v2beta2\nkind: HorizontalPodAutoscaler\nmetadata: {name: web, namespace: default}\n" +
		"spec:\n  scaleTargetRef: {apiVersion: apps/v1, kind: Deployment, name: web}\n  # <% if legacy %>\n  minReplicas: 1\n  maxReplicas: 3\n" +
		"  metrics:\n  - type: Resource\n    resource: {name: cpu, target: {type: Utilization, averageUtilization: 80}}\n  # <% end %>\n"
	result := turnScan(t, map[string]string{"hpa.yaml": hpa}, "1.25.0", "1.26.0", "official_upstream")
	if got := refusedIDs(result.Report); result.Exit != scanreport.ExitBlocked || len(got) != 0 {
		t.Fatalf("exit %d, refused %v\n%s", result.Exit, got, gapText(result.Report, ""))
	}
}

// TestTemplateMarksInNodeFileCommentAreNamed: a node file known by its name and
// place with a mark of a template in a comment is not read whole: the answer is
// UNKNOWN, the gap names the file, and the exit stays 11 under --fail-on
// blocked. Green before the rule: a node file is held by any such mark today.
func TestTemplateMarksInNodeFileCommentAreNamed(t *testing.T) {
	t.Parallel()
	for name, mark := range templateMarks {
		for mode, extra := range map[string][]string{"default": nil, "fail-on blocked": {"--fail-on", "blocked"}} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				t.Parallel()
				file := mark[0] + "\nkubelet-arg:\n  - logtostderr=true\n" + mark[1] + "\n"
				wantUnknownNaming(t, turnScan(t, map[string]string{"k3s/config.yaml": file}, "1.25.16", "1.26.15", "k3s", extra...), "k3s/config.yaml", "--logtostderr")
			})
		}
	}
}

// TestTemplateMarkInScriptIsNamed: a script that is searched as text and holds
// a mark of a template anywhere, a comment included, is not read whole: the
// answer is UNKNOWN, the gap names the file, and the exit stays 11 under
// --fail-on blocked.
func TestTemplateMarkInScriptIsNamed(t *testing.T) {
	t.Parallel()
	script := "#!/bin/sh\n# <% if legacy %>\nexec kube-apiserver --insecure-port=0\n# <% end %>\n"
	for mode, extra := range map[string][]string{"default": nil, "fail-on blocked": {"--fail-on", "blocked"}} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			wantUnknownNaming(t, turnScan(t, map[string]string{"other.yaml": otherObject, "run.sh": script}, "1.23.17", "1.24.0", "official_upstream", extra...), "run.sh")
		})
	}
}
