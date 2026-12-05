// SPDX-License-Identifier: AGPL-3.0-only

package scanrun_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
	"github.com/prufyx/prufyx/cli/internal/scanrun"
)

// TestCustomResourceRouteIgnoresClaimsOfRulesItDoesNotJudge: beside the rules
// over a project's custom-resource set, the engine returns the claims of the
// project's rules that read no fact of that set. A decided one used to stop
// the scan with an integrity failure. The route of the reviewed Velero pair
// stops on 1.17, which satisfies that rule, and must be reported exactly like
// the route of a pair the rule does not name.
func TestCustomResourceRouteIgnoresClaimsOfRulesItDoesNotJudge(t *testing.T) {
	knowledge, err := scanrun.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	shipped := false
	for _, rule := range knowledge.Rules("velero") {
		shipped = shipped || rule.Scope.ID == "velero.intermediate-1-17.1-18"
	}
	if !shipped {
		t.Skip("the embedded knowledge holds no rule for the reviewed Velero pair")
	}
	manifest := filepath.Join(t.TempDir(), "rendered.yaml")
	content := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: sample\n  namespace: default\n"
	if err := os.WriteFile(manifest, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	scan := func(from, to string) scanrun.Result {
		t.Helper()
		request, err := scanrun.ParseArgs([]string{manifest,
			"--from", "velero=" + from, "--to", "velero=" + to,
			"--distribution", "official_upstream", "--resource-scope-complete", "--target-api-apply-required",
			"--now", "2026-12-05T00:00:00Z"})
		if err != nil {
			t.Fatal(err)
		}
		result, err := scanrun.Run(request, scanrun.Options{Knowledge: knowledge})
		if err != nil {
			t.Fatalf("scan of velero %s -> %s: %v", from, to, err)
		}
		return result
	}
	route := func(result scanrun.Result) (from []string, statuses []string) {
		if len(result.Report.Paths) != 1 || result.Report.Paths[0].Gap != "" {
			t.Fatalf("paths: %+v", result.Report.Paths)
		}
		for _, hop := range result.Report.Paths[0].Hops {
			from = append(from, hop.From.String()+" -> "+hop.To.String())
			statuses = append(statuses, hop.Status)
		}
		return from, statuses
	}

	reviewed := scan("1.16.2", "1.18.0")
	control := scan("1.16.2", "1.18.1")
	if reviewed.Exit != scanreport.ExitUnknown || reviewed.Report.Verdict != scanreport.VerdictUnknown {
		t.Fatalf("the reviewed pair: exit %d, verdict %s; want an undecided scan", reviewed.Exit, reviewed.Report.Verdict)
	}
	reviewedFrom, reviewedStatuses := route(reviewed)
	controlFrom, controlStatuses := route(control)
	if len(reviewedFrom) == 0 || len(reviewedFrom) != len(controlFrom) {
		t.Fatalf("the reviewed pair plans %v, the control pair %v", reviewedFrom, controlFrom)
	}
	for i := range reviewedFrom {
		// The last hop ends at the target, so the two routes differ there only.
		if i < len(reviewedFrom)-1 && (reviewedFrom[i] != controlFrom[i] || reviewedStatuses[i] != controlStatuses[i]) {
			t.Fatalf("hop %d differs: %s (%s) and %s (%s)", i+1, reviewedFrom[i], reviewedStatuses[i], controlFrom[i], controlStatuses[i])
		}
	}
	if reviewedStatuses[len(reviewedStatuses)-1] != controlStatuses[len(controlStatuses)-1] {
		t.Fatalf("last hop status %s, the control pair's %s", reviewedStatuses[len(reviewedStatuses)-1], controlStatuses[len(controlStatuses)-1])
	}
	for _, finding := range reviewed.Report.Findings {
		if finding.RuleID == "velero.intermediate-1-17.1-18" {
			t.Fatalf("the route stops on 1.17, which satisfies the rule; it is not a finding: %+v", finding)
		}
	}
}
