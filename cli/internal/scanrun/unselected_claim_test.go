// SPDX-License-Identifier: AGPL-3.0-only

package scanrun_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
	"github.com/prufyx/prufyx/cli/internal/intake"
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
	const (
		ruleID       = "velero.intermediate-1-17.1-18"
		from, to     = "1.16.2", "1.18.0"
		controlTo    = "1.18.1"
		nowText      = "2026-12-05T00:00:00Z"
		manifestText = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: sample\n  namespace: default\n"
	)
	knowledge, err := scanrun.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(t.TempDir(), "rendered.yaml")
	if err := os.WriteFile(manifest, []byte(manifestText), 0o600); err != nil {
		t.Fatal(err)
	}

	// The scan has a decided claim to ignore only while the knowledge decides
	// that rule for the reviewed pair: its evidence is current at the pinned
	// time and the rule still names the pair. Otherwise this test would pass
	// without proving anything, so it skips.
	now, err := time.Parse(time.RFC3339, nowText)
	if err != nil {
		t.Fatal(err)
	}
	workspace, err := intake.Open([]string{manifest}, intake.Options{})
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := cncfprepare.PrepareCustomResourceVersions(workspace, "velero", from, to, true)
	if err != nil {
		t.Fatal(err)
	}
	evaluation, err := knowledge.Evaluate(cncfcheck.DefaultTrustPolicy(), "velero", []string{prepared.Fact}, prepared.Prepared.CanonicalInputJSON, now)
	if err != nil {
		t.Fatal(err)
	}
	decided := false
	for _, claim := range evaluation.Claims {
		decided = decided || (claim.RuleID == ruleID && claim.Status == "BLOCKED")
	}
	if !decided {
		t.Skip("the embedded knowledge does not decide " + ruleID + " for velero " + from + " -> " + to + " at " + nowText)
	}

	scan := func(from, to string) scanrun.Result {
		t.Helper()
		request, err := scanrun.ParseArgs([]string{manifest,
			"--from", "velero=" + from, "--to", "velero=" + to,
			"--distribution", "official_upstream", "--resource-scope-complete", "--target-api-apply-required",
			"--now", nowText})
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

	reviewed := scan(from, to)
	control := scan(from, controlTo)
	if reviewed.Exit != scanreport.ExitUnknown || reviewed.Report.Verdict != scanreport.VerdictUnknown {
		t.Fatalf("the reviewed pair: exit %d, verdict %s; want an undecided scan", reviewed.Exit, reviewed.Report.Verdict)
	}
	reviewedHops, reviewedStatuses := route(reviewed)
	controlHops, controlStatuses := route(control)
	if len(reviewedHops) < 2 || len(reviewedHops) != len(controlHops) {
		t.Fatalf("the reviewed pair must plan at least two hops, through 1.17; it plans %v, the control pair %v", reviewedHops, controlHops)
	}
	// The premise of the whole test: the route stops on the line the rule
	// names, which satisfies the rule, so the scan has nothing to report.
	stopsOnLine := false
	last := len(reviewed.Report.Paths[0].Hops) - 1
	for _, hop := range reviewed.Report.Paths[0].Hops[:last] {
		stopsOnLine = stopsOnLine || lineOf(hop.To) == "1.17"
	}
	if !stopsOnLine {
		t.Fatalf("the route of the reviewed pair must stop on line 1.17: %v", reviewedHops)
	}
	for i := range reviewedHops {
		// The two routes differ only in where the last hop ends.
		if i < len(reviewedHops)-1 && (reviewedHops[i] != controlHops[i] || reviewedStatuses[i] != controlStatuses[i]) {
			t.Fatalf("hop %d differs: %s (%s) and %s (%s)", i+1, reviewedHops[i], reviewedStatuses[i], controlHops[i], controlStatuses[i])
		}
	}
	if last := len(reviewedStatuses) - 1; reviewedStatuses[last] != controlStatuses[last] {
		t.Fatalf("last hop status %s, the control pair's %s", reviewedStatuses[last], controlStatuses[last])
	}
	for _, finding := range reviewed.Report.Findings {
		if finding.RuleID == ruleID {
			t.Fatalf("the route stops on 1.17, which satisfies the rule; it is not a finding: %+v", finding)
		}
	}
}

// lineOf returns the minor line of a hop end, which is a release version or
// a whole line.
func lineOf(end scanreport.Endpoint) string {
	first, rest, found := strings.Cut(end.String(), ".")
	if !found {
		return first
	}
	second, _, _ := strings.Cut(rest, ".")
	return first + "." + second
}
