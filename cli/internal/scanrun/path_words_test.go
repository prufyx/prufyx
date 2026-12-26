// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// A family or stepwise line that rests on custom-resource versions alone says
// so on the line, whenever no reviewed path policy covers the step.

const pathWords = "custom-resource versions only; the upgrade itself is not decided"

// summaryLines are the family and stepwise result lines of a rendered report.
func summaryLines(rendered string) []string {
	var out []string
	for _, line := range strings.Split(rendered, "\n") {
		for _, mark := range []string{": UNKNOWN. The direct step from ", ": PASS within ", ": BLOCKED within ", "on the stepwise path", "STEPWISE\\_PASS, every hop", "STEPWISE_PASS, every hop", "hop of the stepwise path is not decided"} {
			if strings.Contains(line, mark) {
				out = append(out, line)
				break
			}
		}
	}
	return out
}

func TestScanSaysTheUpgradePathIsNotChecked(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		slug, from, to string
		lines          int
		want           string
	}{
		{"volcano", "1.12.0", "1.13.0", 1, "PASS within"},
		{"kubemod", "0.17.0", "0.18.0", 1, "PASS within"},
		{"kubemod", "0.19.1", "0.20.0", 1, "PASS within"},
		{"volcano", "1.13.5", "1.15.3", 1, "not decided"},
		// Longhorn does not allow this direct step: both hops are decided,
		// and the jump itself is given no pass word.
		{"longhorn", "1.11.3", "1.13.1", 3, "is not allowed by Longhorn"},
	} {
		result, report := passLimitScan(t, settingsDoc, test.slug, test.from, test.to)
		if result.Exit != 11 || result.Report.Verdict != scanreport.VerdictUnknown {
			t.Errorf("%s %s -> %s: verdict %s exit %d", test.slug, test.from, test.to, result.Report.Verdict, result.Exit)
		}
		human := string(scanreport.Human(result.Report, scanreport.HumanOptions{}))
		markdown := string(scanreport.Markdown(result.Report, scanreport.MarkdownOptions{}))
		if !strings.Contains(human, test.want) {
			t.Errorf("%s %s -> %s: no %q line:\n%s", test.slug, test.from, test.to, test.want, human)
		}
		for surface, rendered := range map[string]string{"text": human, "markdown": markdown} {
			lines := summaryLines(rendered)
			if len(lines) < test.lines {
				t.Errorf("%s %s -> %s: %s has %d summary lines, want %d:\n%s", test.slug, test.from, test.to, surface, len(lines), test.lines, rendered)
			}
			for _, line := range lines {
				if strings.Count(line, pathWords) != 1 {
					t.Errorf("%s %s -> %s: %s line lacks the words: %s", test.slug, test.from, test.to, surface, line)
				}
			}
			if strings.Contains(rendered, pathWords+"; "+pathWords) {
				t.Errorf("%s: %s says the words twice in a row", test.slug, surface)
			}
		}
		if test.slug == "longhorn" && strings.Contains(human+markdown+report, "STEPWISE") {
			t.Errorf("%s: a step that is not allowed got a stepwise pass word:\n%s", test.slug, human)
		}
		// JSON carries the words in the scope of every family and jump result.
		for _, path := range result.Report.Paths {
			for _, hop := range path.Hops {
				for _, family := range hop.Families {
					if !strings.HasPrefix(family.Scope, pathWords+"; ") {
						t.Errorf("%s: family scope %q", test.slug, family.Scope)
					}
				}
			}
			if path.Jump != nil && !strings.HasPrefix(path.Jump.Scope, pathWords+"; ") {
				t.Errorf("%s: jump scope %q", test.slug, path.Jump.Scope)
			}
		}
		if !strings.Contains(report, pathWords) {
			t.Errorf("%s: json lacks the words", test.slug)
		}
	}
}

// A reviewed path policy covers the step: the lines do not say it.
func TestScanWithAPathPolicyDoesNotSayTheWords(t *testing.T) {
	t.Parallel()
	without := jumpScan(t, jumpKnowledge(t, nil), kafkaV1Doc)
	with := jumpScan(t, jumpPolicyKnowledge{Knowledge: jumpKnowledge(t, nil), status: crdPolicy(t, "sequential_minor")}, kafkaV1Doc)
	if without.Exit != with.Exit || without.Report.Verdict != with.Report.Verdict {
		t.Fatalf("verdict changed: %s %d, %s %d", without.Report.Verdict, without.Exit, with.Report.Verdict, with.Exit)
	}
	path, jump := strimziJump(t, with.Report)
	if jump == nil || path.Policy == "" {
		t.Fatalf("no jump under a policy: %+v", path)
	}
	// Without a policy the STEPWISE_PASS line itself says the words.
	stepwise := 0
	for _, line := range summaryLines(string(scanreport.Human(without.Report, scanreport.HumanOptions{}))) {
		if strings.Contains(line, "STEPWISE_PASS, every hop") || strings.Contains(line, "on the stepwise path") {
			stepwise++
			if strings.Count(line, pathWords) != 1 {
				t.Errorf("the stepwise line lacks the words: %s", line)
			}
		}
	}
	if stepwise == 0 {
		t.Errorf("no stepwise line:\n%s", scanreport.Human(without.Report, scanreport.HumanOptions{}))
	}
	for _, result := range []Result{with, without} {
		human := string(scanreport.Human(result.Report, scanreport.HumanOptions{}))
		lines := summaryLines(human)
		if len(lines) == 0 {
			t.Fatalf("no summary line:\n%s", human)
		}
		policy, _ := strimziJump(t, result.Report)
		if said := strings.Contains(human, pathWords); said != (policy.Policy == "") {
			t.Errorf("policy %q, words said %v:\n%s", policy.Policy, said, human)
		}
	}
}
