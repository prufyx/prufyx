// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const environmentConfigV1alpha1 = "apiVersion: apiextensions.crossplane.io/v1alpha1\nkind: EnvironmentConfig\nmetadata:\n  name: a\n"

func refusedScan(t *testing.T, document, slug, from, to string) Result {
	t.Helper()
	knowledge, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	_, paths := files(t, map[string]string{"a.yaml": document})
	result, err := scan(t, knowledge, append(append([]string{}, paths...), "--now", testNow, "--resource-scope-complete",
		"--from", slug+"="+from, "--to", slug+"="+to)...)
	if err != nil {
		t.Fatalf("%s %s to %s: %v", slug, from, to, err)
	}
	checkInvariants(t, result.Report)
	return result
}

// firstLineOfPath is the line printed right under the heading of the first path.
func firstLineOfPath(t *testing.T, result Result, slug, from string) string {
	t.Helper()
	lines := strings.Split(jumpText(result.Report), "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, slug) && strings.Contains(line, from) {
			for _, next := range lines[i+1:] {
				if !strings.HasPrefix(next, "  hop ") {
					return next
				}
			}
		}
	}
	t.Fatalf("no path heading for %s:\n%s", slug, jumpText(result.Report))
	return ""
}

// A jump that upstream does not allow in one step never carries a pass word of
// its own: the answer says so first, with the way through and the source.
func TestScanRefusedStepIsNeverAStepwisePass(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ slug, from, to, sentence, source string }{
		{"longhorn", "1.11.3", "1.13.1", "The direct step from 1.11.3 to 1.13.1 is not allowed by Longhorn; go through 1.12 first.",
			"github.com/longhorn/website/blob/8883028578bd/content/docs/1.13.1/deploy/upgrade/_index.md#L14"},
		{"velero", "1.16.2", "1.19.0", "The direct step from 1.16.2 to 1.19.0 is not allowed by Velero; go through 1.17 and then 1.18 first.",
			"github.com/vmware-tanzu/velero/blob/2257ad89c910/site/content/docs/v1.19/upgrade-to-1.19.md#L8"},
		{"velero", "1.17.0", "1.19.0", "The direct step from 1.17.0 to 1.19.0 is not allowed by Velero; go through 1.18 first.",
			"upgrade-to-1.19.md#L8"},
		{"crossplane", "2.3.0", "2.5.0", "The direct step from 2.3.0 to 2.5.0 is not allowed by Crossplane; go through 2.4 first.",
			"github.com/crossplane/docs/blob/9084f675ed2c/content/v2.5/guides/upgrade-crossplane.md#L12"},
	} {
		result := refusedScan(t, settingsDoc, c.slug, c.from, c.to)
		if result.Exit != scanreport.ExitUnknown || result.Report.Verdict != scanreport.VerdictUnknown {
			t.Errorf("%s %s: exit %d verdict %s", c.slug, c.from, result.Exit, result.Report.Verdict)
		}
		text := jumpText(result.Report)
		markdown := string(scanreport.Markdown(result.Report, scanreport.MarkdownOptions{}))
		raw, err := json.Marshal(result.Report)
		if err != nil {
			t.Fatal(err)
		}
		for name, out := range map[string]string{"text": text, "markdown": markdown, "json": string(raw)} {
			if strings.Contains(out, scanreport.JumpStepwisePass) {
				t.Errorf("%s %s: %s holds %s:\n%s", c.slug, c.from, name, scanreport.JumpStepwisePass, out)
			}
			if !strings.Contains(out, "is not allowed by") {
				t.Errorf("%s %s: %s does not say the step is not allowed", c.slug, c.from, name)
			}
		}
		if first := firstLineOfPath(t, result, c.slug, c.from); !strings.Contains(first, c.sentence[:len(c.sentence)-1]) || strings.Contains(first, "PASS") {
			t.Errorf("%s %s: first line %q", c.slug, c.from, first)
		}
		gaps := limitGaps(result.Report)
		if len(gaps) != 1 || gaps[0].Component != c.slug || !strings.Contains(gaps[0].Detail, c.sentence[:len(c.sentence)-1]) || !strings.Contains(gaps[0].Detail, c.source) || len(gaps[0].Detail) > scanreport.MaxText {
			t.Errorf("%s %s: limit gaps %+v", c.slug, c.from, gaps)
		}
	}
}

// Steps upstream allows say nothing about a limit.
func TestScanAllowedStepNamesNoRefusal(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ slug, from, to string }{
		{"longhorn", "1.12.2", "1.13.1"},
		{"velero", "1.18.0", "1.19.0"},
		{"crossplane", "2.4.0", "2.5.0"},
	} {
		result := refusedScan(t, settingsDoc, c.slug, c.from, c.to)
		if gaps := limitGaps(result.Report); len(gaps) != 0 || strings.Contains(jumpText(result.Report), "is not allowed by") {
			t.Errorf("%s %s to %s: %+v", c.slug, c.from, c.to, gaps)
		}
	}
}

// A blocker of a refused step stays a blocker.
func TestScanRefusedStepKeepsBlocked(t *testing.T) {
	t.Parallel()
	result := refusedScan(t, environmentConfigV1alpha1, "crossplane", "1.20.0", "2.1.0")
	if result.Exit != scanreport.ExitBlocked || result.Report.Verdict != scanreport.VerdictBlocked || len(result.Report.Findings) == 0 {
		t.Fatalf("exit %d verdict %s findings %d", result.Exit, result.Report.Verdict, len(result.Report.Findings))
	}
	text := jumpText(result.Report)
	if !strings.Contains(text, "go through 2.0 first") || !strings.Contains(text, scanreport.JumpBlocked) {
		t.Errorf("text:\n%s", text)
	}
}
