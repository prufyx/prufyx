// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/knowledgeage"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// lineReviewEnd is the end of the shipped line review of a Kubernetes line,
// read from the rule data, so a renewal moves it.
func lineReviewEnd(t *testing.T, line string) time.Time {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "cncfcheck", "data", "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pack struct {
		LineAttestations []struct {
			Component string `json:"component"`
			Line      string `json:"line"`
			Evidence  struct {
				ValidUntil string `json:"validUntil"`
			} `json:"evidence"`
		} `json:"lineAttestations"`
	}
	if err := json.Unmarshal(raw, &pack); err != nil {
		t.Fatal(err)
	}
	var first time.Time
	for _, review := range pack.LineAttestations {
		if review.Component != "pkg:github/kubernetes/kubernetes" || review.Line != line {
			continue
		}
		end, err := time.Parse(time.RFC3339, review.Evidence.ValidUntil)
		if err != nil {
			t.Fatal(err)
		}
		if first.IsZero() || end.Before(first) {
			first = end.UTC()
		}
	}
	if first.IsZero() {
		t.Fatalf("no line review of %s", line)
	}
	return first
}

// TestScanPinnedNowCountsLineReviewExpiry: a line review that ends between
// --now and the real time, with no rule ending then, leaves no PASS.
func TestScanPinnedNowCountsLineReviewExpiry(t *testing.T) {
	end := lineReviewEnd(t, "1.29")
	pinned, wall := end.Add(-time.Minute), end.Add(time.Minute)
	rules, err := cncfcheck.EmbeddedKnowledgeAge()
	if err != nil {
		t.Fatal(err)
	}
	if knowledgeage.Summarize(rules, pinned).Expired != knowledgeage.Summarize(rules, wall).Expired {
		t.Skip("a rule ends with the line review; the synthetic test covers the case")
	}
	dir, _ := files(t, map[string]string{"applyset.yaml": cronjobV1})
	base := append(append([]string{"applyset.yaml"}, declared...), "--from", "kubernetes=1.28.6", "--to", "kubernetes=1.29.2")
	inDir(t, dir, func() {
		run := func(at time.Time, extra ...string) Result {
			argv := append(append([]string{}, base...), extra...)
			request, err := ParseArgs(argv)
			if err != nil {
				t.Fatal(err)
			}
			result, err := Run(request, Options{Build: &testBuild, Clock: func() time.Time { return at }})
			if err != nil {
				t.Fatal(err)
			}
			checkInvariants(t, result.Report)
			t.Logf("prufyx scan %s (real time %s): verdict %s exit %d warning %q",
				strings.Join(argv, " "), at.Format(time.RFC3339), result.Report.Verdict, request.ExitCode(result.Report, result.Exit), result.PinnedNowWarning)
			return result
		}
		pin := []string{"--now", pinned.Format(time.RFC3339)}
		if result := run(pinned, pin...); result.Exit != scanreport.ExitPass || result.PinnedNowWarning != "" {
			t.Fatalf("before the end: exit %d warning %q", result.Exit, result.PinnedNowWarning)
		}
		if result := run(wall); result.Exit != scanreport.ExitUnknown {
			t.Fatalf("without --now after the end: exit %d", result.Exit)
		}
		if result := run(wall, pin...); result.Exit != scanreport.ExitUnknown || result.Report.Verdict != scanreport.VerdictUnknown || result.PinnedNowWarning == "" {
			t.Fatalf("pinned before the end, run after it: verdict %s exit %d warning %q", result.Report.Verdict, result.Exit, result.PinnedNowWarning)
		}
	})
}
