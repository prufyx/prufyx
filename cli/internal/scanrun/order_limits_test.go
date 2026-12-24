// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const mariadbOperator = "pkg:github/mariadb-operator/mariadb-operator"

// The line reviews of mariadb-operator 0.35, 0.36 and 0.38 are withdrawn from
// the embedded knowledge: no step into these lines is decided by it, whether
// or not upstream allows the step.
func TestScanWithdrawnMariaDBOperatorLinesAreUnknown(t *testing.T) {
	t.Parallel()
	knowledge, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	now, err := time.Parse(time.RFC3339, testNow)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"0.35", "0.36", "0.38"} {
		if got := knowledge.AttestationsFor(mariadbOperator, line, lineattest.FamilyCustomResourceVersions, now); len(got) != 0 {
			t.Errorf("%s is reviewed: %+v", line, got)
		}
		// Without a review the project may have no path at all, so this
		// reads every hop there is instead of asking for one.
		major, minor, _ := strings.Cut(line, ".")
		n, err := strconv.Atoi(minor)
		if err != nil {
			t.Fatal(err)
		}
		_, paths := files(t, map[string]string{"settings.yaml": settingsDoc})
		result := mustScan(t, knowledge, append(append([]string{}, paths...), "--now", testNow, "--resource-scope-complete",
			"--from", fmt.Sprintf("mariadb-operator=%s.%d.0", major, n-1), "--to", fmt.Sprintf("mariadb-operator=%s.0", line))...)
		if result.Exit != 11 || result.Report.Verdict == scanreport.VerdictPass || result.Report.Verdict == scanreport.VerdictBlocked {
			t.Errorf("%s: exit %d verdict %s", line, result.Exit, result.Report.Verdict)
		}
		for _, path := range result.Report.Paths {
			for _, hop := range path.Hops {
				if len(hop.Families) != 0 || hop.Attestation != nil || hop.Status == scanreport.HopCovered || hop.Status == scanreport.HopBlocked {
					t.Errorf("%s: hop %+v", line, hop)
				}
			}
		}
		if human := string(scanreport.Human(result.Report, scanreport.HumanOptions{})); strings.Contains(human, "PASS within") {
			t.Errorf("%s: a scoped pass:\n%s", line, human)
		}
	}
	// The control: a line that is still reviewed is decided by the same scan.
	if _, hop := lineHop(t, knowledge, "dapr", "1.15"); len(hop.Families) != 1 || hop.Families[0].Status != scanreport.FamilyPass {
		t.Fatalf("control: hop %+v", hop)
	}
}

// packWithMariaDBOperatorReviews is the embedded pack with a review of the
// three lines added, as a local database signed before the withdrawal carries.
func packWithMariaDBOperatorReviews(t *testing.T, reviewedAt time.Time) []byte {
	t.Helper()
	var pack map[string]json.RawMessage
	if err := json.Unmarshal(embeddedPack(t), &pack); err != nil {
		t.Fatal(err)
	}
	atts, err := lineattest.Parse(pack["lineAttestations"])
	if err != nil {
		t.Fatal(err)
	}
	var template lineattest.LineAttestation
	for _, a := range atts {
		if a.Component == "pkg:github/dapr/dapr" && a.Line == "1.15" && a.FactFamily == lineattest.FamilyCustomResourceVersions {
			template = a
		}
	}
	if template.Component == "" {
		t.Fatal("no template review")
	}
	for _, r := range []struct{ line, from, to string }{{"0.35", "0.34.0", "0.35.0"}, {"0.36", "0.35.0", "0.36.0"}, {"0.38", "0.37.0", "0.38.0"}} {
		a := template
		a.Component, a.Line, a.RuleIDs, a.InstallProfiles = mariadbOperator, r.line, []string{}, nil
		a.Releases = &lineattest.Releases{
			From: []lineattest.Release{{Version: r.from, Commit: strings.Repeat("1", 40)}},
			To:   []lineattest.Release{{Version: r.to, Commit: strings.Repeat("2", 40)}},
		}
		a.Evidence.Basis, a.Evidence.Extractor, a.Evidence.DerivedAt = "reviewed", nil, ""
		a.Evidence.ReviewedAt = reviewedAt.UTC().Format(time.RFC3339)
		a.Evidence.ValidUntil = reviewedAt.UTC().Add(60 * 24 * time.Hour).Format(time.RFC3339)
		atts = append(atts, a)
	}
	if pack["lineAttestations"], err = lineattest.Marshal(atts); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A line review reads definitions, not the order of versions: on a step an
// upstream limit does not allow it decides nothing, also when a local database
// still carries it. The allowed step is the control that the review is current.
func TestScanLineReviewNeverDecidesAStepUpstreamDoesNotAllow(t *testing.T) {
	reviewedAt := time.Date(2026, 12, 8, 12, 37, 0, 0, time.UTC)
	for _, layout := range storeLayouts {
		t.Run(layout, func(t *testing.T) {
			slugs := []string{"mariadb-operator", "dapr"}
			fixture := newStoreFixture(t, layout, slugs...)
			fixture.importPack(packWithMariaDBOperatorReviews(t, reviewedAt), "5")
			opened, err := OpenStore(fixture.store, slugs)
			if err != nil {
				t.Fatal(err)
			}
			moved := *opened
			moved.info.EvaluatedAt = reviewedAt.Add(24 * time.Hour)
			scanHop := func(from, to string) (Result, scanreport.Hop) {
				_, paths := files(t, map[string]string{"settings.yaml": settingsDoc})
				result := mustScan(t, &moved, append(append([]string{}, paths...), "--resource-scope-complete",
					"--from", fmt.Sprintf("mariadb-operator=%s", from), "--to", fmt.Sprintf("mariadb-operator=%s", to))...)
				for _, path := range result.Report.Paths {
					if path.Component == "mariadb-operator" && len(path.Hops) == 1 {
						return result, path.Hops[0]
					}
				}
				t.Fatalf("%s -> %s: no single hop in %+v", from, to, result.Report.Paths)
				return Result{}, scanreport.Hop{}
			}
			result, allowed := scanHop("0.34.0", "0.35.0")
			if len(allowed.Families) != 1 || result.Exit != 11 {
				t.Fatalf("control: families %+v exit %d", allowed.Families, result.Exit)
			}
			// Each skips a release: 0.35.1 and 0.37.1.
			for _, step := range [][2]string{{"0.35.0", "0.36.0"}, {"0.37.0", "0.38.0"}} {
				result, hop := scanHop(step[0], step[1])
				if len(hop.Families) != 0 || result.Exit != 11 {
					t.Errorf("%v: families %+v exit %d", step, hop.Families, result.Exit)
				}
				// The scan says which limit and where upstream states it.
				var report bytes.Buffer
				if err := json.NewEncoder(&report).Encode(result.Report); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(report.String(), "upgrade order limit: no skipping below 26.0.0") || !strings.Contains(report.String(), "UPGRADE_25.10.0.md#L6") {
					t.Errorf("%v: the report names no limit: %s", step, report.String())
				}
			}
		})
	}
}
