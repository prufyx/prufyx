// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// withdrawnCRDLines are the custom-resource version line reviews withdrawn
// because the extractor no longer supports them. Publishing one of them again
// means removing it here in the same change.
var withdrawnCRDLines = []struct {
	slug, component string
	lines           []string
}{
	{"cert-manager", "pkg:github/cert-manager/cert-manager", []string{"1.17", "1.18", "1.19", "1.20", "1.21"}},
	{"chaosblade-operator", "pkg:github/chaosblade-io/chaosblade-operator", []string{"1.5"}},
	{"cloudnativepg", "pkg:github/cloudnative-pg/cloudnative-pg", []string{"1.26", "1.27", "1.28", "1.29", "1.30"}},
	{"crossplane", "pkg:github/crossplane/crossplane", []string{"2.3", "2.4"}},
	// Istio 1.27, 1.28, 1.29 and 1.32 are attested again (the pairs 1.26 to
	// 1.27, 1.27 to 1.28, 1.28 to 1.29 and 1.31 to 1.32 are attestable). 1.30
	// and 1.31 stay withdrawn and stable: a templated golden file under
	// operator/cmd/mesh/testdata/manifest-generate/output/ changes between
	// 1.29 and 1.31 and the scan cannot read it, so their pairs are not
	// attestable.
	{"istio", "pkg:github/istio/istio", []string{"1.30", "1.31"}},
	{"gateway-api", "pkg:github/kubernetes-sigs/gateway-api", []string{"1.2", "1.3", "1.5"}},
	{"longhorn", "pkg:github/longhorn/longhorn", []string{"1.11", "1.12", "1.13"}},
	{"openkruise", "pkg:github/openkruise/kruise", []string{"1.5", "1.6", "1.7", "1.8", "1.9"}},
	{"vault-secrets-operator", "pkg:github/ricoberger/vault-secrets-operator", []string{"1.24", "1.25"}},
	{"rook", "pkg:github/rook/rook", []string{"1.17"}},
	{"strimzi", "pkg:github/strimzi/strimzi-kafka-operator", []string{"0.50", "0.51", "1.1", "1.2", "1.3"}},
	{"velero", "pkg:github/velero-io/velero", []string{"1.14", "1.15", "1.16", "1.17", "1.18"}},
}

// lineHop scans the upgrade from the first release of the minor line before
// line to the first release of line, over a complete set without custom
// resources: the input a quiet line review would pass.
func lineHop(t *testing.T, knowledge Knowledge, slug, line string) (Result, scanreport.Hop) {
	t.Helper()
	major, minor, ok := strings.Cut(line, ".")
	n, err := strconv.Atoi(minor)
	if !ok || err != nil || n < 1 {
		t.Fatalf("line %q", line)
	}
	_, paths := files(t, map[string]string{"settings.yaml": settingsDoc})
	result := mustScan(t, knowledge, append(append([]string{}, paths...), "--now", testNow, "--resource-scope-complete",
		"--from", fmt.Sprintf("%s=%s.%d.0", slug, major, n-1), "--to", fmt.Sprintf("%s=%s.0", slug, line))...)
	for _, path := range result.Report.Paths {
		if path.Component == slug && len(path.Hops) == 1 {
			return result, path.Hops[0]
		}
	}
	t.Fatalf("%s %s: no single hop in %+v", slug, line, result.Report.Paths)
	return Result{}, scanreport.Hop{}
}

// packWithWithdrawnReviews is the embedded pack with a review of every
// withdrawn line added back, each dated reviewedAt: what a package signed
// before the withdrawal carries.
func packWithWithdrawnReviews(t *testing.T, reviewedAt time.Time) []byte {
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
	for _, w := range withdrawnCRDLines {
		for _, line := range w.lines {
			major, minor, _ := strings.Cut(line, ".")
			n, err := strconv.Atoi(minor)
			if err != nil {
				t.Fatal(err)
			}
			a := template
			a.Component, a.Line, a.RuleIDs, a.InstallProfiles = w.component, line, []string{}, nil
			a.Releases = &lineattest.Releases{
				From: []lineattest.Release{{Version: fmt.Sprintf("%s.%d.0", major, n-1), Commit: strings.Repeat("1", 40)}},
				To:   []lineattest.Release{{Version: line + ".0", Commit: strings.Repeat("2", 40)}},
			}
			a.Evidence.Basis, a.Evidence.Extractor, a.Evidence.DerivedAt = "reviewed", nil, ""
			a.Evidence.ReviewedAt = reviewedAt.UTC().Format(time.RFC3339)
			a.Evidence.ValidUntil = reviewedAt.UTC().Add(60 * 24 * time.Hour).Format(time.RFC3339)
			atts = append(atts, a)
		}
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

// A signed local database that still carries a withdrawn line review answers
// UNKNOWN on that line, in both layouts. Only a review dated strictly after the
// withdrawal is used.
func TestScanStoreCannotRestoreWithdrawnCRDLines(t *testing.T) {
	// The withdrawn projects are checked in small stores: one store of all of
	// them exceeds the size bound of the legacy layout fixture.
	const groupSize = 1
	for i := 0; i < len(withdrawnCRDLines); i += groupSize {
		group := withdrawnCRDLines[i:min(i+groupSize, len(withdrawnCRDLines))]
		t.Run(group[0].slug, func(t *testing.T) { checkWithdrawnStore(t, group) })
	}
}

func checkWithdrawnStore(t *testing.T, group []struct {
	slug, component string
	lines           []string
}) {
	withdrawnAt := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	now := withdrawnAt.Add(24 * time.Hour)
	var slugs []string
	for _, w := range group {
		slugs = append(slugs, w.slug)
	}
	slugs = append(slugs, "dapr")
	for _, layout := range storeLayouts {
		for name, c := range map[string]struct {
			reviewedAt time.Time
			used       bool
		}{
			"earlier review":        {withdrawnAt.Add(-24 * time.Hour), false},
			"review at withdrawal":  {withdrawnAt, false},
			"review after withdraw": {withdrawnAt.Add(time.Second), true},
		} {
			t.Run(layout+"/"+name, func(t *testing.T) {
				fixture := newStoreFixture(t, layout, slugs...)
				fixture.importPack(packWithWithdrawnReviews(t, c.reviewedAt), "5")
				opened, err := OpenStore(fixture.store, slugs)
				if err != nil {
					t.Fatal(err)
				}
				moved := *opened
				moved.info.EvaluatedAt = now
				scanHop := func(slug, line string) (Result, scanreport.Hop) {
					major, minor, _ := strings.Cut(line, ".")
					n, err := strconv.Atoi(minor)
					if err != nil {
						t.Fatal(err)
					}
					_, paths := files(t, map[string]string{"settings.yaml": settingsDoc})
					result := mustScan(t, &moved, append(append([]string{}, paths...), "--resource-scope-complete",
						"--from", fmt.Sprintf("%s=%s.%d.0", slug, major, n-1), "--to", fmt.Sprintf("%s=%s.0", slug, line))...)
					for _, path := range result.Report.Paths {
						if path.Component == slug && len(path.Hops) == 1 {
							return result, path.Hops[0]
						}
					}
					t.Fatalf("%s %s: no single hop in %+v", slug, line, result.Report.Paths)
					return Result{}, scanreport.Hop{}
				}
				for _, w := range group {
					for _, line := range w.lines {
						reviews := moved.AttestationsFor(w.component, line, lineattest.FamilyCustomResourceVersions, now)
						result, hop := scanHop(w.slug, line)
						if c.used {
							if len(reviews) != 1 || hop.Attestation == nil || len(hop.Families) != 1 || hop.Families[0].Status != scanreport.FamilyPass {
								t.Errorf("%s %s: a newer review is not used: hop %+v", w.slug, line, hop)
							}
							continue
						}
						if len(reviews) != 0 {
							t.Errorf("%s %s is reviewed: %+v", w.slug, line, reviews)
						}
						if got, _, ok := moved.snapshot.NewestAttestedRelease(w.component, now); ok && got == line {
							t.Errorf("%s: newest attested line is the withdrawn %s", w.slug, line)
						}
						if result.Exit != 11 || result.Report.Verdict == scanreport.VerdictPass || result.Report.Verdict == scanreport.VerdictBlocked {
							t.Errorf("%s %s: exit %d verdict %s", w.slug, line, result.Exit, result.Report.Verdict)
						}
						if len(hop.Families) != 0 || hop.Attestation != nil || hop.Status == scanreport.HopCovered || hop.Status == scanreport.HopBlocked {
							t.Errorf("%s %s: hop %+v", w.slug, line, hop)
						}
						if human := string(scanreport.Human(result.Report, scanreport.HumanOptions{})); strings.Contains(human, "PASS within") {
							t.Errorf("%s %s: a scoped pass:\n%s", w.slug, line, human)
						}
					}
				}
				// The control: a review of another line of the same database
				// is used.
				if _, hop := scanHop("dapr", "1.15"); hop.Attestation == nil || len(hop.Families) != 1 || hop.Families[0].Status != scanreport.FamilyPass {
					t.Fatalf("control: hop %+v attestation %+v", hop, hop.Attestation)
				}
			})
		}
	}
}

// An upgrade into a withdrawn line is UNKNOWN with the embedded knowledge:
// never PASS, no family result and no line review.
func TestScanWithdrawnCRDLinesAreUnknown(t *testing.T) {
	t.Parallel()
	knowledge, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	now, err := time.Parse(time.RFC3339, testNow)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, w := range withdrawnCRDLines {
		for _, line := range w.lines {
			total++
			if got := knowledge.AttestationsFor(w.component, line, lineattest.FamilyCustomResourceVersions, now); len(got) != 0 {
				t.Errorf("%s %s is reviewed: %+v", w.slug, line, got)
			}
			result, hop := lineHop(t, knowledge, w.slug, line)
			if result.Exit != 11 || result.Report.Verdict == scanreport.VerdictPass || result.Report.Verdict == scanreport.VerdictBlocked {
				t.Errorf("%s %s: exit %d verdict %s", w.slug, line, result.Exit, result.Report.Verdict)
			}
			if len(hop.Families) != 0 || hop.Attestation != nil || hop.Status == scanreport.HopCovered || hop.Status == scanreport.HopBlocked {
				t.Errorf("%s %s: hop %+v", w.slug, line, hop)
			}
			if human := string(scanreport.Human(result.Report, scanreport.HumanOptions{})); strings.Contains(human, "PASS within") {
				t.Errorf("%s %s: a scoped pass:\n%s", w.slug, line, human)
			}
		}
	}
	if total != 39 {
		t.Fatalf("%d withdrawn lines, want 39", total)
	}
	// The control: a line that is still reviewed is found and decided by the
	// same scan, so the checks above are not empty.
	if _, hop := lineHop(t, knowledge, "dapr", "1.15"); hop.Attestation == nil || len(hop.Families) != 1 || hop.Families[0].Status != scanreport.FamilyPass {
		t.Fatalf("control: hop %+v attestation %+v", hop, hop.Attestation)
	}
}
