// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// The Crossplane 2.4 and 2.5 reviews answer for custom-resource versions only,
// and only while they are current.
func TestScanCrossplaneLineReviewsAreScopedAndExpire(t *testing.T) {
	t.Parallel()
	knowledge, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	const component = "pkg:github/crossplane/crossplane"
	now, err := time.Parse(time.RFC3339, testNow)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"2.4", "2.5"} {
		reviews := knowledge.AttestationsFor(component, line, lineattest.FamilyCustomResourceVersions, now)
		if len(reviews) != 1 {
			t.Fatalf("%s: reviews %+v", line, reviews)
		}
		until, err := time.Parse(time.RFC3339, reviews[0].Attestation.Evidence.ValidUntil)
		if err != nil {
			t.Fatal(err)
		}
		if got := knowledge.AttestationsFor(component, line, lineattest.FamilyCustomResourceVersions, until.Add(time.Second)); len(got) != 0 && got[0].Freshness == reviews[0].Freshness {
			t.Errorf("%s: an expired review is still current: %+v", line, got)
		}
		result, hop := lineHop(t, knowledge, "crossplane", line)
		if len(hop.Families) != 1 || hop.Families[0].Family != lineattest.FamilyCustomResourceVersions || hop.Families[0].Status != scanreport.FamilyPass {
			t.Errorf("%s: families %+v", line, hop.Families)
		}
		// One decided family is not a decided upgrade.
		if result.Exit != 11 || result.Report.Verdict == scanreport.VerdictPass || hop.Status == scanreport.HopCovered {
			t.Errorf("%s: exit %d verdict %s hop %s", line, result.Exit, result.Report.Verdict, hop.Status)
		}
	}
}
