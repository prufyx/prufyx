// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// longSteps are the steps of the span 1.24.17 -> 1.30.4.
var longSteps = []string{"1.24.17->1.25", "1.25->1.26", "1.26->1.27", "1.27->1.28", "1.28->1.29", "1.29->1.30.4"}

// splitKubeletStepGaps separates the gaps for an unchecked kubelet skew, naming
// their steps, from every other gap.
func splitKubeletStepGaps(gaps []scanreport.Gap) (named []string, rest []scanreport.Gap, held map[scanreport.HopRef]bool) {
	held = map[scanreport.HopRef]bool{}
	for _, gap := range gaps {
		if gap.Reason == scanreport.ReasonDeclarationMissing && gap.Hop != nil && strings.HasPrefix(gap.Detail, "the kubelet version skew of this step is not checked") {
			named = append(named, gap.Hop.From+"->"+gap.Hop.To)
			held[*gap.Hop] = true
			continue
		}
		rest = append(rest, gap)
	}
	return named, rest, held
}

// hopNames names every hop of every path, for spans no published skew rule
// covers.
func hopNames(report scanreport.Report) []string {
	var names []string
	for _, path := range report.Paths {
		for _, hop := range path.Hops {
			names = append(names, hop.From.String()+"->"+hop.To.String())
		}
	}
	return names
}

// kubeletUndeclared is for a scan that declares no kubelet version. It requires
// exactly one gap for the unchecked kubelet skew on each of steps, in order and
// nowhere else, and returns the report without those gaps, so that a test can
// assert everything else it is about.
func kubeletUndeclared(t testing.TB, report scanreport.Report, steps ...string) scanreport.Report {
	t.Helper()
	named, rest, held := splitKubeletStepGaps(report.Gaps)
	if !slices.Equal(named, steps) {
		t.Fatalf("kubelet gaps on %v, want %v (gaps %v)", named, steps, gapReasons(report))
	}
	if report.Verdict == scanreport.VerdictPass {
		t.Fatal("PASS without a declared kubelet version")
	}
	report.Gaps = rest
	paths := slices.Clone(report.Paths)
	for i := range paths {
		paths[i].Hops = slices.Clone(paths[i].Hops)
		for j, hop := range paths[i].Hops {
			if !held[scanreport.HopRef{Index: hop.Index, From: hop.From.String(), To: hop.To.String()}] {
				continue
			}
			at := slices.Index(hop.Reasons, scanreport.ReasonDeclarationMissing)
			if at < 0 || hop.Status == scanreport.HopCovered {
				t.Fatalf("hop %+v does not carry its kubelet gap", hop)
			}
			hop.Reasons = slices.Delete(slices.Clone(hop.Reasons), at, at+1)
			if len(hop.Reasons) == 0 {
				hop.Reasons = nil
				if hop.Status == scanreport.HopPartial {
					hop.Status = scanreport.HopCovered
				}
			}
			paths[i].Hops[j] = hop
		}
	}
	report.Paths = paths
	return report
}
