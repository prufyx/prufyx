// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"testing"

	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// The general rule: a line review that carries install profiles, of whatever
// project, decides no upgrade in the count; the same review without them does.
func TestInstallProfileReviewDecidesNoUpgrade(t *testing.T) {
	att := lineattest.LineAttestation{
		Component:    "example-component",
		Line:         "1.9",
		FactFamily:   lineattest.FamilyKubernetesRemovedServedGVK,
		Completeness: lineattest.Completeness,
		RuleIDs:      []string{},
	}
	decide := func(a lineattest.LineAttestation) Pair {
		return classify("example", "1.8", "1.9", nil, []lineattest.LineAttestation{a}, map[string]*ruleRec{}, nil)
	}
	if p := decide(att); p.Status != StatusA {
		t.Fatalf("a review without install profiles is %q, want A", p.Status)
	}
	att.InstallProfiles = []lineattest.InstallProfile{{Version: "1.9.0", ID: "standard"}}
	if p := decide(att); p.Status != StatusG || len(p.Families) != 0 {
		t.Fatalf("a review with install profiles is %q %v, want G", p.Status, p.Families)
	}
	// An empty list is still a profile census: the scan asks for a match.
	att.InstallProfiles = []lineattest.InstallProfile{}
	if p := decide(att); p.Status != StatusG {
		t.Fatalf("a review with an empty profile list is %q, want G", p.Status)
	}
}
