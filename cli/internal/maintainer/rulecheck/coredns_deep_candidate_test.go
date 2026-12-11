// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	corednsDeepFile = "coredns-release-notes-predicates-1-12-0-to-1-15-0.json"
	corednsDeepPurl = "pkg:github/coredns/coredns"
	corednsDeepRev1 = "51f94b0bb4c59996459b98d395fe9f090906abe8"
	corednsDeepRev2 = "a6fde3fe339c6ec848447e11cc9796be8c97b4e0"

	corednsDeepDig1 = "279333d2533a0b7c574469e8242d05fdb3e737c8d9aa4edf6b09ba491f6c663b"
	corednsDeepDig2 = "6fa662bbcf027981e2dd288ba27335a751399c464c38d411403e147889ba1480"

	corednsDeepID1 = "coredns.forward-no-failover-on-servfail-refused.1-12-0-to-1-13-0"
	corednsDeepID2 = "coredns.file-zone-soa-owner-mismatch.1-14-0-to-1-15-0"

	corednsDeepFact1 = "component.coredns.forward_relies_on_servfail_refused_failover"
	corednsDeepFact2 = "component.coredns.file_zone_soa_owner_differs"
)

// corednsDeepRules is one table of candidate rules: each reads one caller-declared
// bool fact on the proposed side, with no guard, and blocks on true.
// The 1.16 line is not in the catalogue, so the next-hop and skipped-hop near misses of the 1.14.0 to 1.15.0 rules use uncatalogued 1.16.0 inputs; the engine does not read the catalogue and the inputs only prove that no rule fires on them.
var corednsDeepRules = []depthSingleRule{
	{file: corednsDeepFile, purl: corednsDeepPurl, id: corednsDeepID1, fact: corednsDeepFact1, from: "1.12.0", to: "1.13.0", prevFrom: "1.11.0", prevTo: "1.12.0", nextFrom: "1.13.0", nextTo: "1.14.0", skipTo: "1.14.0"},
	{file: corednsDeepFile, purl: corednsDeepPurl, id: corednsDeepID2, fact: corednsDeepFact2, from: "1.14.0", to: "1.15.0", prevFrom: "1.13.0", prevTo: "1.14.0", nextFrom: "1.15.0", nextTo: "1.16.0", skipTo: "1.16.0"},
}

func TestCorednsDeepCandidateValidates(t *testing.T) { depthValidates(t, corednsDeepFile) }

func TestCorednsDeepRulesPositiveBlocked(t *testing.T) { depthSinglePositive(t, corednsDeepRules) }

func TestCorednsDeepRulesNegativePass(t *testing.T) { depthSingleNegative(t, corednsDeepRules) }

// Near misses: none of these may be read as a block or as a pass.
func TestCorednsDeepRulesNearMissesStayUnresolved(t *testing.T) {
	depthSingleNearMisses(t, corednsDeepRules)
}

// A declared fact of the wrong kind of state is never read as a value.
func TestCorednsDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	depthSingleUnsupported(t, corednsDeepRules)
}

func TestCorednsDeepCandidateEvidenceAndWording(t *testing.T) {
	depthWording(t, corednsDeepFile,
		map[string][]string{
			corednsDeepID1: {corednsDeepRev1, corednsDeepDig1},
			corednsDeepID2: {corednsDeepRev2, corednsDeepDig2},
		},
		map[string]string{
			corednsDeepID1: "No failover to next upstream when receiving SERVFAIL or REFUSED response codes",
			corednsDeepID2: "Reject SOA owners that do not match the zone",
		})
}

// The text says that BLOCKED is a reason to look, states where the declared
// input comes from and that the engine does not read the cluster, and names the
// revision at which the upstream document was read.
func TestCorednsDeepScopeStatements(t *testing.T) {
	for _, r := range corednsDeepRules {
		entry := depthEntry(t, corednsDeepFile, r.id)
		for _, want := range []string{"BLOCKED is a reason to look, not proof", "the engine does not read the cluster", "read at tag v1."} {
			if !strings.Contains(entry.Description, want) {
				t.Fatalf("%s: description lost %q", r.id, want)
			}
		}
		var body struct {
			NextAction string `json:"nextAction"`
		}
		if err := json.Unmarshal(entry.Rule, &body); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(body.NextAction, "Check ") {
			t.Fatalf("%s: nextAction lost its Check prefix", r.id)
		}
	}

	// The release-notes line states no failure and says so.
	entry := depthEntry(t, corednsDeepFile, corednsDeepID1)
	if !strings.Contains(entry.Description, "the note states no failure") {
		t.Fatal("forward rule lost the statement that the note names no failure")
	}
}

// Each rule names its hop exactly, reads one proposed-side bool fact of its own
// component, lists its sources in strictly ascending byte order of id, and
// cites pinned files of the upstream repository only.
func TestCorednsDeepRulesNameTheirHopFactsAndSortedSources(t *testing.T) {
	_, entries := depthEntries(t, corednsDeepFile)
	if len(entries) != len(corednsDeepRules) {
		t.Fatalf("entries=%d rules=%d", len(entries), len(corednsDeepRules))
	}
	for _, r := range corednsDeepRules {
		entry := depthEntry(t, corednsDeepFile, r.id)
		var body struct {
			Subject struct {
				Component string `json:"component"`
				From      string `json:"from"`
				To        string `json:"to"`
			} `json:"subject"`
			Evidence struct {
				Sources []struct {
					ID       string `json:"id"`
					URL      string `json:"url"`
					Revision string `json:"revision"`
					Digest   string `json:"contentDigest"`
				} `json:"sources"`
			} `json:"evidence"`
		}
		if err := json.Unmarshal(entry.Rule, &body); err != nil {
			t.Fatal(err)
		}
		hop := strings.ReplaceAll(r.from, ".", "-") + "-to-" + strings.ReplaceAll(r.to, ".", "-")
		if body.Subject.Component != corednsDeepPurl || body.Subject.From != r.from || body.Subject.To != r.to || !strings.HasSuffix(r.id, hop) {
			t.Fatalf("%s: subject %+v", r.id, body.Subject)
		}
		if len(entry.RequiredFacts) != 1 {
			t.Fatalf("%s: %d required facts, want 1", r.id, len(entry.RequiredFacts))
		}
		for _, fact := range entry.RequiredFacts {
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != corednsDeepPurl || fact.ID != r.fact {
				t.Fatalf("%s: fact %s is not the proposed bool fact of the component", r.id, fact.ID)
			}
		}
		if n := len(body.Evidence.Sources); n < 1 || n > 8 {
			t.Fatalf("%s: %d sources", r.id, n)
		}
		for i, source := range body.Evidence.Sources {
			if i > 0 && bytes.Compare([]byte(body.Evidence.Sources[i-1].ID), []byte(source.ID)) >= 0 {
				t.Fatalf("%s: sources are not in strictly ascending id order at %s", r.id, source.ID)
			}
			if len(source.Revision) != 40 || !strings.HasPrefix(source.URL, "https://github.com/coredns/coredns/blob/"+source.Revision+"/notes/") {
				t.Fatalf("%s: source %s is not pinned", r.id, source.URL)
			}
			if !strings.HasPrefix(source.Digest, "sha256:") || len(source.Digest) != len("sha256:")+64 {
				t.Fatalf("%s: source %s digest %q", r.id, source.ID, source.Digest)
			}
		}
	}
}

func TestCorednsDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, corednsDeepFile)
}

// The 1.15.0 notes cover everything since 1.14.x: the description says so.
func TestCorednsDeepSoaRuleSaysNotesCoverEarlierPatches(t *testing.T) {
	entry := depthEntry(t, corednsDeepFile, corednsDeepID2)
	if !strings.Contains(entry.Description, "The 1.15.0 notes cover everything since 1.14.x, so an item may already be present in a 1.14.y patch; the hop from exactly 1.14.0 stays the subject.") {
		t.Fatal("SOA rule lost the statement about the scope of the notes")
	}
}
