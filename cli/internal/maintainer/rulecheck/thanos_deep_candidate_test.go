// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	thanosDeepFile = "thanos-changelog-predicates-0-37-0-to-0-41-0.json"
	thanosDeepPurl = "pkg:github/thanos-io/thanos"
	thanosDeepPath = "/CHANGELOG.md"

	thanosDeepRev038 = "0439da0dd291735c36bb515c03e9dfa0012c76c9"
	thanosDeepRev041 = "cb1396b916241f63fff75e4f5362ea65f18f2303"

	thanosDeepDig038 = "ff09b6b3a36de8036ed8df4461e42a4b1f4cd3bd775a9c5ddf158c4fe94f81c5"
	thanosDeepDig041 = "4954a8f6dddd930c82a949862270131fd2771cdd13ccfeb6e5109772649b2356"

	thanosDeepID1 = "thanos.legacy-endpoint-flags-removed.0-37-0-to-0-38-0"
	thanosDeepID2 = "thanos.receive-shuffle-sharding-assignments-change.0-40-0-to-0-41-0"

	thanosDeepFact1 = "component.thanos.removed_endpoint_flags_present"
	thanosDeepFact2 = "component.thanos.receive_shuffle_sharding_in_use"
)

// thanosDeepRules is one table of candidate rules: each reads one caller-declared
// bool fact on the proposed side, with no guard, and blocks on true.
var thanosDeepRules = []depthSingleRule{
	{file: thanosDeepFile, purl: thanosDeepPurl, id: thanosDeepID1, fact: thanosDeepFact1, from: "0.37.0", to: "0.38.0", prevFrom: "0.36.0", prevTo: "0.37.0", nextFrom: "0.38.0", nextTo: "0.39.0", skipTo: "0.39.0"},
	{file: thanosDeepFile, purl: thanosDeepPurl, id: thanosDeepID2, fact: thanosDeepFact2, from: "0.40.0", to: "0.41.0", prevFrom: "0.39.0", prevTo: "0.40.0", nextFrom: "0.41.0", nextTo: "0.42.0", skipTo: "0.42.0"},
}

func TestThanosDeepCandidateValidates(t *testing.T) { depthValidates(t, thanosDeepFile) }

func TestThanosDeepRulesPositiveBlocked(t *testing.T) { depthSinglePositive(t, thanosDeepRules) }

func TestThanosDeepRulesNegativePass(t *testing.T) { depthSingleNegative(t, thanosDeepRules) }

// Near misses: none of these may be read as a block or as a pass.
func TestThanosDeepRulesNearMissesStayUnresolved(t *testing.T) {
	depthSingleNearMisses(t, thanosDeepRules)
}

// A declared fact of the wrong kind of state is never read as a value.
func TestThanosDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	depthSingleUnsupported(t, thanosDeepRules)
}

func TestThanosDeepCandidateEvidenceAndWording(t *testing.T) {
	depthWording(t, thanosDeepFile,
		map[string][]string{
			thanosDeepID1: {thanosDeepRev038, thanosDeepDig038},
			thanosDeepID2: {thanosDeepRev041, thanosDeepDig041},
		},
		map[string]string{
			thanosDeepID1: "removed legacy flags to pass endpoints `--store`, `--metadata`, `--rule`, `--exemplar`.",
			thanosDeepID2: "shuffle sharding now uses consistent hashing for stability on scale. Existing tenant-to-node assignments will change on upgrade.",
		})
}

// The text says that BLOCKED is a reason to look, that the engine reads only
// the declared input, and names the changelog as a file of the Thanos
// repository read at the release tag of the target.
func TestThanosDeepScopeStatements(t *testing.T) {
	for _, r := range thanosDeepRules {
		entry := depthEntry(t, thanosDeepFile, r.id)
		for _, want := range []string{"BLOCKED is a reason to look, not proof", "the engine does not read the cluster", "in the Thanos repository", "the target of this hop"} {
			if !strings.Contains(entry.Description, want) {
				t.Fatalf("%s: description lost %q", r.id, want)
			}
		}
	}
	// The shuffle sharding note states no failure and says so.
	if !strings.Contains(depthEntry(t, thanosDeepFile, thanosDeepID2).Description, "the note states no failure") {
		t.Fatal("shuffle sharding rule lost the no-stated-failure statement")
	}
	// The deprecation named in the removal line is outside the claim.
	entry := depthEntry(t, thanosDeepFile, thanosDeepID1)
	if !strings.Contains(entry.Description, "`--store.sd-file` and `--store.sd-interval`") {
		t.Fatal("flag rule lost the statement that the deprecated flags are outside the claim")
	}
}

// Each rule names its hop exactly, reads one proposed-side bool fact of its own
// component, lists its sources in strictly ascending byte order of id, and
// cites the pinned changelog of the Thanos repository only.
func TestThanosDeepRulesNameTheirHopFactsAndSortedSources(t *testing.T) {
	_, entries := depthEntries(t, thanosDeepFile)
	if len(entries) != len(thanosDeepRules) {
		t.Fatalf("entries=%d rules=%d", len(entries), len(thanosDeepRules))
	}
	revisions := map[string]string{thanosDeepID1: thanosDeepRev038, thanosDeepID2: thanosDeepRev041}
	digests := map[string]string{thanosDeepID1: thanosDeepDig038, thanosDeepID2: thanosDeepDig041}
	lines := map[string]int{thanosDeepID1: 44, thanosDeepID2: 41}
	for _, r := range thanosDeepRules {
		entry := depthEntry(t, thanosDeepFile, r.id)
		var body struct {
			Subject struct {
				Component string `json:"component"`
				From      string `json:"from"`
				To        string `json:"to"`
			} `json:"subject"`
			NextAction string `json:"nextAction"`
			Evidence   struct {
				Sources []struct {
					ID        string `json:"id"`
					URL       string `json:"url"`
					Revision  string `json:"revision"`
					Digest    string `json:"contentDigest"`
					StartLine int    `json:"startLine"`
					EndLine   int    `json:"endLine"`
				} `json:"sources"`
			} `json:"evidence"`
		}
		if err := json.Unmarshal(entry.Rule, &body); err != nil {
			t.Fatal(err)
		}
		hop := strings.ReplaceAll(r.from, ".", "-") + "-to-" + strings.ReplaceAll(r.to, ".", "-")
		if body.Subject.Component != thanosDeepPurl || body.Subject.From != r.from || body.Subject.To != r.to || !strings.HasSuffix(r.id, hop) {
			t.Fatalf("%s: subject %+v", r.id, body.Subject)
		}
		if !strings.HasPrefix(body.NextAction, "Before upgrading to Thanos "+r.to+", check ") {
			t.Fatalf("%s: nextAction %q", r.id, body.NextAction)
		}
		if len(entry.RequiredFacts) != 1 {
			t.Fatalf("%s: %d required facts, want 1", r.id, len(entry.RequiredFacts))
		}
		for _, fact := range entry.RequiredFacts {
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != thanosDeepPurl || fact.ID != r.fact {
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
			if source.Revision != revisions[r.id] || source.URL != "https://github.com/thanos-io/thanos/blob/"+revisions[r.id]+thanosDeepPath {
				t.Fatalf("%s: source %s is not pinned", r.id, source.URL)
			}
			if source.Digest != "sha256:"+digests[r.id] {
				t.Fatalf("%s: source %s digest %q", r.id, source.ID, source.Digest)
			}
			if source.StartLine != lines[r.id] || source.EndLine != lines[r.id] {
				t.Fatalf("%s: source lines %d-%d", r.id, source.StartLine, source.EndLine)
			}
		}
	}
}

func TestThanosDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, thanosDeepFile)
}
