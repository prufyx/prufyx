// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	lokDeepFile = "loki-upgrade-notes-predicates-3-2-0-to-3-6-0.json"
	lokDeepPurl = "pkg:github/grafana/loki"
	lokDeepRev  = "3361de24b692875d77bd7433cd6baa7c68dc0ef9"

	lokDeepDigUpg  = "13641b9a64414db9bacc9424a1c7104c139450dbfc3ad9a305b8dbe3927ba38f"
	lokDeepDigRn33 = "c91b080f28170b738e55cbf4af00dc73d355bdae058fc3d735e39d5101928d89"
	lokDeepDigRn36 = "dba76fc15d5a78f1217783652f312d07bcae87eb2080f127d33de3c02088f8be"

	lokDeepID1 = "loki.bloom-blocks-incompatible-new-format.3-2-0-to-3-3-0"
	lokDeepID2 = "loki.ui-moved-to-grafana-plugin.3-5-0-to-3-6-0"

	lokDeepFact1 = "component.loki.bloom_blocks_in_object_store"
	lokDeepFact2 = "component.loki.helm_ui_enabled"
)

// lokDeepRules is one table of candidate rules: each reads one caller-declared
// bool fact on the proposed side, with no guard, and blocks on true.
var lokDeepRules = []depthSingleRule{
	{file: lokDeepFile, purl: lokDeepPurl, id: lokDeepID1, fact: lokDeepFact1, from: "3.2.0", to: "3.3.0", prevFrom: "3.1.0", prevTo: "3.2.0", nextFrom: "3.3.0", nextTo: "3.4.0", skipTo: "3.4.0"},
	{file: lokDeepFile, purl: lokDeepPurl, id: lokDeepID2, fact: lokDeepFact2, from: "3.5.0", to: "3.6.0", prevFrom: "3.4.0", prevTo: "3.5.0", nextFrom: "3.6.0", nextTo: "3.7.0", skipTo: "3.7.0"},
}

func TestLokiDeepCandidateValidates(t *testing.T) { depthValidates(t, lokDeepFile) }

func TestLokiDeepRulesPositiveBlocked(t *testing.T) { depthSinglePositive(t, lokDeepRules) }

func TestLokiDeepRulesNegativePass(t *testing.T) { depthSingleNegative(t, lokDeepRules) }

// Near misses: none of these may be read as a block or as a pass.
func TestLokiDeepRulesNearMissesStayUnresolved(t *testing.T) {
	depthSingleNearMisses(t, lokDeepRules)
}

// A declared fact of the wrong kind of state is never read as a value.
func TestLokiDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	depthSingleUnsupported(t, lokDeepRules)
}

func TestLokiDeepCandidateEvidenceAndWording(t *testing.T) {
	depthWording(t, lokDeepFile,
		map[string][]string{
			lokDeepID1: {lokDeepRev, lokDeepDigUpg, lokDeepDigRn33},
			lokDeepID2: {lokDeepRev, lokDeepDigRn36},
		},
		map[string]string{
			lokDeepID1: "the bloom block format changed and any previously created block is incompatible with the new format",
			lokDeepID2: "Enabling the UI in the helm chart will now only enable the APIs needed by the plugin, and will host them on the querier",
		})
}

// The text says that BLOCKED is a reason to look and that the engine reads
// only the declared input.
func TestLokiDeepScopeStatements(t *testing.T) {
	for _, r := range lokDeepRules {
		entry := depthEntry(t, lokDeepFile, r.id)
		if !strings.Contains(entry.Description, "BLOCKED is a reason to look, not proof") {
			t.Fatalf("%s: description lost the scope statement", r.id)
		}
		if !strings.Contains(entry.Description, "the engine does not read the cluster") {
			t.Fatalf("%s: description lost the declared-input statement", r.id)
		}
	}
	// The release-notes rule states no failure and says so.
	ui := depthEntry(t, lokDeepFile, lokDeepID2)
	if !strings.Contains(ui.Description, "the note states no failure") {
		t.Fatal("UI rule lost the statement that the note names no failure")
	}
}

// Each rule names its hop exactly, reads one proposed-side bool fact of its own
// component, lists its sources in strictly ascending byte order of id, and
// cites pinned files of the upstream repository only.
func TestLokiDeepRulesNameTheirHopFactsAndSortedSources(t *testing.T) {
	_, entries := depthEntries(t, lokDeepFile)
	if len(entries) != len(lokDeepRules) {
		t.Fatalf("entries=%d rules=%d", len(entries), len(lokDeepRules))
	}
	for _, r := range lokDeepRules {
		entry := depthEntry(t, lokDeepFile, r.id)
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
		if body.Subject.Component != lokDeepPurl || body.Subject.From != r.from || body.Subject.To != r.to || !strings.HasSuffix(r.id, hop) {
			t.Fatalf("%s: subject %+v", r.id, body.Subject)
		}
		if len(entry.RequiredFacts) != 1 {
			t.Fatalf("%s: %d required facts, want 1", r.id, len(entry.RequiredFacts))
		}
		for _, fact := range entry.RequiredFacts {
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != lokDeepPurl || fact.ID != r.fact {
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
			if source.Revision != lokDeepRev || !strings.HasPrefix(source.URL, "https://github.com/grafana/loki/blob/"+lokDeepRev+"/docs/sources/") {
				t.Fatalf("%s: source %s is not pinned", r.id, source.URL)
			}
			if !strings.HasPrefix(source.Digest, "sha256:") || len(source.Digest) != len("sha256:")+64 {
				t.Fatalf("%s: source %s digest %q", r.id, source.ID, source.Digest)
			}
		}
	}
}

// The bloom rule is the only rule of the file with two sources: the upgrade
// guide and the release notes of the same hop.
func TestLokiDeepBloomRuleCitesGuideAndNotes(t *testing.T) {
	entry := depthEntry(t, lokDeepFile, lokDeepID1)
	text := string(entry.Rule)
	for _, want := range []string{"/docs/sources/setup/upgrade/_index.md", "/docs/sources/release-notes/v3-3.md"} {
		if !strings.Contains(text, want) {
			t.Fatalf("bloom rule lost source %s", want)
		}
	}
	if !strings.Contains(entry.Description, "Bloom Compactor") {
		t.Fatal("bloom rule lost the statement that the compactor replacement is outside the claim")
	}
}

func TestLokiDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, lokDeepFile)
}
