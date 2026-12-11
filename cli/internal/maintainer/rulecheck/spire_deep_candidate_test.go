// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	spireDeepFile   = "spire-changelog-predicates-1-11-0-to-1-15-0.json"
	spireDeepPurl   = "pkg:github/spiffe/spire"
	spireDeepRev    = "b7db9650aa98598ee7af21d7a75fbab8f6b70d42"
	spireDeepDigRel = "sha256:124116fafdbb734d0978941ebbfc1a037d9ed942b30d27f9e9b597687472f4a1"
	spireDeepURL    = "https://github.com/spiffe/spire/blob/" + spireDeepRev + "/CHANGELOG.md"

	spireDeepID1 = "spire.k8s-sat-node-attestor-removed.1-11-0-to-1-12-0"
	spireDeepID2 = "spire.use-legacy-downstream-x509-ca-ttl-removed.1-12-0-to-1-13-0"
	spireDeepID3 = "spire.use-rego-v1-removed.1-12-0-to-1-13-0"
	spireDeepID4 = "spire.cli-json-output-unwrapped.1-14-0-to-1-15-0"
	spireDeepID5 = "spire.metric-label-bootstraped-renamed.1-14-0-to-1-15-0"

	spireDeepFact1 = "component.spire.k8s_sat_node_attestor_declared"
	spireDeepFact2 = "component.spire.server_use_legacy_downstream_x509_ca_ttl_declared"
	spireDeepFact3 = "component.spire.server_use_rego_v1_declared"
	spireDeepFact4 = "component.spire.cli_json_output_consumed"
	spireDeepFact5 = "component.spire.metric_label_bootstraped_queried"
)

// spireDeepRules is one table of candidate rules: each reads one caller-declared
// bool fact on the proposed side, with no guard, and blocks on true. The hop
// 1.13 to 1.14 has no rule here: an existing rule covers it. The last hop has no
// catalogued hop after it, so its next-hop and skipped-hop inputs use
// catalogued patch releases of the target line.
var spireDeepRules = []depthSingleRule{
	{file: spireDeepFile, purl: spireDeepPurl, id: spireDeepID1, fact: spireDeepFact1, from: "1.11.0", to: "1.12.0", prevFrom: "1.10.0", prevTo: "1.11.0", nextFrom: "1.12.0", nextTo: "1.13.0", skipTo: "1.13.0"},
	{file: spireDeepFile, purl: spireDeepPurl, id: spireDeepID2, fact: spireDeepFact2, from: "1.12.0", to: "1.13.0", prevFrom: "1.11.0", prevTo: "1.12.0", nextFrom: "1.13.0", nextTo: "1.14.0", skipTo: "1.14.0"},
	{file: spireDeepFile, purl: spireDeepPurl, id: spireDeepID3, fact: spireDeepFact3, from: "1.12.0", to: "1.13.0", prevFrom: "1.11.0", prevTo: "1.12.0", nextFrom: "1.13.0", nextTo: "1.14.0", skipTo: "1.14.0"},
	{file: spireDeepFile, purl: spireDeepPurl, id: spireDeepID4, fact: spireDeepFact4, from: "1.14.0", to: "1.15.0", prevFrom: "1.13.0", prevTo: "1.14.0", nextFrom: "1.15.1", nextTo: "1.15.2", skipTo: "1.15.5"},
	{file: spireDeepFile, purl: spireDeepPurl, id: spireDeepID5, fact: spireDeepFact5, from: "1.14.0", to: "1.15.0", prevFrom: "1.13.0", prevTo: "1.14.0", nextFrom: "1.15.1", nextTo: "1.15.2", skipTo: "1.15.5"},
}

// spireDeepMeta is what each rule must cite: the source id, the line range of
// the changelog item and a verbatim phrase of the description.
var spireDeepMeta = map[string]struct {
	source       string
	start, end   int
	quote        string
	statesNoFail bool
	laterRead    bool
}{
	spireDeepID1: {"spire-changelog-1-12-0-k8s-sat-removed", 309, 309, "The deprecated `k8s_sat` NodeAttestor plugin (#5703)", false, true},
	spireDeepID2: {"spire-changelog-1-13-0-use-legacy-downstream-x509-ca-ttl-removed", 217, 217, "The deprecated `use_legacy_downstream_x509_ca_ttl` server configurable (#5703)", false, true},
	spireDeepID3: {"spire-changelog-1-13-0-use-rego-v1-removed", 218, 218, "The deprecated `use_rego_v1` server configurable (#6219)", false, true},
	spireDeepID4: {"spire-changelog-1-15-0-cli-json-output", 28, 29, "Stop wrapping objects in slices when printing (#6655)", false, false},
	spireDeepID5: {"spire-changelog-1-15-0-metric-label-renamed", 20, 20, "A metric label was renamed from 'bootstraped' to 'bootstrapped' (#6503)", true, false},
}

func TestSpireDeepCandidateValidates(t *testing.T) { depthValidates(t, spireDeepFile) }

func TestSpireDeepRulesPositiveBlocked(t *testing.T) { depthSinglePositive(t, spireDeepRules) }

func TestSpireDeepRulesNegativePass(t *testing.T) { depthSingleNegative(t, spireDeepRules) }

// Near misses: none of these may be read as a block or as a pass.
func TestSpireDeepRulesNearMissesStayUnresolved(t *testing.T) {
	depthSingleNearMisses(t, spireDeepRules)
}

// A declared fact of the wrong kind of state is never read as a value.
func TestSpireDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	depthSingleUnsupported(t, spireDeepRules)
}

func TestSpireDeepCandidateEvidenceAndWording(t *testing.T) {
	pins := map[string][]string{}
	quotes := map[string]string{}
	for id, m := range spireDeepMeta {
		pins[id] = []string{spireDeepRev, spireDeepDigRel}
		quotes[id] = m.quote
	}
	depthWording(t, spireDeepFile, pins, quotes)
}

// The text says that BLOCKED is a reason to look, that the engine reads only
// the declared input, and where the changelog was read.
func TestSpireDeepScopeStatements(t *testing.T) {
	for _, r := range spireDeepRules {
		entry := depthEntry(t, spireDeepFile, r.id)
		m := spireDeepMeta[r.id]
		if !strings.Contains(entry.Description, "BLOCKED is a reason to look, not proof") {
			t.Fatalf("%s: description lost the scope statement", r.id)
		}
		if !strings.Contains(entry.Description, "the engine does not read the cluster") {
			t.Fatalf("%s: description lost the declared-input statement", r.id)
		}
		if m.statesNoFail && !strings.Contains(entry.Description, "the changelog states no failure") {
			t.Fatalf("%s: description lost the statement that the changelog names no failure", r.id)
		}
		if m.laterRead && !strings.Contains(entry.Description, "read at the later revision b7db9650 (tag v1.15.0)") {
			t.Fatalf("%s: description lost the later-revision disclosure", r.id)
		}
		if !m.laterRead && !strings.Contains(entry.Description, "read at revision b7db9650 (tag v1.15.0), the release of this hop") {
			t.Fatalf("%s: description lost the release-revision statement", r.id)
		}
	}
	// The removal rules say the changelog does not state how the key or plugin is handled.
	for _, id := range []string{spireDeepID1, spireDeepID2, spireDeepID3} {
		if !strings.Contains(depthEntry(t, spireDeepFile, id).Description, "the changelog does not say how a configuration that still") {
			t.Fatalf("%s: removal rule lost the statement about the unstated handling", id)
		}
	}
	// The JSON rule keeps the changelog warning and the markup note.
	cli := depthEntry(t, spireDeepFile, spireDeepID4)
	for _, want := range []string{"This is a potentially breaking change if you make use of the JSON output of the CLI", "(emphasis markup omitted)"} {
		if !strings.Contains(cli.Description, want) {
			t.Fatalf("CLI JSON rule lost %q", want)
		}
	}
}

// Each rule names its hop exactly, reads one proposed-side bool fact of its own
// component, lists its sources in strictly ascending byte order of id, and
// cites the pinned changelog of the upstream repository only.
func TestSpireDeepRulesNameTheirHopFactsAndSortedSources(t *testing.T) {
	_, entries := depthEntries(t, spireDeepFile)
	if len(entries) != len(spireDeepRules) {
		t.Fatalf("entries=%d rules=%d", len(entries), len(spireDeepRules))
	}
	for _, r := range spireDeepRules {
		entry := depthEntry(t, spireDeepFile, r.id)
		var body struct {
			Subject struct {
				Component string `json:"component"`
				From      string `json:"from"`
				To        string `json:"to"`
			} `json:"subject"`
			Evidence struct {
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
		if body.Subject.Component != spireDeepPurl || body.Subject.From != r.from || body.Subject.To != r.to || !strings.HasSuffix(r.id, hop) {
			t.Fatalf("%s: subject %+v", r.id, body.Subject)
		}
		if len(entry.RequiredFacts) != 1 {
			t.Fatalf("%s: %d required facts, want 1", r.id, len(entry.RequiredFacts))
		}
		for _, fact := range entry.RequiredFacts {
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != spireDeepPurl || fact.ID != r.fact {
				t.Fatalf("%s: fact %s is not the proposed bool fact of the component", r.id, fact.ID)
			}
		}
		if n := len(body.Evidence.Sources); n < 1 || n > 8 {
			t.Fatalf("%s: %d sources", r.id, n)
		}
		m := spireDeepMeta[r.id]
		for i, source := range body.Evidence.Sources {
			if i > 0 && bytes.Compare([]byte(body.Evidence.Sources[i-1].ID), []byte(source.ID)) >= 0 {
				t.Fatalf("%s: sources are not in strictly ascending id order at %s", r.id, source.ID)
			}
			if source.ID != m.source || source.StartLine != m.start || source.EndLine != m.end {
				t.Fatalf("%s: source %s lines %d-%d", r.id, source.ID, source.StartLine, source.EndLine)
			}
			if source.Revision != spireDeepRev || source.URL != spireDeepURL || source.Digest != spireDeepDigRel {
				t.Fatalf("%s: source %s is not pinned", r.id, source.URL)
			}
		}
	}
}

// The hop 1.13 to 1.14 is covered by an existing rule; this file carries none.
func TestSpireDeepCarriesNoRuleForTheCoveredHop(t *testing.T) {
	_, entries := depthEntries(t, spireDeepFile)
	if len(entries) == 0 {
		t.Fatal("no entries loaded from the candidate file")
	}
	for _, e := range entries {
		var body struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(e.Rule, &body); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(body.ID, "1-13-0-to-1-14-0") {
			t.Fatalf("%s: hop 1.13 to 1.14 is covered elsewhere", body.ID)
		}
	}
}

func TestSpireDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, spireDeepFile)
}
