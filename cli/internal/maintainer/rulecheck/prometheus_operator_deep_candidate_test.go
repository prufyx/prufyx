// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	promOpDeepFile = "prometheus-operator-changelog-predicates-0-89-0-to-0-94-0.json"
	promOpDeepPurl = "pkg:github/prometheus-operator/prometheus-operator"
	promOpDeepRev  = "2e4af1d7d8f0ae634fcf0ac967a76fb381a65542"
	promOpDeepDig  = "sha256:ca6b85ba251521cebeda2bb67a40a71ed64e0b1b4068274b6064ac136184df54"
	promOpDeepURL  = "https://github.com/prometheus-operator/prometheus-operator/blob/" + promOpDeepRev + "/CHANGELOG.md"

	promOpDeepID1 = "prometheus-operator.remote-write-url-scheme-validated.0-89-0-to-0-90-0"
	promOpDeepID2 = "prometheus-operator.scrapeconfig-auth-mutual-exclusion.0-90-0-to-0-91-0"
	promOpDeepID3 = "prometheus-operator.oauth2-url-validation.0-91-0-to-0-92-0"
	promOpDeepID4 = "prometheus-operator.negative-values-rejected.0-92-0-to-0-93-0"
	promOpDeepID5 = "prometheus-operator.alertmanager-zero-duration-fields-discarded.0-93-0-to-0-94-0"

	promOpDeepFact1 = "component.prometheus-operator.remote_write_url_scheme_not_http"
	promOpDeepFact2 = "component.prometheus-operator.scrapeconfig_several_auth_methods"
	promOpDeepFact3 = "component.prometheus-operator.oauth2_endpoint_url_invalid"
	promOpDeepFact4 = "component.prometheus-operator.negative_numeric_field_declared"
	promOpDeepFact5 = "component.prometheus-operator.alertmanager_zero_duration_field_declared"
)

// promOpDeepRules is one table of candidate rules: each reads one caller-declared
// bool fact on the proposed side, with no guard, and blocks on true. The last
// hop has no catalogued hop after it, so its next-hop and skipped-hop inputs
// use catalogued patch releases of the target line.
var promOpDeepRules = []depthSingleRule{
	{file: promOpDeepFile, purl: promOpDeepPurl, id: promOpDeepID1, fact: promOpDeepFact1, from: "0.89.0", to: "0.90.0", prevFrom: "0.88.0", prevTo: "0.89.0", nextFrom: "0.90.0", nextTo: "0.91.0", skipTo: "0.91.0"},
	{file: promOpDeepFile, purl: promOpDeepPurl, id: promOpDeepID2, fact: promOpDeepFact2, from: "0.90.0", to: "0.91.0", prevFrom: "0.89.0", prevTo: "0.90.0", nextFrom: "0.91.0", nextTo: "0.92.0", skipTo: "0.92.0"},
	{file: promOpDeepFile, purl: promOpDeepPurl, id: promOpDeepID3, fact: promOpDeepFact3, from: "0.91.0", to: "0.92.0", prevFrom: "0.90.0", prevTo: "0.91.0", nextFrom: "0.92.0", nextTo: "0.93.0", skipTo: "0.93.0"},
	{file: promOpDeepFile, purl: promOpDeepPurl, id: promOpDeepID4, fact: promOpDeepFact4, from: "0.92.0", to: "0.93.0", prevFrom: "0.91.0", prevTo: "0.92.0", nextFrom: "0.93.0", nextTo: "0.94.0", skipTo: "0.94.0"},
	{file: promOpDeepFile, purl: promOpDeepPurl, id: promOpDeepID5, fact: promOpDeepFact5, from: "0.93.0", to: "0.94.0", prevFrom: "0.92.0", prevTo: "0.93.0", nextFrom: "0.94.1", nextTo: "0.94.2", skipTo: "0.94.2"},
}

// promOpDeepMeta is what each rule must cite: the source id, the line range of
// the changelog item and a verbatim phrase of the description.
var promOpDeepMeta = map[string]struct {
	source       string
	start, end   int
	quote        string
	statesNoFail bool
	laterRead    bool
}{
	promOpDeepID1: {"prometheus-operator-changelog-0-90-0-remote-write-url-scheme", 98, 98, "Validate that the remote-write URL scheme is either `http` or `https`.", true, true},
	promOpDeepID2: {"prometheus-operator-changelog-0-91-0-scrapeconfig-auth-exclusion", 63, 63, "Enforce mutual exclusion of `basicAuth`, `authorization` and `oauth2` in `ScrapeConfig` CRD.", true, true},
	promOpDeepID3: {"prometheus-operator-changelog-0-92-0-oauth2-url-validation", 44, 44, "Add URL validation for the `tokenUrl` field in OAuth2 configuration across all CRDs.", true, true},
	promOpDeepID4: {"prometheus-operator-changelog-0-93-0-negative-values-rejected", 26, 26, "Switch from uint to int types in the Go definition of the CRDs and add API validations to reject negative values.", false, true},
	promOpDeepID5: {"prometheus-operator-changelog-0-94-0-alertmanager-zero-duration", 3, 3, "discard zero-value duration fields (`retention`, `clusterGossipInterval`, `clusterPushpullInterval`, `clusterPeerTimeout`) in `Alertmanager` resources instead of passing them as CLI flags, which Alertmanager rejects and can cause startup failures.", false, false},
}

func TestPromOpDeepCandidateValidates(t *testing.T) { depthValidates(t, promOpDeepFile) }

func TestPromOpDeepRulesPositiveBlocked(t *testing.T) { depthSinglePositive(t, promOpDeepRules) }

func TestPromOpDeepRulesNegativePass(t *testing.T) { depthSingleNegative(t, promOpDeepRules) }

// Near misses: none of these may be read as a block or as a pass.
func TestPromOpDeepRulesNearMissesStayUnresolved(t *testing.T) {
	depthSingleNearMisses(t, promOpDeepRules)
}

// A declared fact of the wrong kind of state is never read as a value.
func TestPromOpDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	depthSingleUnsupported(t, promOpDeepRules)
}

func TestPromOpDeepCandidateEvidenceAndWording(t *testing.T) {
	pins := map[string][]string{}
	quotes := map[string]string{}
	for id, m := range promOpDeepMeta {
		pins[id] = []string{promOpDeepRev, promOpDeepDig}
		quotes[id] = m.quote
	}
	depthWording(t, promOpDeepFile, pins, quotes)
}

// The text says that BLOCKED is a reason to look, that the engine reads only
// the declared input, and where the changelog was read.
func TestPromOpDeepScopeStatements(t *testing.T) {
	for _, r := range promOpDeepRules {
		entry := depthEntry(t, promOpDeepFile, r.id)
		m := promOpDeepMeta[r.id]
		if !strings.Contains(entry.Description, "BLOCKED is a reason to look, not proof") {
			t.Fatalf("%s: description lost the scope statement", r.id)
		}
		if !strings.Contains(entry.Description, "the engine does not read the cluster") {
			t.Fatalf("%s: description lost the declared-input statement", r.id)
		}
		if m.statesNoFail && !strings.Contains(entry.Description, "the changelog states no failure") {
			t.Fatalf("%s: description lost the statement that the changelog names no failure", r.id)
		}
		if m.laterRead && !strings.Contains(entry.Description, "read at the later revision 2e4af1d7 (tag v0.94.0)") {
			t.Fatalf("%s: description lost the later-revision disclosure", r.id)
		}
		if !m.laterRead && !strings.Contains(entry.Description, "read at revision 2e4af1d7 (tag v0.94.0), the release of this hop") {
			t.Fatalf("%s: description lost the release-revision statement", r.id)
		}
	}
	// The zero-duration rule places the stated failure in the earlier behaviour.
	zero := depthEntry(t, promOpDeepFile, promOpDeepID5)
	if !strings.Contains(zero.Description, "belongs to the earlier behaviour") {
		t.Fatal("zero-duration rule lost the statement about where the failure belongs")
	}
}

// Each rule names its hop exactly, reads one proposed-side bool fact of its own
// component, lists its sources in strictly ascending byte order of id, and
// cites the pinned changelog of the upstream repository only.
func TestPromOpDeepRulesNameTheirHopFactsAndSortedSources(t *testing.T) {
	_, entries := depthEntries(t, promOpDeepFile)
	if len(entries) != len(promOpDeepRules) {
		t.Fatalf("entries=%d rules=%d", len(entries), len(promOpDeepRules))
	}
	for _, r := range promOpDeepRules {
		entry := depthEntry(t, promOpDeepFile, r.id)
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
		if body.Subject.Component != promOpDeepPurl || body.Subject.From != r.from || body.Subject.To != r.to || !strings.HasSuffix(r.id, hop) {
			t.Fatalf("%s: subject %+v", r.id, body.Subject)
		}
		if len(entry.RequiredFacts) != 1 {
			t.Fatalf("%s: %d required facts, want 1", r.id, len(entry.RequiredFacts))
		}
		for _, fact := range entry.RequiredFacts {
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != promOpDeepPurl || fact.ID != r.fact {
				t.Fatalf("%s: fact %s is not the proposed bool fact of the component", r.id, fact.ID)
			}
		}
		if n := len(body.Evidence.Sources); n < 1 || n > 8 {
			t.Fatalf("%s: %d sources", r.id, n)
		}
		m := promOpDeepMeta[r.id]
		for i, source := range body.Evidence.Sources {
			if i > 0 && bytes.Compare([]byte(body.Evidence.Sources[i-1].ID), []byte(source.ID)) >= 0 {
				t.Fatalf("%s: sources are not in strictly ascending id order at %s", r.id, source.ID)
			}
			if source.ID != m.source || source.StartLine != m.start || source.EndLine != m.end {
				t.Fatalf("%s: source %s lines %d-%d", r.id, source.ID, source.StartLine, source.EndLine)
			}
			if source.Revision != promOpDeepRev || source.URL != promOpDeepURL || source.Digest != promOpDeepDig {
				t.Fatalf("%s: source %s is not pinned", r.id, source.URL)
			}
		}
	}
}

func TestPromOpDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, promOpDeepFile)
}
