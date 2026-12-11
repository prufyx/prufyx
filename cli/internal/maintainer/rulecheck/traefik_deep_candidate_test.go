// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	traefikDeepFile = "traefik-migration-guide-predicates-3-5-0-to-3-6-0.json"
	traefikDeepPurl = "pkg:github/traefik/traefik"

	traefikDeepRev36 = "06db5168c0d936a0716cbede56bc2cd332be0d4f"
	traefikDeepDig36 = "50f2586b720c76775e55e3bcbf046ad1a3e895b753e940376769b277c65bbeea"

	traefikDeepID1 = "traefik.gateway-api-crds-only-v1-4-0.3-5-0-to-3-6-0"

	traefikDeepFact1 = "component.traefik.gateway_api_crds_not_v1_4_0"
)

// traefikDeepRules is one table of candidate rules: each reads one caller-declared
// bool fact on the proposed side, with no guard, and blocks on true.
var traefikDeepRules = []depthSingleRule{
	{file: traefikDeepFile, purl: traefikDeepPurl, id: traefikDeepID1, fact: traefikDeepFact1, from: "3.5.0", to: "3.6.0", prevFrom: "3.4.0", prevTo: "3.5.0", nextFrom: "3.6.0", nextTo: "3.7.0", skipTo: "3.7.0"},
}

func TestTraefikDeepCandidateValidates(t *testing.T) { depthValidates(t, traefikDeepFile) }

func TestTraefikDeepRulesPositiveBlocked(t *testing.T) { depthSinglePositive(t, traefikDeepRules) }

func TestTraefikDeepRulesNegativePass(t *testing.T) { depthSingleNegative(t, traefikDeepRules) }

// Near misses: none of these may be read as a block or as a pass.
func TestTraefikDeepRulesNearMissesStayUnresolved(t *testing.T) {
	depthSingleNearMisses(t, traefikDeepRules)
}

// A declared fact of the wrong kind of state is never read as a value.
func TestTraefikDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	depthSingleUnsupported(t, traefikDeepRules)
}

func TestTraefikDeepCandidateEvidenceAndWording(t *testing.T) {
	depthWording(t, traefikDeepFile,
		map[string][]string{
			traefikDeepID1: {traefikDeepRev36, traefikDeepDig36},
		},
		map[string]string{
			traefikDeepID1: "which requires the Gateway API CRDs to be updated.",
		})
}

// The text says that BLOCKED is a reason to look and that the engine reads
// only the declared input.
func TestTraefikDeepScopeStatements(t *testing.T) {
	for _, r := range traefikDeepRules {
		entry := depthEntry(t, traefikDeepFile, r.id)
		if !strings.Contains(entry.Description, "BLOCKED is a reason to look, not proof") {
			t.Fatalf("%s: description lost the scope statement", r.id)
		}
		if !strings.Contains(entry.Description, "the engine does not read the cluster") {
			t.Fatalf("%s: description lost the declared-input statement", r.id)
		}
	}
}

// Each rule names its hop exactly, reads one proposed-side bool fact of its own
// component, lists its sources in strictly ascending byte order of id, and
// cites pinned files of the upstream repository only.
func TestTraefikDeepRulesNameTheirHopFactsAndSortedSources(t *testing.T) {
	_, entries := depthEntries(t, traefikDeepFile)
	if len(entries) != len(traefikDeepRules) {
		t.Fatalf("entries=%d rules=%d", len(entries), len(traefikDeepRules))
	}
	for _, r := range traefikDeepRules {
		entry := depthEntry(t, traefikDeepFile, r.id)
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
		if body.Subject.Component != traefikDeepPurl || body.Subject.From != r.from || body.Subject.To != r.to || !strings.HasSuffix(r.id, hop) {
			t.Fatalf("%s: subject %+v", r.id, body.Subject)
		}
		if len(entry.RequiredFacts) != 1 {
			t.Fatalf("%s: %d required facts, want 1", r.id, len(entry.RequiredFacts))
		}
		for _, fact := range entry.RequiredFacts {
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != traefikDeepPurl || fact.ID != r.fact {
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
			if !strings.HasPrefix(source.URL, "https://github.com/traefik/traefik/blob/"+source.Revision+"/") || len(source.Revision) != 40 {
				t.Fatalf("%s: source %s is not pinned", r.id, source.URL)
			}
			if !strings.HasPrefix(source.Digest, "sha256:") || len(source.Digest) != len("sha256:")+64 {
				t.Fatalf("%s: source %s digest %q", r.id, source.ID, source.Digest)
			}
		}
	}
}

func TestTraefikDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, traefikDeepFile)
}
