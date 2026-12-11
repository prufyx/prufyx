// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"encoding/json"
	"strings"
	"testing"
)

const (
	linkerdDeepFile    = "linkerd-upgrade-docs-predicates-2-17-0-to-2-18-0.json"
	linkerdDeepPurl    = "pkg:github/linkerd/linkerd2"
	linkerdDeepLookup  = "reason to look, not proof"
	linkerdDeepURLBase = "https://github.com/linkerd/website/blob/"
)

const (
	linkerdDeepGatewayCrdsDeleteID    = "linkerd.crds-chart-gateway-api-uninstall-deletes-crs.2-17-0-to-2-18-0"
	linkerdDeepGatewayCrdsDeleteFact  = "component.linkerd.crds_chart_install_gateway_api_false_set"
	linkerdDeepGatewayCrdsDeleteGuard = "component.linkerd.gateway_api_crds_managed_by_linkerd"
)

const (
	linkerdDeepRev = "9fae165a6ea493b2b4378ef3cd993a70ac3d7292"
	linkerdDeepDig = "12c0930076a3b7b8983e37f627b1da7e7679df3ea7cda60a2497b25bfe30d6a9"
)

// linkerdDeepRule is one candidate rule: an optional guard fact read with the value
// true, and one condition fact whose blockValue blocks.
type linkerdDeepRule struct {
	id, guard, fact string
	blockValue      bool

	from, to, prevFrom, prevTo, nextFrom, nextTo, skipTo string
}

var linkerdDeepRules = []linkerdDeepRule{
	{linkerdDeepGatewayCrdsDeleteID, linkerdDeepGatewayCrdsDeleteGuard, linkerdDeepGatewayCrdsDeleteFact, true, "2.17.0", "2.18.0", "2.16.0", "2.17.0", "2.18.0", "2.19.0", "2.19.0"},
}

// linkerdDeepPins maps each rule to the pinned revision and the whole-file digest
// of the document its sources cite.
var linkerdDeepPins = map[string][2]string{
	linkerdDeepGatewayCrdsDeleteID: {linkerdDeepRev, linkerdDeepDig},
}

var linkerdDeepQuotes = map[string]string{
	linkerdDeepGatewayCrdsDeleteID: "Do not include `--set installGatewayAPI=false` at this stage, as it would delete the Gateway API CRDs and their associated CRs, disrupting any defined policies and routes.",
}

// linkerdDeepPaths maps a pinned revision to the path of the document it cites.
var linkerdDeepPaths = map[string]string{
	linkerdDeepRev: "linkerd.io/content/2.18/tasks/gateway-api-ownership-migration.md",
}

// linkerdDeepNearMiss is one input that must stay unresolved. A nil pointer leaves
// that fact out of the declaration.
type linkerdDeepNearMiss struct {
	name, side, from, to string
	guard, value         *bool
}

// linkerdDeepStatus evaluates one rule. A guard is declared only when the rule has
// one.
func linkerdDeepStatus(t *testing.T, r linkerdDeepRule, side, from, to string, guard, value *bool) string {
	t.Helper()
	var parts []string
	if guard != nil && r.guard != "" {
		parts = append(parts, depthBool(r.guard, *guard))
	}
	if value != nil {
		parts = append(parts, depthBool(r.fact, *value))
	}
	facts := depthFacts(parts...)
	cur := depthSide(depthComponent{linkerdDeepPurl, from, ""})
	prop := depthSide(depthComponent{linkerdDeepPurl, to, facts})
	if side == "current" {
		cur = depthSide(depthComponent{linkerdDeepPurl, from, facts})
		prop = depthSide(depthComponent{linkerdDeepPurl, to, ""})
	}
	return depthEngine(t, depthEntry(t, linkerdDeepFile, r.id), cur, prop).Status
}

func TestLinkerdDeepCandidateValidates(t *testing.T) { depthValidates(t, linkerdDeepFile) }

func TestLinkerdDeepRuleCountAndUniqueIDs(t *testing.T) {
	_, entries := depthEntries(t, linkerdDeepFile)
	if len(entries) != 1 || len(linkerdDeepRules) != 1 {
		t.Fatalf("entries=%d rules=%d", len(entries), len(linkerdDeepRules))
	}
	seen := map[string]bool{}
	for _, r := range linkerdDeepRules {
		if seen[r.id] {
			t.Fatalf("%s listed twice", r.id)
		}
		seen[r.id] = true
	}
}

func TestLinkerdDeepRulesPositiveBlocked(t *testing.T) {
	yes := true
	for _, r := range linkerdDeepRules {
		block := r.blockValue
		if got := linkerdDeepStatus(t, r, "proposed", r.from, r.to, &yes, &block); got != "BLOCKED" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

func TestLinkerdDeepRulesNegativePass(t *testing.T) {
	yes := true
	for _, r := range linkerdDeepRules {
		ok := !r.blockValue
		if got := linkerdDeepStatus(t, r, "proposed", r.from, r.to, &yes, &ok); got != "PASS" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

// Near misses: none of these may be read as a block or as a pass.
func TestLinkerdDeepRulesNearMissesStayUnresolved(t *testing.T) {
	yes, no := true, false
	for _, r := range linkerdDeepRules {
		block, ok := r.blockValue, !r.blockValue
		cases := []linkerdDeepNearMiss{
			{"previous hop, blocking value", "proposed", r.prevFrom, r.prevTo, &yes, &block},
			{"previous hop, negative value", "proposed", r.prevFrom, r.prevTo, &yes, &ok},
			{"next hop, blocking value", "proposed", r.nextFrom, r.nextTo, &yes, &block},
			{"next hop, negative value", "proposed", r.nextFrom, r.nextTo, &yes, &ok},
			{"skipped hop, blocking value", "proposed", r.from, r.skipTo, &yes, &block},
			{"skipped hop, negative value", "proposed", r.from, r.skipTo, &yes, &ok},
			{"target patch, blocking value", "proposed", r.from, depthPatch(r.to), &yes, &block},
			{"target patch, negative value", "proposed", r.from, depthPatch(r.to), &yes, &ok},
			{"source patch, blocking value", "proposed", depthPatch(r.from), r.to, &yes, &block},
			{"source patch, negative value", "proposed", depthPatch(r.from), r.to, &yes, &ok},
			{"condition fact missing", "proposed", r.from, r.to, &yes, nil},
			{"facts only on the current side, blocking value", "current", r.from, r.to, &yes, &block},
			{"facts only on the current side, negative value", "current", r.from, r.to, &yes, &ok},
		}
		if r.guard != "" {
			cases = append(cases,
				linkerdDeepNearMiss{"guard false, blocking value", "proposed", r.from, r.to, &no, &block},
				linkerdDeepNearMiss{"guard false, negative value", "proposed", r.from, r.to, &no, &ok},
				linkerdDeepNearMiss{"guard missing, blocking value", "proposed", r.from, r.to, nil, &block},
				linkerdDeepNearMiss{"guard missing, negative value", "proposed", r.from, r.to, nil, &ok},
				linkerdDeepNearMiss{"guard only", "proposed", r.from, r.to, &yes, nil},
			)
		}
		for _, tc := range cases {
			if got := linkerdDeepStatus(t, r, tc.side, tc.from, tc.to, tc.guard, tc.value); got == "BLOCKED" || got == "PASS" {
				t.Fatalf("%s %s: status=%s", r.id, tc.name, got)
			}
		}
	}
}

// A declared fact of the wrong kind of state is never read as a value.
func TestLinkerdDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	for _, r := range linkerdDeepRules {
		unsupported := func(id string) string { return `{"id":"` + id + `","state":"unsupported"}` }
		var sets []string
		sets = append(sets, depthFacts(unsupported(r.fact)))
		if r.guard != "" {
			sets = append(sets,
				depthFacts(depthBool(r.guard, true), unsupported(r.fact)),
				depthFacts(unsupported(r.guard), depthBool(r.fact, r.blockValue)),
				depthFacts(unsupported(r.guard), depthBool(r.fact, !r.blockValue)),
			)
		}
		for _, facts := range sets {
			cur := depthSide(depthComponent{linkerdDeepPurl, r.from, ""})
			prop := depthSide(depthComponent{linkerdDeepPurl, r.to, facts})
			if got := depthEngine(t, depthEntry(t, linkerdDeepFile, r.id), cur, prop).Status; got == "BLOCKED" || got == "PASS" {
				t.Fatalf("%s: status=%s", r.id, got)
			}
		}
	}
}

func TestLinkerdDeepCandidateEvidenceAndWording(t *testing.T) {
	pins := map[string][]string{}
	for id, pin := range linkerdDeepPins {
		pins[id] = []string{pin[0], pin[1]}
	}
	depthWording(t, linkerdDeepFile, pins, linkerdDeepQuotes)
}

// Every description says that BLOCKED is a reason to look, not proof.
func TestLinkerdDeepScopeStatements(t *testing.T) {
	for _, r := range linkerdDeepRules {
		if !strings.Contains(depthEntry(t, linkerdDeepFile, r.id).Description, linkerdDeepLookup) {
			t.Fatalf("%s: description lost the scope statement", r.id)
		}
	}
}

// The sources of a rule are one to eight, strictly ascending by id in byte
// order, and each cites the whole-file digest of the pinned document.
func TestLinkerdDeepSourcesSortedUniqueAndPinned(t *testing.T) {
	for _, r := range linkerdDeepRules {
		entry := depthEntry(t, linkerdDeepFile, r.id)
		var body struct {
			Evidence struct {
				Sources []struct {
					ID            string `json:"id"`
					URL           string `json:"url"`
					Revision      string `json:"revision"`
					ContentDigest string `json:"contentDigest"`
					StartLine     int    `json:"startLine"`
					EndLine       int    `json:"endLine"`
				} `json:"sources"`
			} `json:"evidence"`
		}
		if err := json.Unmarshal(entry.Rule, &body); err != nil {
			t.Fatal(err)
		}
		sources := body.Evidence.Sources
		if len(sources) < 1 || len(sources) > 8 {
			t.Fatalf("%s: %d sources", r.id, len(sources))
		}
		pin := linkerdDeepPins[r.id]
		for i, source := range sources {
			if i > 0 && sources[i-1].ID >= source.ID {
				t.Fatalf("%s: sources are not strictly ascending by id at %s", r.id, source.ID)
			}
			if source.Revision != pin[0] || source.ContentDigest != "sha256:"+pin[1] {
				t.Fatalf("%s: source %s is not pinned to the expected revision and digest", r.id, source.ID)
			}
			if source.URL != linkerdDeepURLBase+pin[0]+"/"+linkerdDeepPaths[pin[0]] {
				t.Fatalf("%s: source %s cites %s", r.id, source.ID, source.URL)
			}
			if source.StartLine < 1 || source.EndLine < source.StartLine {
				t.Fatalf("%s: source %s has a bad line span", r.id, source.ID)
			}
		}
	}
}

// Each rule names its hop exactly and reads proposed-side bool facts of its
// own component.
func TestLinkerdDeepRulesNameTheirHopAndFacts(t *testing.T) {
	for _, r := range linkerdDeepRules {
		entry := depthEntry(t, linkerdDeepFile, r.id)
		var body struct {
			Subject struct {
				Component string `json:"component"`
				From      string `json:"from"`
				To        string `json:"to"`
			} `json:"subject"`
			Condition struct {
				FactID    string `json:"factId"`
				BoolValue bool   `json:"boolValue"`
			} `json:"condition"`
			AppliesWhen []struct {
				FactID    string `json:"factId"`
				BoolValue bool   `json:"boolValue"`
			} `json:"appliesWhen"`
		}
		if err := json.Unmarshal(entry.Rule, &body); err != nil {
			t.Fatal(err)
		}
		hop := strings.ReplaceAll(r.from, ".", "-") + "-to-" + strings.ReplaceAll(r.to, ".", "-")
		if body.Subject.Component != linkerdDeepPurl || body.Subject.From != r.from || body.Subject.To != r.to || !strings.HasSuffix(r.id, hop) {
			t.Fatalf("%s: subject %+v", r.id, body.Subject)
		}
		if body.Condition.FactID != r.fact || body.Condition.BoolValue != r.blockValue {
			t.Fatalf("%s: condition %+v", r.id, body.Condition)
		}
		if r.guard == "" && len(body.AppliesWhen) != 0 {
			t.Fatalf("%s: unexpected guard", r.id)
		}
		if r.guard != "" && (len(body.AppliesWhen) != 1 || body.AppliesWhen[0].FactID != r.guard || !body.AppliesWhen[0].BoolValue) {
			t.Fatalf("%s: guard %+v", r.id, body.AppliesWhen)
		}
		want := 1
		if r.guard != "" {
			want = 2
		}
		if len(entry.RequiredFacts) != want {
			t.Fatalf("%s: %d required facts", r.id, len(entry.RequiredFacts))
		}
		for _, fact := range entry.RequiredFacts {
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != linkerdDeepPurl {
				t.Fatalf("%s: fact %s is not a proposed bool fact of the component", r.id, fact.ID)
			}
		}
	}
}

func TestLinkerdDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, linkerdDeepFile)
}
