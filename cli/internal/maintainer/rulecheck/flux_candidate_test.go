// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"strings"
	"testing"
)

const (
	fluxCandidateFile = "flux-controller-api-removals-and-changes-2-7-0-to-2-10-0.json"
	fluxPurl          = "pkg:github/fluxcd/flux2"

	fluxRemovedBeta2   = "component.flux.v1beta2_or_v2beta2_api_object_present"
	fluxNotifBeta2     = "component.flux.notification_v1beta2_api_object_present"
	fluxPostRender     = "component.flux.helmrelease_post_renderers_without_strategy_present"
	fluxHelm3Defaults  = "component.flux.helm_controller_use_helm3_defaults_gate_enabled"
	fluxNotifBeta3Drop = "component.flux.notification_v1beta3_dropped_fields_present"

	fluxRemovedBeta2ID   = "flux.v1beta2-and-v2beta2-apis-removed.2-7-0-to-2-8-0"
	fluxNotifBeta2ID     = "flux.notification-v1beta2-api-removed.2-8-0-to-2-9-0"
	fluxPostRenderID     = "flux.helmrelease-postrender-default-combined.2-8-0-to-2-9-0"
	fluxNotifBeta3DropID = "flux.notification-v1beta3-fields-dropped-on-v1-conversion.2-9-0-to-2-10-0"
)

// fluxBoolStatus evaluates one of the single-fact rules.
func fluxBoolStatus(t *testing.T, id, fact, side, from, to string, value *bool) string {
	t.Helper()
	facts := ""
	if value != nil {
		facts = depthBool(fact, *value)
	}
	cur := depthSide(depthComponent{fluxPurl, from, ""})
	prop := depthSide(depthComponent{fluxPurl, to, facts})
	if side == "current" {
		cur = depthSide(depthComponent{fluxPurl, from, facts})
		prop = depthSide(depthComponent{fluxPurl, to, ""})
	}
	return depthEngine(t, depthEntry(t, fluxCandidateFile, id), cur, prop).Status
}

var fluxBoolRules = []struct{ id, fact, from, to, prevFrom, prevTo, nextFrom, nextTo, skipTo string }{
	{fluxRemovedBeta2ID, fluxRemovedBeta2, "2.7.0", "2.8.0", "2.6.0", "2.7.0", "2.8.0", "2.9.0", "2.9.0"},
	{fluxNotifBeta2ID, fluxNotifBeta2, "2.8.0", "2.9.0", "2.7.0", "2.8.0", "2.9.0", "2.10.0", "2.10.0"},
	{fluxNotifBeta3DropID, fluxNotifBeta3Drop, "2.9.0", "2.10.0", "2.8.0", "2.9.0", "2.10.0", "2.11.0", "2.11.0"},
}

func TestFluxCandidateValidates(t *testing.T) { depthValidates(t, fluxCandidateFile) }

func TestFluxCandidateBoolRulesPositiveBlocked(t *testing.T) {
	yes := true
	for _, r := range fluxBoolRules {
		if got := fluxBoolStatus(t, r.id, r.fact, "proposed", r.from, r.to, &yes); got != "BLOCKED" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

func TestFluxCandidateBoolRulesNegativePass(t *testing.T) {
	no := false
	for _, r := range fluxBoolRules {
		if got := fluxBoolStatus(t, r.id, r.fact, "proposed", r.from, r.to, &no); got != "PASS" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

// Near misses: none of these may be read as a block or as a pass.
func TestFluxCandidateBoolRulesNearMissesStayUnresolved(t *testing.T) {
	yes, no := true, false
	for _, r := range fluxBoolRules {
		for name, tc := range map[string]struct {
			side, from, to string
			value          *bool
		}{
			"previous hop, blocked value":         {"proposed", r.prevFrom, r.prevTo, &yes},
			"previous hop, negative value":        {"proposed", r.prevFrom, r.prevTo, &no},
			"next hop, blocked value":             {"proposed", r.nextFrom, r.nextTo, &yes},
			"next hop, negative value":            {"proposed", r.nextFrom, r.nextTo, &no},
			"skipped hop, blocked value":          {"proposed", r.from, r.skipTo, &yes},
			"target patch, blocked value":         {"proposed", r.from, r.to[:len(r.to)-1] + "1", &yes},
			"target patch, negative value":        {"proposed", r.from, r.to[:len(r.to)-1] + "1", &no},
			"source patch, blocked value":         {"proposed", r.from[:len(r.from)-1] + "1", r.to, &yes},
			"source patch, negative value":        {"proposed", r.from[:len(r.from)-1] + "1", r.to, &no},
			"fact missing":                        {"proposed", r.from, r.to, nil},
			"fact only on the current side (yes)": {"current", r.from, r.to, &yes},
			"fact only on the current side (no)":  {"current", r.from, r.to, &no},
		} {
			if got := fluxBoolStatus(t, r.id, r.fact, tc.side, tc.from, tc.to, tc.value); got == "BLOCKED" || got == "PASS" {
				t.Fatalf("%s %s: status=%s", r.id, name, got)
			}
		}
	}
}

// fluxPostRenderStatus evaluates the post-render rule. A nil pointer leaves
// that fact out of the declaration.
func fluxPostRenderStatus(t *testing.T, side, from, to string, gate, renderers *bool) string {
	t.Helper()
	var parts []string
	if gate != nil {
		parts = append(parts, depthBool(fluxHelm3Defaults, *gate))
	}
	if renderers != nil {
		parts = append(parts, depthBool(fluxPostRender, *renderers))
	}
	facts := depthFacts(parts...)
	cur := depthSide(depthComponent{fluxPurl, from, ""})
	prop := depthSide(depthComponent{fluxPurl, to, facts})
	if side == "current" {
		cur = depthSide(depthComponent{fluxPurl, from, facts})
		prop = depthSide(depthComponent{fluxPurl, to, ""})
	}
	return depthEngine(t, depthEntry(t, fluxCandidateFile, fluxPostRenderID), cur, prop).Status
}

func TestFluxPostRenderRulePositiveBlocked(t *testing.T) {
	yes, no := true, false
	if got := fluxPostRenderStatus(t, "proposed", "2.8.0", "2.9.0", &no, &yes); got != "BLOCKED" {
		t.Fatalf("status=%s", got)
	}
}

func TestFluxPostRenderRuleNegativePass(t *testing.T) {
	no := false
	if got := fluxPostRenderStatus(t, "proposed", "2.8.0", "2.9.0", &no, &no); got != "PASS" {
		t.Fatalf("status=%s", got)
	}
}

func TestFluxPostRenderRuleNearMissesStayUnresolved(t *testing.T) {
	yes, no := true, false
	for name, tc := range map[string]struct {
		side, from, to string
		gate, renderer *bool
	}{
		"gate enabled, renderers without strategy":    {"proposed", "2.8.0", "2.9.0", &yes, &yes},
		"gate enabled, no renderers without strategy": {"proposed", "2.8.0", "2.9.0", &yes, &no},
		"gate missing, renderers without strategy":    {"proposed", "2.8.0", "2.9.0", nil, &yes},
		"gate missing, no renderers without strategy": {"proposed", "2.8.0", "2.9.0", nil, &no},
		"renderer fact missing":                       {"proposed", "2.8.0", "2.9.0", &no, nil},
		"both facts missing":                          {"proposed", "2.8.0", "2.9.0", nil, nil},
		"previous hop, blocked values":                {"proposed", "2.7.0", "2.8.0", &no, &yes},
		"previous hop, negative values":               {"proposed", "2.7.0", "2.8.0", &no, &no},
		"next hop, blocked values":                    {"proposed", "2.9.0", "2.10.0", &no, &yes},
		"next hop, negative values":                   {"proposed", "2.9.0", "2.10.0", &no, &no},
		"skipped hop":                                 {"proposed", "2.8.0", "2.10.0", &no, &yes},
		"target patch":                                {"proposed", "2.8.0", "2.9.1", &no, &yes},
		"source patch":                                {"proposed", "2.8.1", "2.9.0", &no, &yes},
		"facts only on the current side, blocked":     {"current", "2.8.0", "2.9.0", &no, &yes},
		"facts only on the current side, negative":    {"current", "2.8.0", "2.9.0", &no, &no},
	} {
		if got := fluxPostRenderStatus(t, tc.side, tc.from, tc.to, tc.gate, tc.renderer); got == "BLOCKED" || got == "PASS" {
			t.Fatalf("%s: status=%s", name, got)
		}
	}
}

// A declared fact of the wrong kind of state is never read as a value.
func TestFluxPostRenderRuleUnsupportedFactStaysUnresolved(t *testing.T) {
	no := false
	for _, facts := range []string{
		depthFacts(depthBool(fluxHelm3Defaults, no), `{"id":"`+fluxPostRender+`","state":"unsupported"}`),
		depthFacts(`{"id":"`+fluxHelm3Defaults+`","state":"unsupported"}`, depthBool(fluxPostRender, true)),
	} {
		cur := depthSide(depthComponent{fluxPurl, "2.8.0", ""})
		prop := depthSide(depthComponent{fluxPurl, "2.9.0", facts})
		got := depthEngine(t, depthEntry(t, fluxCandidateFile, fluxPostRenderID), cur, prop).Status
		if got == "BLOCKED" || got == "PASS" {
			t.Fatalf("status=%s", got)
		}
	}
}

func TestFluxCandidateEvidenceAndWording(t *testing.T) {
	pins := map[string][]string{
		fluxRemovedBeta2ID:   {"302cf16a5d7b4df843c29057a66c780a99623b8e", "9ef7bd4bdb7c1e97b0411e3edb7221305985491d", "c63cc60fd498bd034a0e1460058b7a119f02a3ce", "ac71dd88a3e6170a068873ea78aafe90f8c9c82c"},
		fluxNotifBeta2ID:     {"7556522708820bf667709d8cff67ef824ad74d30", "dcc7def046cba2fe8d15d9737a4c250100f62fe0"},
		fluxPostRenderID:     {"302cf16a5d7b4df843c29057a66c780a99623b8e", "ac71dd88a3e6170a068873ea78aafe90f8c9c82c", "dcc7def046cba2fe8d15d9737a4c250100f62fe0"},
		fluxNotifBeta3DropID: {"7556522708820bf667709d8cff67ef824ad74d30", "3fa784edd773d56630bb9f62645e08f70c2cff0a"},
	}
	for id, revisions := range pins {
		entry := depthEntry(t, fluxCandidateFile, id)
		depthPinned(t, entry, revisions...)
		for _, want := range []string{"declared by the caller", "PASS means only that the declared facts show no known issue; nothing is claimed beyond what the source says"} {
			if !strings.Contains(entry.Description, want) {
				t.Fatalf("%s: description lost %q", id, want)
			}
		}
		if !strings.Contains(string(entry.Rule), "2026-12-11T12:00:00Z") || !strings.Contains(string(entry.Rule), "2027-03-11T12:00:00Z") {
			t.Fatalf("%s: review window changed", id)
		}
	}
}

// The candidates must carry no vendor or model name; the deny-list is built
// from pieces so this file carries none of the words.
func TestFluxCandidateCarriesNoVendorOrModelName(t *testing.T) {
	var denied []string
	for _, p := range [][]string{{"cla", "ude"}, {"co", "dex"}, {"anthr", "opic"}, {"open", "ai"}, {"g", "pt"}, {"fa", "ble"}, {"as", "tra"}, {"son", "net"}, {"op", "us"}, {"hai", "ku"}} {
		denied = append(denied, strings.Join(p, ""))
	}
	raw, _ := depthEntries(t, fluxCandidateFile)
	text := strings.ToLower(string(raw))
	for _, word := range denied {
		if strings.Contains(text, word) {
			t.Fatalf("candidate carries a denied name")
		}
	}
}
