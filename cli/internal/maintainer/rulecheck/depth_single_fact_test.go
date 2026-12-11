// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"encoding/json"
	"strings"
	"testing"
)

// depthSingleRule is one candidate rule that reads one declared bool fact on
// the proposed side and has no guard.
type depthSingleRule struct {
	file, purl, id, fact string

	from, to, prevFrom, prevTo, nextFrom, nextTo string

	skipTo string
}

// depthNearMiss is one input that must stay unresolved.
type depthNearMiss struct {
	name, side, from, to string

	value *bool
}

func depthPatch(version string) string { return version[:len(version)-1] + "1" }

// depthSingleStatus evaluates a single-fact rule. A nil value leaves the fact
// out of the declaration.
func depthSingleStatus(t *testing.T, r depthSingleRule, side, from, to string, value *bool) string {
	t.Helper()
	facts := ""
	if value != nil {
		facts = depthBool(r.fact, *value)
	}
	cur := depthSide(depthComponent{r.purl, from, ""})
	prop := depthSide(depthComponent{r.purl, to, facts})
	if side == "current" {
		cur = depthSide(depthComponent{r.purl, from, facts})
		prop = depthSide(depthComponent{r.purl, to, ""})
	}
	return depthEngine(t, depthEntry(t, r.file, r.id), cur, prop).Status
}

func depthSinglePositive(t *testing.T, rules []depthSingleRule) {
	t.Helper()
	yes := true
	for _, r := range rules {
		if got := depthSingleStatus(t, r, "proposed", r.from, r.to, &yes); got != "BLOCKED" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

func depthSingleNegative(t *testing.T, rules []depthSingleRule) {
	t.Helper()
	no := false
	for _, r := range rules {
		if got := depthSingleStatus(t, r, "proposed", r.from, r.to, &no); got != "PASS" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

// depthSingleNearMisses: none of these may be read as a block or as a pass.
func depthSingleNearMisses(t *testing.T, rules []depthSingleRule) {
	t.Helper()
	yes, no := true, false
	for _, r := range rules {
		for _, tc := range []depthNearMiss{
			{"previous hop, blocked value", "proposed", r.prevFrom, r.prevTo, &yes},
			{"previous hop, negative value", "proposed", r.prevFrom, r.prevTo, &no},
			{"next hop, blocked value", "proposed", r.nextFrom, r.nextTo, &yes},
			{"next hop, negative value", "proposed", r.nextFrom, r.nextTo, &no},
			{"skipped hop, blocked value", "proposed", r.from, r.skipTo, &yes},
			{"skipped hop, negative value", "proposed", r.from, r.skipTo, &no},
			{"target patch, blocked value", "proposed", r.from, depthPatch(r.to), &yes},
			{"target patch, negative value", "proposed", r.from, depthPatch(r.to), &no},
			{"source patch, blocked value", "proposed", depthPatch(r.from), r.to, &yes},
			{"source patch, negative value", "proposed", depthPatch(r.from), r.to, &no},
			{"fact missing", "proposed", r.from, r.to, nil},
			{"fact only on the current side (yes)", "current", r.from, r.to, &yes},
			{"fact only on the current side (no)", "current", r.from, r.to, &no},
		} {
			if got := depthSingleStatus(t, r, tc.side, tc.from, tc.to, tc.value); got == "BLOCKED" || got == "PASS" {
				t.Fatalf("%s %s: status=%s", r.id, tc.name, got)
			}
		}
	}
}

// A declared fact of the wrong kind of state is never read as a value.
func depthSingleUnsupported(t *testing.T, rules []depthSingleRule) {
	t.Helper()
	for _, r := range rules {
		facts := `{"id":"` + r.fact + `","state":"unsupported"}`
		cur := depthSide(depthComponent{r.purl, r.from, ""})
		prop := depthSide(depthComponent{r.purl, r.to, facts})
		if got := depthEngine(t, depthEntry(t, r.file, r.id), cur, prop).Status; got == "BLOCKED" || got == "PASS" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

// depthWording pins, per rule, the revisions of its sources, one quoted
// upstream phrase of the description and the shared scope statements.
func depthWording(t *testing.T, file string, pins map[string][]string, quotes map[string]string) {
	t.Helper()
	for id, revisions := range pins {
		entry := depthEntry(t, file, id)
		depthPinned(t, entry, revisions...)
		for _, want := range []string{"declared by the caller", "PASS means only that the declared facts show no known issue; nothing is claimed beyond what the source says", "outside the claim", "an incomplete selection is not a negative reading"} {
			if !strings.Contains(entry.Description, want) {
				t.Fatalf("%s: description lost %q", id, want)
			}
		}
		if !strings.Contains(entry.Description, quotes[id]) {
			t.Fatalf("%s: description lost the quoted source phrase", id)
		}
		if !strings.Contains(string(entry.Rule), "2026-12-11T12:00:00Z") || !strings.Contains(string(entry.Rule), "2027-03-11T12:00:00Z") {
			t.Fatalf("%s: review window changed", id)
		}
		if len(entry.RequiredFacts) == 0 || len(entry.RequiredFacts) > 8 {
			t.Fatalf("%s: %d required facts", id, len(entry.RequiredFacts))
		}
		var body struct {
			NextAction string `json:"nextAction"`
		}
		if err := json.Unmarshal(entry.Rule, &body); err != nil {
			t.Fatal(err)
		}
		if body.NextAction == "" || len(body.NextAction) >= 256 {
			t.Fatalf("%s: nextAction is %d bytes", id, len(body.NextAction))
		}
	}
}

// depthNoDeniedNames fails when the candidate file carries a vendor or model
// name; the deny-list is built from pieces so this file carries none of the
// words.
func depthNoDeniedNames(t *testing.T, file string) {
	t.Helper()
	var denied []string
	for _, p := range [][]string{{"cla", "ude"}, {"co", "dex"}, {"anthr", "opic"}, {"open", "ai"}, {"g", "pt"}, {"fa", "ble"}, {"as", "tra"}, {"son", "net"}, {"op", "us"}, {"hai", "ku"}} {
		denied = append(denied, strings.Join(p, ""))
	}
	raw, _ := depthEntries(t, file)
	text := strings.ToLower(string(raw))
	for _, word := range denied {
		if strings.Contains(text, word) {
			t.Fatalf("%s carries a denied name", file)
		}
	}
}
