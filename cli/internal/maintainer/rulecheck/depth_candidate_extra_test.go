// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"strings"
	"testing"
)

// A Gateway API line above the documented one passes the lower-bound rule:
// the engine holds one comparison per dependency, so the rule text says so and
// this test pins the behavior instead of leaving it implicit.
func TestIstioGatewayRuleAboveDocumentedLinePassesLowerBoundOnly(t *testing.T) {
	yes := true
	for _, v := range []string{"1.6.0", "1.6.2", "2.0.0"} {
		if got := istioGatewayStatus(t, "proposed", "1.29.0", "1.30.0", &yes, v); got != "PASS" {
			t.Fatalf("gateway-api %s: status=%s", v, got)
		}
	}
	entry := depthEntry(t, istioCandidateFile, istioGatewayID)
	for _, want := range []string{"only that the declared version meets the documented lower bound", "nothing is claimed above 1.5.x", "narrower than the source"} {
		if !strings.Contains(entry.Description, want) {
			t.Fatalf("description lost the scope statement %q", want)
		}
	}
	if !strings.Contains(string(entry.Rule), "nothing is claimed above 1.5.x") {
		t.Fatal("nextAction lost the scope statement")
	}
}

// The candidates must carry no vendor or model name; the deny-list is built
// from pieces so this file carries none of the words.
func TestDepthCandidatesCarryNoVendorOrModelName(t *testing.T) {
	var denied []string
	for _, p := range [][]string{{"cla", "ude"}, {"co", "dex"}, {"anthr", "opic"}, {"open", "ai"}, {"g", "pt"}, {"fa", "ble"}, {"as", "tra"}, {"son", "net"}, {"op", "us"}, {"hai", "ku"}} {
		denied = append(denied, strings.Join(p, ""))
	}
	for _, file := range []string{xpCandidateFile, istioCandidateFile} {
		raw, _ := depthEntries(t, file)
		text := strings.ToLower(string(raw))
		for _, word := range denied {
			if strings.Contains(text, word) {
				t.Fatalf("%s carries a denied name", file)
			}
		}
	}
}

// Registry-host definition of the Crossplane fact is stated in the fact text.
func TestCrossplaneRegistryFactDefinesRegistryHost(t *testing.T) {
	entry := depthEntry(t, xpCandidateFile, xpRegistryID)
	for _, want := range []string{"first path segment", "localhost", "digest-only", "unsupported, not false"} {
		if !strings.Contains(entry.RequiredFacts[0].Description, want) {
			t.Fatalf("fact description lost %q", want)
		}
	}
	if !strings.Contains(entry.Description, "v2.4 docs copy") {
		t.Fatal("description lost the source statement")
	}
}
